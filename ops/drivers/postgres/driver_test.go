package postgres

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zops/ops"
	"github.com/jackc/pgx/v5/pgconn"
)

type recordingDialer struct {
	addr string
	err  error
}

func (d *recordingDialer) DialContext(_ context.Context, _ string, addr string) (net.Conn, error) {
	d.addr = addr
	return nil, d.err
}

func testConnection(t *testing.T) ops.Connection {
	t.Helper()
	c, err := ops.NewConnection(ops.ConnectionSpec{
		Kind: ops.KindPostgres, Host: "db.example.test", Port: 5432, Username: "reader",
		Auth: ops.AuthPassword, Database: "app",
		Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClassifierRejectsWrites(t *testing.T) {
	for _, sql := range []string{
		"DROP TABLE users",
		"delete from users",
		"insert into t values(1)",
		"update t set a=1",
		"select 1; drop table users",
		"select * into newtable from t",
		"select 1 for update",
		"select 1 for share",
		"select 1 for no key update",
		"select 1 for key share",
		"truncate table t",
		"call do_something()",
		"copy t from '/tmp/x'",
		"vacuum t",
		"WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
		"EXPLAIN ANALYZE DELETE FROM t",
		"",
	} {
		_, err := classify(sql)
		if !errors.Is(err, ops.ErrReadOnly) {
			t.Fatalf("classify(%q) 没有拒绝: %v", sql, err)
		}
	}
}

func TestClassifierAllowsReads(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"SELECT 1", fmt.Sprintf("SELECT 1 LIMIT %d", ops.BrowseRowCap+1)},
		{"select * from t limit 10", "select * from t limit 10"},
		{"show server_version", "show server_version"},
		{"EXPLAIN SELECT 1", fmt.Sprintf("EXPLAIN SELECT 1 LIMIT %d", ops.BrowseRowCap+1)},
		{"WITH x AS (SELECT 1) SELECT * FROM x", fmt.Sprintf("WITH x AS (SELECT 1) SELECT * FROM x LIMIT %d", ops.BrowseRowCap+1)},
		{"select 'delete' from t", fmt.Sprintf("select 'delete' from t LIMIT %d", ops.BrowseRowCap+1)},
		{`select "update" from t`, fmt.Sprintf(`select "update" from t LIMIT %d`, ops.BrowseRowCap+1)},
		{"select $$delete$$", fmt.Sprintf("select $$delete$$ LIMIT %d", ops.BrowseRowCap+1)},
	} {
		got, err := classify(tc.sql)
		if err != nil || got != tc.want {
			t.Fatalf("classify(%q) = %q, %v; want %q", tc.sql, got, err, tc.want)
		}
	}
}

func TestConfigPreservesPasswordAndAddress(t *testing.T) {
	c := testConnection(t)
	password := "p@ss:word/!%40:/?"
	cfg, err := configFor(c, ops.Credential{Password: password}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password != password || cfg.User != "reader" {
		t.Fatalf("凭据被改写: user=%q passwd=%q", cfg.User, cfg.Password)
	}
	if cfg.Host != "db.example.test" || cfg.Port != 5432 || cfg.Database != "app" {
		t.Fatalf("连接参数不对: %s:%d/%s", cfg.Host, cfg.Port, cfg.Database)
	}
	if cfg.ConnectTimeout != 8*time.Second {
		t.Fatalf("超时设置不对: %+v", cfg)
	}
}

func TestInjectedDialerIsUsed(t *testing.T) {
	c := testConnection(t)
	dialer := &recordingDialer{err: errors.New("stop")}
	cfg, err := configFor(c, ops.Credential{Password: "secret"}, dialer)
	if err != nil || cfg.DialFunc == nil {
		t.Fatalf("注入拨号器没有写入 DialFunc: %v", err)
	}
	db, err := open(c, ops.Credential{Password: "secret"}, dialer)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err == nil {
		t.Fatal("注入的拨号器返回错误，Ping 却成功了")
	}
	if dialer.addr != c.Address() {
		t.Fatalf("注入拨号器没有拿到目标地址: %q", dialer.addr)
	}
}

func TestOpenWithoutDialerBuildsHandle(t *testing.T) {
	c := testConnection(t)
	db, err := open(c, ops.Credential{Password: "secret"}, nil)
	if err != nil || db == nil {
		t.Fatalf("直连句柄没有构建出来: %v", err)
	}
	db.Close()
}

func TestDriverKind(t *testing.T) {
	if Driver().Kind() != ops.KindPostgres {
		t.Fatal("驱动类型不对")
	}
}

func TestQueriesQuoteOnlyValidatedIdentifiers(t *testing.T) {
	tables := tableQuery("public")
	if !strings.Contains(tables, "pg_tables") || !strings.Contains(tables, "t.schemaname='public'") {
		t.Fatalf("表查询构造不对: %q", tables)
	}
	if strings.Contains(tableQuery(""), "t.schemaname='") {
		t.Fatalf("空 schema 不应带过滤: %q", tableQuery(""))
	}
	for _, sql := range []string{
		columnQuery("public", "users"),
		columnQuery("", "users"),
		browseQuery("public", "users", 10, 0),
		browseQuery("", "users", 10, 0),
	} {
		if sql == "" || !strings.Contains(sql, "users") {
			t.Fatalf("查询构造为空: %q", sql)
		}
	}
	if !strings.Contains(browseQuery("public", "users", 10, 0), `"public"."users"`) {
		t.Fatalf("带 schema 的浏览没有加引号: %q", browseQuery("public", "users", 10, 0))
	}
}

func TestProbeErrorClassification(t *testing.T) {
	var probeErr *ops.ProbeError
	if err := postgresProbeError(&pgconn.PgError{Code: "28P01"}); !errors.As(err, &probeErr) || probeErr.Failure != ops.ProbeFailureAuth {
		t.Fatalf("认证失败没有分类: %v", err)
	}
	if err := postgresProbeError(&net.OpError{Op: "dial", Err: errors.New("refused")}); !errors.As(err, &probeErr) || probeErr.Failure != ops.ProbeFailureNetwork {
		t.Fatalf("网络失败没有分类: %v", err)
	}
}

func TestClassifyExecSeparatesReadsAndWrites(t *testing.T) {
	for _, sql := range []string{"SELECT 1", "SHOW server_version", "WITH x AS (SELECT 1) SELECT * FROM x"} {
		readOnly, _, err := classifyExec(sql)
		if err != nil || !readOnly {
			t.Fatalf("classifyExec(%q) = readOnly=%v, %v", sql, readOnly, err)
		}
	}
	for _, sql := range []string{"INSERT INTO t VALUES(1)", "SET TIME ZONE 'UTC'", "SELECT 1 FOR UPDATE", "SELECT * INTO newtable FROM t"} {
		readOnly, _, err := classifyExec(sql)
		if err != nil || readOnly {
			t.Fatalf("classifyExec(%q) = readOnly=%v, %v", sql, readOnly, err)
		}
	}
	for _, sql := range []string{"", "SELECT 1; DROP TABLE t"} {
		if _, _, err := classifyExec(sql); !errors.Is(err, ops.ErrInvalid) {
			t.Fatalf("classifyExec(%q) 没有当成非法输入: %v", sql, err)
		}
	}
}

func TestExecuteWriteNeedsTheSwitch(t *testing.T) {
	req := ops.DBRequest{Connection: testConnection(t), Credential: ops.Credential{Password: "secret"}}
	_, err := Driver().Execute(context.Background(), req, "INSERT INTO t VALUES(1)")
	if !errors.Is(err, ops.ErrReadOnly) {
		t.Fatalf("写开关关闭时写语句被执行: %v", err)
	}
}

func TestExecuteWriteUsesTheDialerAfterTheSwitch(t *testing.T) {
	spec := testConnection(t).Spec()
	spec.AllowWrite = true
	connection, err := ops.NewConnection(spec)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &recordingDialer{err: errors.New("stop")}
	_, err = Driver().Execute(context.Background(), ops.DBRequest{
		Connection: connection, Credential: ops.Credential{Password: "secret"}, Dialer: dialer,
	}, "INSERT INTO t VALUES(1)")
	var queryErr *ops.QueryError
	if !errors.As(err, &queryErr) {
		t.Fatalf("写路径失败没有分类: %v", err)
	}
	if dialer.addr != connection.Address() {
		t.Fatalf("写路径没有拨到目标: %q", dialer.addr)
	}
}

func TestQueryErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want ops.QueryFailure
	}{
		{&pgconn.PgError{Code: "3D000"}, ops.QueryFailureDatabase},
		{&pgconn.PgError{Code: "42501"}, ops.QueryFailurePermission},
		{&pgconn.PgError{Code: "42601"}, ops.QueryFailureSyntax},
		{&pgconn.PgError{Code: "57014"}, ops.QueryFailureTimeout},
		{&net.OpError{Op: "read", Err: errors.New("reset")}, ops.QueryFailureNetwork},
		{errors.New("server said no"), ops.QueryFailureFailed},
	} {
		var queryErr *ops.QueryError
		if err := pgQueryError(tc.err); !errors.As(err, &queryErr) || queryErr.Failure != tc.want {
			t.Fatalf("pgQueryError(%v) = %v, want %s", tc.err, err, tc.want)
		}
	}
}

func classifyExec(text string) (bool, string, error) {
	return ops.ClassifyStatement(text, classify)
}
