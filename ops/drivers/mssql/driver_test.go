package mssql

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zops/ops"
	mssqldrv "github.com/denisenkom/go-mssqldb"
)

type recordingDialer struct {
	addr string
	err  error
}

func (d *recordingDialer) DialContext(_ context.Context, _ string, addr string) (net.Conn, error) {
	d.addr = addr
	return nil, d.err
}

// HostName marks this dialer as resolving DNS on the proxy side; go-mssqldb
// only checks for the method.
func (d *recordingDialer) HostName() string { return "" }

func testConnection(t *testing.T) ops.Connection {
	t.Helper()
	c, err := ops.NewConnection(ops.ConnectionSpec{
		Kind: ops.KindMSSQL, Host: "db.example.test", Port: 1433, Username: "reader",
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
		"merge into t using s on t.id=s.id when matched then delete;",
		"select 1; drop table users",
		"SELECT * INTO newtable FROM t",
		"select * from t with (updlock)",
		"select * from t with (tablockx)",
		"select 1 for update",
		"truncate table t",
		"exec xp_cmdshell 'whoami'",
		"backup database app to disk='x'",
		"select next value for dbo.seq",
		"WITH x AS (DELETE FROM t OUTPUT deleted.*) SELECT * FROM x",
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
		{"SELECT 1", "SELECT 1"},
		{"select * from t", "select * from t"},
		{"select top 10 * from t", "select top 10 * from t"},
		{"WITH x AS (SELECT 1) SELECT * FROM x", "WITH x AS (SELECT 1) SELECT * FROM x"},
		{"select N'delete' from t", "select N'delete' from t"},
		{"select [update] from t", "select [update] from t"},
		{"select * from t option (recompile)", "select * from t option (recompile)"},
	} {
		got, err := classify(tc.sql)
		if err != nil || got != tc.want {
			t.Fatalf("classify(%q) = %q, %v; want %q", tc.sql, got, err, tc.want)
		}
	}
}

func TestConfigPreservesPasswordAndAddress(t *testing.T) {
	c := testConnection(t)
	password := "p@ss:word/!%40:/"
	cfg := configFor(c, ops.Credential{Password: password})
	if cfg.Password != password || cfg.User != "reader" {
		t.Fatalf("凭据被改写: user=%q passwd=%q", cfg.User, cfg.Password)
	}
	if cfg.Host != "db.example.test" || cfg.Port != 1433 || cfg.Database != "app" {
		t.Fatalf("连接参数不对: %s:%d/%s", cfg.Host, cfg.Port, cfg.Database)
	}
	if cfg.DialTimeout != 8*time.Second || cfg.Encryption == 0 {
		t.Fatalf("超时或加密设置不对: %+v", cfg)
	}
}

func TestInjectedDialerIsUsed(t *testing.T) {
	spec := testConnection(t).Spec()
	// denisenkom resolves a hostname locally before calling the custom dialer;
	// an IP keeps this test on the injected dialer.
	spec.Host = "127.0.0.1"
	c, err := ops.NewConnection(spec)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &recordingDialer{err: errors.New("stop")}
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
	if Driver().Kind() != ops.KindMSSQL {
		t.Fatal("驱动类型不对")
	}
}

func TestQueriesQuoteOnlyValidatedIdentifiers(t *testing.T) {
	if got := tableQuery("dbo"); !strings.Contains(got, "SCHEMA_NAME(schema_id)='dbo'") {
		t.Fatalf("表查询没有过滤 schema: %q", got)
	}
	if strings.Contains(tableQuery(""), "='") {
		t.Fatalf("空 schema 不应带过滤: %q", tableQuery(""))
	}
	if got := browseQuery("dbo", "users", 10, 0); !strings.Contains(got, "[dbo].[users]") {
		t.Fatalf("浏览查询没有加方括号: %q", got)
	}
	if got := browseQuery("", "users", 10, 0); !strings.Contains(got, "[users]") {
		t.Fatalf("无 schema 浏览查询不对: %q", got)
	}
}

func TestProbeErrorClassification(t *testing.T) {
	var probeErr *ops.ProbeError
	if err := mssqlProbeError(mssqldrv.Error{Number: 18456}); !errors.As(err, &probeErr) || probeErr.Failure != ops.ProbeFailureAuth {
		t.Fatalf("认证失败没有分类: %v", err)
	}
	if err := mssqlProbeError(&net.OpError{Op: "dial", Err: errors.New("refused")}); !errors.As(err, &probeErr) || probeErr.Failure != ops.ProbeFailureNetwork {
		t.Fatalf("网络失败没有分类: %v", err)
	}
}

func TestClassifyExecSeparatesReadsAndWrites(t *testing.T) {
	for _, sql := range []string{"SELECT 1", "WITH x AS (SELECT 1) SELECT * FROM x"} {
		readOnly, _, err := classifyExec(sql)
		if err != nil || !readOnly {
			t.Fatalf("classifyExec(%q) = readOnly=%v, %v", sql, readOnly, err)
		}
	}
	for _, sql := range []string{"INSERT INTO t VALUES(1)", "SET NOCOUNT ON", "SELECT 1 FOR UPDATE", "SELECT * INTO newtable FROM t"} {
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
}

func TestQueryErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want ops.QueryFailure
	}{
		{mssqldrv.Error{Number: 4060}, ops.QueryFailureDatabase},
		{mssqldrv.Error{Number: 229}, ops.QueryFailurePermission},
		{mssqldrv.Error{Number: 230}, ops.QueryFailurePermission},
		{mssqldrv.Error{Number: 102}, ops.QueryFailureSyntax},
		{mssqldrv.Error{Number: 1205}, ops.QueryFailureTimeout},
		{&net.OpError{Op: "read", Err: errors.New("reset")}, ops.QueryFailureNetwork},
		{errors.New("server said no"), ops.QueryFailureFailed},
	} {
		var queryErr *ops.QueryError
		if err := mssqlQueryError(tc.err); !errors.As(err, &queryErr) || queryErr.Failure != tc.want {
			t.Fatalf("mssqlQueryError(%v) = %v, want %s", tc.err, err, tc.want)
		}
	}
}

func classifyExec(text string) (bool, string, error) {
	return ops.ClassifyStatement(text, classify)
}
