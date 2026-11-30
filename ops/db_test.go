package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// fakeDriver records what the public dispatch functions hand to a driver.
type fakeDriver struct {
	kind Kind

	calls       int
	lastRequest DBRequest

	lastDatabase string
	lastSchema   string
	lastTable    string
	lastTarget   BrowseTarget
	lastLimit    int
	lastOffset   int
	lastText     string

	catalog *Catalog
	browse  *BrowseResult
	query   *BrowseResult
	execute *QueryResult
	err     error
	version string
}

func (f *fakeDriver) Kind() Kind { return f.kind }

func (f *fakeDriver) Probe(_ context.Context, req DBRequest) (string, error) {
	f.calls++
	f.lastRequest = req
	if f.err != nil {
		return "", f.err
	}
	if f.version != "" {
		return f.version, nil
	}
	return "fake-version", nil
}

func (f *fakeDriver) Databases(_ context.Context, req DBRequest) (*Catalog, error) {
	f.calls++
	f.lastRequest = req
	if f.err != nil {
		return nil, f.err
	}
	if f.catalog != nil {
		return f.catalog, nil
	}
	return &Catalog{Level: CatalogLevelDatabases, Items: []CatalogItem{{Name: "fake"}}}, nil
}

func (f *fakeDriver) Tables(_ context.Context, req DBRequest, database, schema string) (*Catalog, error) {
	f.calls++
	f.lastRequest = req
	f.lastDatabase, f.lastSchema = database, schema
	if f.err != nil {
		return nil, f.err
	}
	return &Catalog{Level: CatalogLevelTables}, nil
}

func (f *fakeDriver) Columns(_ context.Context, req DBRequest, database, schema, table string) (*Catalog, error) {
	f.calls++
	f.lastRequest = req
	f.lastDatabase, f.lastSchema, f.lastTable = database, schema, table
	if f.err != nil {
		return nil, f.err
	}
	return &Catalog{Level: CatalogLevelColumns}, nil
}

func (f *fakeDriver) Browse(_ context.Context, req DBRequest, target BrowseTarget, limit, offset int) (*BrowseResult, error) {
	f.calls++
	f.lastRequest = req
	f.lastTarget, f.lastLimit, f.lastOffset = target, limit, offset
	if f.err != nil {
		return nil, f.err
	}
	if f.browse != nil {
		return f.browse, nil
	}
	return &BrowseResult{Columns: []string{"c"}}, nil
}

func (f *fakeDriver) ReadOnlyQuery(_ context.Context, req DBRequest, text string) (*BrowseResult, error) {
	f.calls++
	f.lastRequest = req
	f.lastText = text
	if f.err != nil {
		return nil, f.err
	}
	if f.query != nil {
		return f.query, nil
	}
	return &BrowseResult{Columns: []string{"c"}}, nil
}

func (f *fakeDriver) Execute(_ context.Context, req DBRequest, text string) (*QueryResult, error) {
	f.calls++
	f.lastRequest = req
	f.lastText = text
	if f.err != nil {
		return nil, f.err
	}
	if f.execute != nil {
		return f.execute, nil
	}
	return &QueryResult{ReadOnly: true, Rows: &BrowseResult{Columns: []string{"c"}}}, nil
}

var fakeDrivers = map[Kind]*fakeDriver{}

// TestMain registers fakes for four kinds; MongoDB stays unregistered so the
// missing-driver path is exercised without depending on test order.
func TestMain(m *testing.M) {
	for _, kind := range []Kind{KindMySQL, KindPostgres, KindMSSQL, KindRedis} {
		f := &fakeDriver{kind: kind}
		fakeDrivers[kind] = f
		RegisterDBDriver(f)
	}
	os.Exit(m.Run())
}

func resetFake(t *testing.T, kind Kind) *fakeDriver {
	t.Helper()
	f := fakeDrivers[kind]
	*f = fakeDriver{kind: kind}
	return f
}

func dbSpec(kind Kind) ConnectionSpec {
	database := "app"
	if kind == KindRedis {
		database = "0"
	}
	return ConnectionSpec{
		Kind:     kind,
		Host:     "db.example.test",
		Port:     DefaultPort(kind),
		Username: "reader",
		Auth:     AuthPassword,
		Database: database,
		Source:   Source{Kind: SourceManual, Operator: "fixture"},
	}
}

func dbRequest(t *testing.T, kind Kind) DBRequest {
	t.Helper()
	return DBRequest{Connection: mustConnection(t, dbSpec(kind)), Credential: Credential{Password: "secret"}}
}

func TestDefaultPorts(t *testing.T) {
	want := map[Kind]int{
		KindMySQL: 3306, KindPostgres: 5432, KindMSSQL: 1433, KindRedis: 6379, KindMongoDB: 27017,
	}
	for kind, port := range want {
		if got := DefaultPort(kind); got != port {
			t.Fatalf("DefaultPort(%s) = %d, want %d", kind, got, port)
		}
	}
	for _, kind := range []Kind{KindSSH, "", "oracle"} {
		if got := DefaultPort(kind); got != 0 {
			t.Fatalf("DefaultPort(%q) = %d, want 0", kind, got)
		}
	}
}

func TestConnectionDefaultPort(t *testing.T) {
	for _, kind := range []Kind{KindMySQL, KindPostgres, KindMSSQL, KindRedis, KindMongoDB} {
		spec := dbSpec(kind)
		spec.Port = 0
		c := mustConnection(t, spec)
		if c.Port() != 0 || c.DialPort() != DefaultPort(kind) {
			t.Fatalf("%s 默认端口不对: port=%d dial=%d", kind, c.Port(), c.DialPort())
		}
		if !strings.HasSuffix(c.Address(), fmt.Sprintf(":%d", DefaultPort(kind))) {
			t.Fatalf("%s 拨号地址没有用默认端口: %q", kind, c.Address())
		}
	}
	ssh := manualSpec()
	ssh.Port = 0
	if _, err := NewConnection(ssh); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SSH 接受了 0 端口: %v", err)
	}
}

func TestKindIsDatabase(t *testing.T) {
	for _, kind := range []Kind{KindMySQL, KindPostgres, KindMSSQL, KindRedis, KindMongoDB} {
		if !kind.IsDatabase() {
			t.Fatalf("%s 不是数据库类型", kind)
		}
	}
	for _, kind := range []Kind{KindSSH, "", "oracle"} {
		if kind.IsDatabase() {
			t.Fatalf("%q 被当成了数据库类型", kind)
		}
	}
}

func TestDatabaseNameValidation(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		name string
	}{
		{KindMySQL, ""},
		{KindMySQL, "app"},
		{KindMySQL, "a_b$1"},
		{KindMySQL, strings.Repeat("a", 64)},
		{KindPostgres, "app"},
		{KindPostgres, strings.Repeat("a", 63)},
		{KindMSSQL, "app"},
		{KindMSSQL, strings.Repeat("a", 128)},
		{KindRedis, "0"},
		{KindRedis, "255"},
		{KindRedis, "db3"},
		{KindMongoDB, "app-1"},
		{KindMongoDB, "a_b"},
	} {
		if err := ValidateDatabaseName(tc.kind, tc.name); err != nil {
			t.Fatalf("%s 库名 %q 被拒: %v", tc.kind, tc.name, err)
		}
	}
	for _, tc := range []struct {
		kind Kind
		name string
	}{
		{KindMySQL, "a/b"},
		{KindMySQL, "a.b"},
		{KindMySQL, "`app`"},
		{KindMySQL, "app'"},
		{KindMySQL, strings.Repeat("a", 65)},
		{KindPostgres, strings.Repeat("a", 64)},
		{KindPostgres, `"app"`},
		{KindMSSQL, strings.Repeat("a", 129)},
		{KindMSSQL, "[app]"},
		{KindRedis, "abc"},
		{KindRedis, "-1"},
		{KindRedis, "256"},
		{KindRedis, "db256"},
		{KindMongoDB, "a.b"},
		{KindMongoDB, "a/b"},
		{KindMongoDB, strings.Repeat("a", 65)},
		{KindSSH, "app"},
	} {
		err := ValidateDatabaseName(tc.kind, tc.name)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "database") {
			t.Fatalf("%s 库名 %q 未被点名拒绝: %v", tc.kind, tc.name, err)
		}
	}
}

func TestBrowseTargetValidation(t *testing.T) {
	for _, tc := range []struct {
		kind   Kind
		target BrowseTarget
	}{
		{KindMySQL, BrowseTarget{Database: "app", Name: "users"}},
		{KindPostgres, BrowseTarget{Database: "app", Schema: "public", Name: "users"}},
		{KindMSSQL, BrowseTarget{Database: "app", Schema: "dbo", Name: "users"}},
		{KindMongoDB, BrowseTarget{Database: "app", Name: "users.v2"}},
		{KindRedis, BrowseTarget{Database: "0", Name: "user:*"}},
		{KindRedis, BrowseTarget{Name: ""}},
	} {
		if err := tc.target.Validate(tc.kind); err != nil {
			t.Fatalf("%s 目标 %+v 被拒: %v", tc.kind, tc.target, err)
		}
	}
	for _, tc := range []struct {
		kind   Kind
		target BrowseTarget
	}{
		{KindMySQL, BrowseTarget{Database: "app", Schema: "public", Name: "users"}},
		{KindMySQL, BrowseTarget{Database: "app", Name: "users; DROP TABLE x"}},
		{KindMySQL, BrowseTarget{Database: "app", Name: "`users`"}},
		{KindMySQL, BrowseTarget{Database: "app", Name: "../users"}},
		{KindMySQL, BrowseTarget{Database: "a/b", Name: "users"}},
		{KindMySQL, BrowseTarget{Database: "app", Name: strings.Repeat("a", 65)}},
		{KindPostgres, BrowseTarget{Database: "app", Schema: "public", Name: `"users"`}},
		{KindPostgres, BrowseTarget{Database: "app", Schema: "pub lic", Name: "users"}},
		{KindMSSQL, BrowseTarget{Database: "app", Name: "[users]"}},
		{KindMongoDB, BrowseTarget{Database: "app", Schema: "public", Name: "users"}},
		{KindMongoDB, BrowseTarget{Database: "app", Name: "../x"}},
		{KindRedis, BrowseTarget{Schema: "x", Name: "user:*"}},
		{KindRedis, BrowseTarget{Name: strings.Repeat("x", 201)}},
		{KindRedis, BrowseTarget{Name: "a\nb"}},
	} {
		err := tc.target.Validate(tc.kind)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s 目标 %+v 未被拒: %v", tc.kind, tc.target, err)
		}
	}
}

func TestDBRequestValidation(t *testing.T) {
	ssh := DBRequest{Connection: mustConnection(t, manualSpec()), Credential: Credential{Password: "x"}}
	if err := ssh.Validate(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "kind") {
		t.Fatalf("SSH 连接被数据库客户端接受: %v", err)
	}
	req := dbRequest(t, KindMySQL)
	req.Credential = Credential{}
	if err := req.Validate(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "credential.password") {
		t.Fatalf("空口令未被点名拒绝: %v", err)
	}
	if err := dbRequest(t, KindMySQL).Validate(); err != nil {
		t.Fatalf("合法请求被拒: %v", err)
	}
}

func TestResolveDatabase(t *testing.T) {
	req := dbRequest(t, KindMySQL)
	for _, tc := range []struct{ given, want string }{{"", "app"}, {"other", "other"}} {
		got, err := req.ResolveDatabase(tc.given)
		if err != nil || got != tc.want {
			t.Fatalf("ResolveDatabase(%q) = %q, %v", tc.given, got, err)
		}
	}

	spec := dbSpec(KindMySQL)
	spec.Database = ""
	req.Connection = mustConnection(t, spec)
	if _, err := req.ResolveDatabase(""); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "database") {
		t.Fatalf("空库名未被点名拒绝: %v", err)
	}
	if _, err := req.ResolveDatabase("a/b"); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "database") {
		t.Fatalf("非法库名未被点名拒绝: %v", err)
	}
}

func TestProbeDatabaseDispatch(t *testing.T) {
	req := dbRequest(t, KindMySQL)
	f := resetFake(t, KindMySQL)
	f.version = "8.4.0"
	version, err := ProbeDatabase(context.Background(), req)
	if err != nil || version != "8.4.0" || f.calls != 1 {
		t.Fatalf("ProbeDatabase = %q, %v (calls=%d)", version, err, f.calls)
	}
	f.err = &ProbeError{Failure: ProbeFailureAuth, Err: errors.New("denied")}
	if _, err := ProbeDatabase(context.Background(), req); !errors.As(err, new(*ProbeError)) {
		t.Fatalf("探测错误没有保留分类: %v", err)
	}
}

func TestDBRequestConnectionTo(t *testing.T) {
	req := dbRequest(t, KindMySQL)
	same, err := req.ConnectionTo("app")
	if err != nil || same.Database() != "app" {
		t.Fatalf("同库连接不对: %v", err)
	}
	other, err := req.ConnectionTo("other")
	if err != nil || other.Database() != "other" || other.Host() != req.Connection.Host() {
		t.Fatalf("切库连接不对: %+v %v", other.Spec(), err)
	}
	if _, err := req.ConnectionTo("a/b"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法库名被接受: %v", err)
	}
}

func TestClampBrowse(t *testing.T) {
	for _, tc := range []struct {
		limit, offset, wantLimit, wantOffset int
		clamped                              bool
	}{
		{0, 0, DefaultBrowseLimit, 0, false},
		{-1, -5, DefaultBrowseLimit, 0, false},
		{10, 5, 10, 5, false},
		{BrowseRowCap, 0, BrowseRowCap, 0, false},
		{BrowseRowCap + 1, 0, BrowseRowCap, 0, true},
	} {
		limit, offset, clamped := ClampBrowse(tc.limit, tc.offset)
		if limit != tc.wantLimit || offset != tc.wantOffset || clamped != tc.clamped {
			t.Fatalf("ClampBrowse(%d,%d) = %d,%d,%v; want %d,%d,%v",
				tc.limit, tc.offset, limit, offset, clamped, tc.wantLimit, tc.wantOffset, tc.clamped)
		}
	}
}

func TestTruncateCell(t *testing.T) {
	if text, truncated := TruncateCell("short"); text != "short" || truncated {
		t.Fatalf("短文本被改: %q %v", text, truncated)
	}
	if text, truncated := TruncateCell("a\x00b"); text != "ab" || truncated {
		t.Fatalf("NUL 未被去掉: %q %v", text, truncated)
	}
	long := strings.Repeat("a", BrowseCellCap+10)
	text, truncated := TruncateCell(long)
	if !truncated || !strings.HasSuffix(text, "…") || len(text) != BrowseCellCap+len("…") {
		t.Fatalf("长文本截断不对: len=%d truncated=%v", len(text), truncated)
	}
	multibyte := strings.Repeat("界", BrowseCellCap)
	text, truncated = TruncateCell(multibyte)
	if !truncated || !utf8.ValidString(text) || strings.ContainsRune(text, utf8.RuneError) {
		t.Fatalf("多字节截断破坏了 UTF-8: %q", text)
	}
}

func TestDBDispatch(t *testing.T) {
	ctx := context.Background()
	req := dbRequest(t, KindMySQL)

	f := resetFake(t, KindMySQL)
	if _, err := Databases(ctx, req); err != nil {
		t.Fatal(err)
	}
	if f.calls != 1 || f.lastRequest.Connection.Kind() != KindMySQL {
		t.Fatalf("Databases 没有把请求交给驱动: %+v", f.lastRequest)
	}

	pg := resetFake(t, KindPostgres)
	pgReq := dbRequest(t, KindPostgres)
	if _, err := Tables(ctx, pgReq, "", "public"); err != nil {
		t.Fatal(err)
	}
	if pg.lastDatabase != "app" || pg.lastSchema != "public" {
		t.Fatalf("Tables 没有解析库名: %q %q", pg.lastDatabase, pg.lastSchema)
	}
	if _, err := Tables(ctx, pgReq, "other", ""); err != nil || pg.lastDatabase != "other" {
		t.Fatalf("Tables 没有使用显式库名: %q %v", pg.lastDatabase, err)
	}

	mssql := resetFake(t, KindMSSQL)
	if _, err := Columns(ctx, dbRequest(t, KindMSSQL), "app", "dbo", "users"); err != nil {
		t.Fatal(err)
	}
	if mssql.lastDatabase != "app" || mssql.lastSchema != "dbo" || mssql.lastTable != "users" {
		t.Fatalf("Columns 参数不对: %+v", mssql)
	}

	mysql := resetFake(t, KindMySQL)
	result, err := Browse(ctx, req, BrowseTarget{Database: "app", Name: "users"}, BrowseRowCap+50, -1)
	if err != nil {
		t.Fatal(err)
	}
	if mysql.lastLimit != BrowseRowCap || mysql.lastOffset != 0 {
		t.Fatalf("Browse 没有收口分页: %d %d", mysql.lastLimit, mysql.lastOffset)
	}
	if !strings.Contains(result.Note, "上限") {
		t.Fatalf("Browse 没有说明已按上限: %q", result.Note)
	}

	sqlFake := resetFake(t, KindPostgres)
	if _, err := ReadOnlyQuery(ctx, dbRequest(t, KindPostgres), "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if sqlFake.lastText != "SELECT 1" {
		t.Fatalf("ReadOnlyQuery 没有传原文: %q", sqlFake.lastText)
	}

	before := mysql.calls
	if _, err := Browse(ctx, req, BrowseTarget{Database: "app", Name: "users; DROP"}, 10, 0); !errors.Is(err, ErrInvalid) || mysql.calls != before {
		t.Fatalf("非法目标被交给驱动: %v", err)
	}
}

func TestExecuteQueryDispatchesOneStatement(t *testing.T) {
	sqlFake := resetFake(t, KindPostgres)
	sqlFake.execute = &QueryResult{ReadOnly: false, Affected: 2, Note: "写操作完成，影响 2 行"}
	got, err := ExecuteQuery(context.Background(), dbRequest(t, KindPostgres), "UPDATE t SET a=1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ReadOnly || got.Affected != 2 {
		t.Fatalf("写回执不对: %+v", got)
	}
	if sqlFake.lastText != "UPDATE t SET a=1" {
		t.Fatalf("ExecuteQuery 没有传原文: %q", sqlFake.lastText)
	}
}

func TestNonSQLKindsRejectQuery(t *testing.T) {
	for _, kind := range []Kind{KindRedis, KindMongoDB} {
		if _, err := ReadOnlyQuery(context.Background(), dbRequest(t, kind), "SELECT 1"); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("%s 的 SQL 查询没有如实报不支持: %v", kind, err)
		}
		if _, err := ExecuteQuery(context.Background(), dbRequest(t, kind), "SELECT 1"); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("%s 的 ExecuteQuery 没有如实报不支持: %v", kind, err)
		}
	}
}

func TestDBDriverMissing(t *testing.T) {
	_, err := Databases(context.Background(), dbRequest(t, KindMongoDB))
	if !errors.Is(err, ErrDriverMissing) || !strings.Contains(err.Error(), "mongodb") {
		t.Fatalf("未注册驱动没有如实报错: %v", err)
	}
}

func TestRegisterDBDriverPanics(t *testing.T) {
	t.Run("non database kind", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("SSH 类型被注册为数据库驱动")
			}
		}()
		RegisterDBDriver(&fakeDriver{kind: KindSSH})
	})
	t.Run("duplicate kind", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("重复注册没有 panic")
			}
		}()
		RegisterDBDriver(&fakeDriver{kind: KindMySQL})
	})
}

func TestConnectionWithDatabase(t *testing.T) {
	c := mustConnection(t, dbSpec(KindMySQL))
	other, err := c.WithDatabase("other")
	if err != nil || other.Database() != "other" || other.Host() != c.Host() {
		t.Fatalf("WithDatabase 结果不对: %+v %v", other.Spec(), err)
	}
	if _, err := c.WithDatabase("a/b"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法库名被接受: %v", err)
	}
	ssh := mustConnection(t, manualSpec())
	if _, err := ssh.WithDatabase("app"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SSH 连接接受了库名: %v", err)
	}
}

func TestConnectionDatabaseRules(t *testing.T) {
	for _, tc := range []struct {
		kind     Kind
		database string
	}{
		{KindMySQL, "a/b"},
		{KindPostgres, `"app"`},
		{KindMSSQL, "[app]"},
		{KindRedis, "abc"},
		{KindMongoDB, "a.b"},
	} {
		spec := dbSpec(tc.kind)
		spec.Database = tc.database
		if _, err := NewConnection(spec); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "database") {
			t.Fatalf("%s 库名 %q 未被点名拒绝: %v", tc.kind, tc.database, err)
		}
	}
}

func TestDBRequestStringRedacted(t *testing.T) {
	out := fmt.Sprintf("%+v", dbRequest(t, KindMySQL))
	if strings.Contains(out, "secret") {
		t.Fatalf("请求打印泄露了口令: %s", out)
	}
}
