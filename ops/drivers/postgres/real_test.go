package postgres

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/c1ayooo/4zops/ops"
)

func TestMain(m *testing.M) {
	ops.RegisterDBDriver(Driver())
	os.Exit(m.Run())
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func realRequest(t *testing.T) (ops.Connection, ops.Credential) {
	t.Helper()
	host := os.Getenv("OPS02_POSTGRES_HOST")
	if host == "" {
		t.Skip("设置 OPS02_POSTGRES_HOST/PORT/USER/PASSWORD/DATABASE 后运行真实 PostgreSQL 用例")
	}
	port := 5432
	if raw := os.Getenv("OPS02_POSTGRES_PORT"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			t.Fatalf("OPS02_POSTGRES_PORT=%q: %v", raw, err)
		}
		port = value
	}
	spec := ops.ConnectionSpec{
		Kind: ops.KindPostgres, Host: host, Port: port,
		Username: envOr("OPS02_POSTGRES_USER", "postgres"),
		Auth:     ops.AuthPassword,
		Database: envOr("OPS02_POSTGRES_DATABASE", "ops02"),
		Source:   ops.Source{Kind: ops.SourceManual, Operator: "ops02"},
	}
	connection, err := ops.NewConnection(spec)
	if err != nil {
		t.Fatal(err)
	}
	credential := ops.Credential{Password: os.Getenv("OPS02_POSTGRES_PASSWORD")}
	if err := ops.Validate(spec, credential); err != nil {
		t.Fatal(err)
	}
	return connection, credential
}

func TestRealPostgres(t *testing.T) {
	connection, credential := realRequest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	setup, err := open(connection, credential, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close()
	table := "ops02_probe"
	for _, statement := range []string{
		"DROP TABLE IF EXISTS public." + table,
		"CREATE TABLE public." + table + " (id INT PRIMARY KEY, note TEXT)",
		"INSERT INTO public." + table + " VALUES (1,'alpha'),(2,'beta')",
	} {
		if _, err := setup.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	defer setup.ExecContext(context.Background(), "DROP TABLE IF EXISTS public."+table)

	req := ops.DBRequest{Connection: connection, Credential: credential}
	databases, err := ops.Databases(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !hasCatalogItem(databases.Items, connection.Database()) {
		t.Fatalf("数据库目录里没有 %q: %+v", connection.Database(), databases.Items)
	}
	tables, err := ops.Tables(ctx, req, "", "public")
	if err != nil {
		t.Fatal(err)
	}
	if !hasCatalogItem(tables.Items, table) {
		t.Fatalf("表目录里没有 %q: %+v", table, tables.Items)
	}
	columns, err := ops.Columns(ctx, req, "", "public", table)
	if err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"id", "note"} {
		if !hasCatalogItem(columns.Items, column) {
			t.Fatalf("列目录里没有 %q: %+v", column, columns.Items)
		}
	}
	browse, err := ops.Browse(ctx, req, ops.BrowseTarget{Schema: "public", Name: table}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(browse.Rows) != 2 {
		t.Fatalf("浏览行数 = %d, want 2: %+v", len(browse.Rows), browse)
	}
	query, err := ops.ReadOnlyQuery(ctx, req, "SELECT COUNT(*) FROM public."+table)
	if err != nil {
		t.Fatal(err)
	}
	if len(query.Rows) != 1 || query.Rows[0][0] != "2" {
		t.Fatalf("只读查询结果 = %+v", query.Rows)
	}
	for _, statement := range []string{
		"DROP TABLE public." + table,
		"DELETE FROM public." + table,
		"SELECT 1; DROP TABLE public." + table,
		"WITH x AS (DELETE FROM public." + table + " RETURNING id) SELECT * FROM x",
		"SELECT * INTO ops02_probe_copy FROM public." + table,
	} {
		if _, err := ops.ReadOnlyQuery(ctx, req, statement); !errors.Is(err, ops.ErrReadOnly) {
			t.Fatalf("写语句 %q 没有被拒绝: %v", statement, err)
		}
	}
	var count int
	if err := setup.QueryRowContext(ctx, "SELECT COUNT(*) FROM public."+table).Scan(&count); err != nil || count != 2 {
		t.Fatalf("写语句被执行了（行数 %d, %v）", count, err)
	}
	if _, err := ops.ExecuteQuery(ctx, req, "INSERT INTO public."+table+" VALUES (3,'gamma')"); !errors.Is(err, ops.ErrReadOnly) {
		t.Fatalf("ExecuteQuery 在写开关关闭时执行了写语句: %v", err)
	}
	writeSpec := connection.Spec()
	writeSpec.AllowWrite = true
	writeConnection, err := ops.NewConnection(writeSpec)
	if err != nil {
		t.Fatal(err)
	}
	writeReq := ops.DBRequest{Connection: writeConnection, Credential: credential}
	inserted, err := ops.ExecuteQuery(ctx, writeReq, "INSERT INTO public."+table+" VALUES (3,'gamma')")
	if err != nil || inserted.ReadOnly || inserted.Affected != 1 {
		t.Fatalf("打开写开关后插入失败: %+v %v", inserted, err)
	}
	updated, err := ops.ExecuteQuery(ctx, writeReq, "UPDATE public."+table+" SET note='delta' WHERE id=3")
	if err != nil || updated.Affected != 1 {
		t.Fatalf("写语句影响行数不对: %+v %v", updated, err)
	}
	after, err := ops.ExecuteQuery(ctx, req, "SELECT note FROM public."+table+" WHERE id=3")
	if err != nil || after.Rows == nil || len(after.Rows.Rows) != 1 || after.Rows.Rows[0][0] != "delta" {
		t.Fatalf("写入后读回不对: %+v %v", after, err)
	}
	_, err = ops.ExecuteQuery(ctx, req, "SELECT * FORM")
	var queryErr *ops.QueryError
	if !errors.As(err, &queryErr) || queryErr.Failure != ops.QueryFailureSyntax {
		t.Fatalf("只读语法错误没有分类: %v", err)
	}
	version, err := ops.ProbeDatabase(ctx, req)
	if err != nil || version == "" {
		t.Fatalf("探测版本失败: %q %v", version, err)
	}
	bad := req
	bad.Credential = ops.Credential{Password: "definitely-wrong"}
	_, err = ops.ProbeDatabase(ctx, bad)
	var probeErr *ops.ProbeError
	if !errors.As(err, &probeErr) || probeErr.Failure != ops.ProbeFailureAuth {
		t.Fatalf("错口令没有分类为认证失败: %v", err)
	}
	t.Logf("PostgreSQL 真库：version=%s databases=%d tables=%d columns=%d browse=%d rows query=%s",
		version, len(databases.Items), len(tables.Items), len(columns.Items), len(browse.Rows), query.Rows[0][0])
}

func hasCatalogItem(items []ops.CatalogItem, name string) bool {
	for _, item := range items {
		if item.Name == name {
			return true
		}
	}
	return false
}
