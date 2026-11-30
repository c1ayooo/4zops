package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zops/internal/sshtest"
	"github.com/c1ayooo/4zops/ops"
	"github.com/pkg/sftp"
)

// fakeDB stands in for a registered driver; its fields are reset per test.
type fakeDB struct {
	version string
	err     error
	catalog *ops.Catalog
	rows    *ops.BrowseResult
	query   *ops.QueryResult
}

var fakeDBInstance = &fakeDB{}

func (f *fakeDB) Kind() ops.Kind { return ops.KindPostgres }

func (f *fakeDB) Probe(context.Context, ops.DBRequest) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.version, nil
}

func (f *fakeDB) Databases(context.Context, ops.DBRequest) (*ops.Catalog, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.catalog != nil {
		return f.catalog, nil
	}
	return &ops.Catalog{Level: ops.CatalogLevelDatabases}, nil
}

func (f *fakeDB) Tables(context.Context, ops.DBRequest, string, string) (*ops.Catalog, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &ops.Catalog{Level: ops.CatalogLevelTables}, nil
}

func (f *fakeDB) Columns(context.Context, ops.DBRequest, string, string, string) (*ops.Catalog, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &ops.Catalog{Level: ops.CatalogLevelColumns}, nil
}

func (f *fakeDB) Browse(context.Context, ops.DBRequest, ops.BrowseTarget, int, int) (*ops.BrowseResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.rows != nil {
		return f.rows, nil
	}
	return &ops.BrowseResult{}, nil
}

func (f *fakeDB) ReadOnlyQuery(context.Context, ops.DBRequest, string) (*ops.BrowseResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &ops.BrowseResult{}, nil
}

func (f *fakeDB) Execute(context.Context, ops.DBRequest, string) (*ops.QueryResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.query != nil {
		return f.query, nil
	}
	return &ops.QueryResult{ReadOnly: true, Rows: &ops.BrowseResult{}}, nil
}

func TestMain(m *testing.M) {
	ops.RegisterDBDriver(fakeDBInstance)
	os.Exit(m.Run())
}

type dialerFunc func(context.Context, string, string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func directDialer() ops.Dialer { return dialerFunc((&net.Dialer{}).DialContext) }

func sshTask(t *testing.T, fixture *sshtest.Server, fingerprint, password string) Task {
	t.Helper()
	host, port, err := net.SplitHostPort(fixture.Address)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return Task{
		RequestID: "probe-1",
		Op:        OpProbe,
		Connection: ops.ConnectionSpec{
			Kind: ops.KindSSH, Host: host, Port: p, Username: "fixture",
			Auth: ops.AuthPassword, Fingerprint: fingerprint,
			Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
		},
		Credential: Credential{Password: password},
	}
}

func dbTask(t *testing.T, kind ops.Kind) Task {
	t.Helper()
	port := ops.DefaultPort(kind)
	if port == 0 {
		port = 5432
	}
	return Task{
		RequestID: "probe-db",
		Op:        OpProbe,
		Connection: ops.ConnectionSpec{
			Kind: kind, Host: "db.example.test", Port: port, Username: "reader",
			Auth: ops.AuthPassword, Database: "app",
			Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
		},
		Credential: Credential{Password: "secret-password"},
	}
}

func fileTask(t *testing.T, fixture *sshtest.Server, op Op, path, target string) Task {
	t.Helper()
	task := sshTask(t, fixture, fixture.Fingerprint, fixture.Password)
	task.RequestID = "file-" + string(op)
	task.Op = op
	task.Path = path
	task.Target = target
	return task
}

func TestTaskValidationForFileOps(t *testing.T) {
	base := Task{
		RequestID: "file-task", Op: OpListDir, Path: "/tmp",
		Connection: ops.ConnectionSpec{
			Kind: ops.KindSSH, Host: "host.example.test", Port: 22, Username: "reader",
			Auth: ops.AuthPassword, Fingerprint: "SHA256:" + strings.Repeat("a", 43),
			Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
		},
		Credential: Credential{Password: "secret"},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("合法文件任务被拒: %v", err)
	}
	for _, mutate := range []func(*Task){
		func(task *Task) { task.Path = "" },
		func(task *Task) { task.Path = "relative" },
		func(task *Task) { task.Target = "/other" },
		func(task *Task) { task.Op = OpRename },
		func(task *Task) { task.Op = OpRename; task.Target = "relative" },
		func(task *Task) { task.Statement = "SELECT 1" },
		func(task *Task) { task.Catalog = &CatalogRequest{Level: ops.CatalogLevelDatabases} },
	} {
		task := base
		mutate(&task)
		if err := task.Validate(); err == nil {
			t.Fatalf("非法文件任务被接受: %+v", task)
		}
	}
}

func TestRunFileOperations(t *testing.T) {
	fixture := sshtest.Start(t)
	mkdir := fileTask(t, fixture, OpMkdir, "/ops07", "")
	if receipt := Run(context.Background(), mkdir, directDialer()); !receipt.OK {
		t.Fatalf("建目录失败: %+v", receipt)
	}
	list := fileTask(t, fixture, OpListDir, "/ops07", "")
	receipt := Run(context.Background(), list, directDialer())
	if !receipt.OK || receipt.Listing == nil || receipt.Listing.Path != "/ops07" {
		t.Fatalf("列目录回执不对: %+v", receipt)
	}
	rename := fileTask(t, fixture, OpRename, "/ops07", "/ops07-renamed")
	if receipt := Run(context.Background(), rename, directDialer()); !receipt.OK {
		t.Fatalf("重命名失败: %+v", receipt)
	}
	remove := fileTask(t, fixture, OpDelete, "/ops07-renamed", "")
	if receipt := Run(context.Background(), remove, directDialer()); !receipt.OK {
		t.Fatalf("删除失败: %+v", receipt)
	}
	missing := fileTask(t, fixture, OpListDir, "/missing", "")
	receipt = Run(context.Background(), missing, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeNotFound {
		t.Fatalf("不存在没有点名: %+v", receipt)
	}
}

func TestRunFileDeleteRefusesNonEmpty(t *testing.T) {
	fixture := sshtest.Start(t)
	mkdir := fileTask(t, fixture, OpMkdir, "/full", "")
	if receipt := Run(context.Background(), mkdir, directDialer()); !receipt.OK {
		t.Fatalf("建目录失败: %+v", receipt)
	}
	// Create a file through the fixture's in-memory SFTP server.
	host, port, _ := net.SplitHostPort(fixture.Address)
	p, _ := strconv.Atoi(port)
	connection, err := ops.NewConnection(ops.ConnectionSpec{
		Kind: ops.KindSSH, Host: host, Port: p, Username: "fixture", Auth: ops.AuthPassword,
		Fingerprint: fixture.Fingerprint, Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := ops.Dial(context.Background(), directDialer(), connection, ops.Credential{Password: fixture.Password})
	if err != nil {
		t.Fatal(err)
	}
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	handle, err := sftpClient.Create("/full/inside.txt")
	if err != nil {
		sftpClient.Close()
		client.Close()
		t.Fatal(err)
	}
	_ = handle.Close()
	_ = sftpClient.Close()
	_ = client.Close()

	remove := fileTask(t, fixture, OpDelete, "/full", "")
	receipt := Run(context.Background(), remove, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeNotEmpty {
		t.Fatalf("非空目录没有点名: %+v", receipt)
	}
	if !strings.Contains(receipt.Error.Message, "递归") {
		t.Fatalf("非空目录的错误没有说清后果: %q", receipt.Error.Message)
	}
}

func TestRunFileInvalidPathAndWrongKind(t *testing.T) {
	fixture := sshtest.Start(t)
	bad := fileTask(t, fixture, OpMkdir, "relative", "")
	receipt := Run(context.Background(), bad, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeInvalid {
		t.Fatalf("相对路径没有被拒: %+v", receipt)
	}
	db := dbTask(t, ops.KindPostgres)
	db.Op = OpListDir
	db.Path = "/"
	receipt = Run(context.Background(), db, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeUnsupportedKind {
		t.Fatalf("数据库连接上的文件操作没有如实拒绝: %+v", receipt)
	}
}

func TestRunFileRequiresTrustedHost(t *testing.T) {
	fixture := sshtest.Start(t)
	task := fileTask(t, fixture, OpMkdir, "/ops07", "")
	task.Connection.Fingerprint = ""
	receipt := Run(context.Background(), task, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeTrustChanged {
		t.Fatalf("未信任主机没有拒绝文件操作: %+v", receipt)
	}
}

func TestRunProbeSSHFirstTrustAndTrusted(t *testing.T) {
	fixture := sshtest.Start(t)
	first := sshTask(t, fixture, "", fixture.Password)
	receipt := Run(context.Background(), first, directDialer())
	if !receipt.OK || receipt.Fingerprint != fixture.Fingerprint || receipt.Trust != TrustFirstTrust {
		t.Fatalf("首次信任回执不对: %+v", receipt)
	}
	trusted := sshTask(t, fixture, fixture.Fingerprint, fixture.Password)
	receipt = Run(context.Background(), trusted, directDialer())
	if !receipt.OK || receipt.Trust != TrustTrusted || receipt.Fingerprint != fixture.Fingerprint {
		t.Fatalf("已信任回执不对: %+v", receipt)
	}
}

func TestRunProbeSSHChangedFingerprint(t *testing.T) {
	fixture := sshtest.Start(t)
	changed := sshTask(t, fixture, "SHA256:"+strings.Repeat("a", 43), fixture.Password)
	receipt := Run(context.Background(), changed, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeTrustChanged {
		t.Fatalf("指纹变化没有点名: %+v", receipt)
	}
	if !strings.Contains(receipt.Error.Message, "主机指纹变了") {
		t.Fatalf("指纹变化文案不对: %q", receipt.Error.Message)
	}
}

func TestRunProbeSSHAuthFailure(t *testing.T) {
	fixture := sshtest.Start(t)
	task := sshTask(t, fixture, fixture.Fingerprint, "wrong-password")
	receipt := Run(context.Background(), task, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeAuth {
		t.Fatalf("认证失败没有点名: %+v", receipt)
	}
}

func TestRunProbeSSHNetworkFailure(t *testing.T) {
	task := Task{
		RequestID: "probe-net",
		Op:        OpProbe,
		Connection: ops.ConnectionSpec{
			Kind: ops.KindSSH, Host: "127.0.0.1", Port: 1, Username: "fixture",
			Auth: ops.AuthPassword, Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
		},
		Credential: Credential{Password: "x"},
	}
	failing := dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}
	})
	receipt := Run(context.Background(), task, failing)
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeNetwork {
		t.Fatalf("网络失败没有点名: %+v", receipt)
	}
}

func TestRunProbeDatabaseVersion(t *testing.T) {
	fakeDBInstance.err = nil
	fakeDBInstance.version = "16.4"
	receipt := Run(context.Background(), dbTask(t, ops.KindPostgres), nil)
	if !receipt.OK || receipt.Version != "16.4" {
		t.Fatalf("数据库版本回执不对: %+v", receipt)
	}
}

func TestRunProbeDatabaseAuthFailure(t *testing.T) {
	fakeDBInstance.err = &ops.ProbeError{Failure: ops.ProbeFailureAuth, Err: errors.New("denied")}
	receipt := Run(context.Background(), dbTask(t, ops.KindPostgres), nil)
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeAuth {
		t.Fatalf("数据库认证失败没有点名: %+v", receipt)
	}
}

func TestRunProbeDatabaseDriverMissing(t *testing.T) {
	receipt := Run(context.Background(), dbTask(t, ops.KindMySQL), nil)
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeDriverMissing {
		t.Fatalf("未注册驱动没有点名: %+v", receipt)
	}
}

func TestRunProbeExpired(t *testing.T) {
	task := dbTask(t, ops.KindPostgres)
	task.NotAfter = time.Now().Add(-time.Minute)
	receipt := Run(context.Background(), task, nil)
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeExpired {
		t.Fatalf("过期任务没有点名: %+v", receipt)
	}
}

func TestTaskValidation(t *testing.T) {
	valid := dbTask(t, ops.KindPostgres)
	if err := valid.Validate(); err != nil {
		t.Fatalf("合法任务被拒: %v", err)
	}
	for _, mutate := range []func(*Task){
		func(task *Task) { task.RequestID = "" },
		func(task *Task) { task.Op = "catalog" },
		func(task *Task) { task.Connection.Host = "" },
		func(task *Task) { task.Credential = Credential{} },
	} {
		task := valid
		mutate(&task)
		if err := task.Validate(); err == nil {
			t.Fatalf("非法任务被接受: %+v", task)
		}
	}
}

func TestOpListMatchesValid(t *testing.T) {
	for _, word := range strings.Split(OpList, "|") {
		if !Op(word).Valid() {
			t.Fatalf("usage word %q is not accepted by Valid", word)
		}
	}
}

func TestRunCatalogLevels(t *testing.T) {
	for _, level := range []ops.CatalogLevel{ops.CatalogLevelDatabases, ops.CatalogLevelTables, ops.CatalogLevelColumns} {
		*fakeDBInstance = fakeDB{}
		task := dbTask(t, ops.KindPostgres)
		task.Op = OpCatalog
		catalog := &CatalogRequest{Level: level, Database: "app", Schema: "public"}
		if level == ops.CatalogLevelColumns {
			catalog.Table = "users"
		}
		task.Catalog = catalog
		receipt := Run(context.Background(), task, directDialer())
		if !receipt.OK || receipt.Catalog == nil || receipt.Catalog.Level != level {
			t.Fatalf("%s 目录回执不对: %+v", level, receipt)
		}
	}
	*fakeDBInstance = fakeDB{}
	task := dbTask(t, ops.KindPostgres)
	task.Op = OpCatalog
	task.Catalog = &CatalogRequest{Level: "unknown"}
	receipt := Run(context.Background(), task, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeInvalid {
		t.Fatalf("未知目录层级没有点名: %+v", receipt)
	}
}

func TestRunBrowseReturnsRows(t *testing.T) {
	*fakeDBInstance = fakeDB{rows: &ops.BrowseResult{Columns: []string{"id"}, Rows: [][]string{{"1"}}}}
	task := dbTask(t, ops.KindPostgres)
	task.Op = OpBrowse
	task.Browse = &ops.BrowseTarget{Database: "app", Name: "users"}
	receipt := Run(context.Background(), task, directDialer())
	if !receipt.OK || receipt.Rows == nil || len(receipt.Rows.Rows) != 1 {
		t.Fatalf("浏览回执不对: %+v", receipt)
	}
}

func TestRunQueryReadAndWrite(t *testing.T) {
	*fakeDBInstance = fakeDB{query: &ops.QueryResult{ReadOnly: true, Rows: &ops.BrowseResult{Columns: []string{"n"}, Rows: [][]string{{"1"}}}}}
	task := dbTask(t, ops.KindPostgres)
	task.Op = OpQuery
	task.Statement = "SELECT 1"
	receipt := Run(context.Background(), task, directDialer())
	if !receipt.OK || receipt.Query == nil || !receipt.Query.ReadOnly || receipt.Query.Rows == nil {
		t.Fatalf("只读查询回执不对: %+v", receipt)
	}

	*fakeDBInstance = fakeDB{query: &ops.QueryResult{Affected: 3}}
	writeSpec := task.Connection
	writeSpec.AllowWrite = true
	task.Connection = writeSpec
	receipt = Run(context.Background(), task, directDialer())
	if !receipt.OK || receipt.Query == nil || receipt.Query.ReadOnly || receipt.Query.Affected != 3 {
		t.Fatalf("写查询回执不对: %+v", receipt)
	}
}

func TestRunQueryFailureCodes(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{fmt.Errorf("%w: 没有打开写操作", ops.ErrReadOnly), CodeWriteDisabled},
		{&ops.QueryError{Failure: ops.QueryFailureDatabase}, CodeDatabaseMissing},
		{&ops.QueryError{Failure: ops.QueryFailurePermission}, CodePermission},
		{&ops.QueryError{Failure: ops.QueryFailureSyntax}, CodeSyntax},
		{&ops.QueryError{Failure: ops.QueryFailureTimeout}, CodeTimeout},
		{&ops.QueryError{Failure: ops.QueryFailureNetwork}, CodeNetwork},
		{&ops.QueryError{Failure: ops.QueryFailureFailed}, CodeQueryFailed},
	} {
		*fakeDBInstance = fakeDB{err: tc.err}
		task := dbTask(t, ops.KindPostgres)
		task.Op = OpQuery
		task.Statement = "SELECT 1"
		receipt := Run(context.Background(), task, directDialer())
		if receipt.OK || receipt.Error == nil || receipt.Error.Code != tc.code {
			t.Fatalf("查询错误 %v 的回执 = %+v, want %s", tc.err, receipt, tc.code)
		}
	}
}

func TestRunCatalogFailureIsNamed(t *testing.T) {
	*fakeDBInstance = fakeDB{err: &ops.QueryError{Failure: ops.QueryFailureDatabase}}
	task := dbTask(t, ops.KindPostgres)
	task.Op = OpCatalog
	task.Catalog = &CatalogRequest{Level: ops.CatalogLevelDatabases}
	receipt := Run(context.Background(), task, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeDatabaseMissing {
		t.Fatalf("目录的库不存在没有点名: %+v", receipt)
	}
}

func TestRunDatabaseOpOnSSHIsUnsupported(t *testing.T) {
	fixture := sshtest.Start(t)
	task := sshTask(t, fixture, fixture.Fingerprint, fixture.Password)
	task.Op = OpQuery
	task.Statement = "SELECT 1"
	receipt := Run(context.Background(), task, directDialer())
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != CodeUnsupportedKind {
		t.Fatalf("SSH 上的数据库操作没有如实拒绝: %+v", receipt)
	}
}

func TestTaskValidationPerOp(t *testing.T) {
	base := dbTask(t, ops.KindPostgres)
	for _, mutate := range []func(*Task){
		func(task *Task) { task.Op = OpCatalog; task.Catalog = nil },
		func(task *Task) { task.Op = OpCatalog; task.Catalog = &CatalogRequest{Level: ops.CatalogLevelColumns} },
		func(task *Task) { task.Op = OpBrowse; task.Browse = nil },
		func(task *Task) {
			task.Op = OpBrowse
			task.Browse = &ops.BrowseTarget{Name: "users; DROP"}
			task.Credential = Credential{Password: "secret-password"}
		},
		func(task *Task) { task.Op = OpQuery; task.Statement = "" },
		func(task *Task) { task.Op = OpQuery; task.Statement = strings.Repeat("x", MaxStatementBytes+1) },
	} {
		task := base
		mutate(&task)
		if err := task.Validate(); err == nil {
			t.Fatalf("非法任务被接受: %+v", task)
		}
	}
}

func TestReceiptNeverCarriesTheCredential(t *testing.T) {
	fixture := sshtest.Start(t)
	task := sshTask(t, fixture, fixture.Fingerprint, "wrong-password")
	receipt := Run(context.Background(), task, directDialer())
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "wrong-password") || strings.Contains(string(raw), "secret-password") {
		t.Fatalf("回执泄露了凭据: %s", raw)
	}
	if receipt.Error != nil && strings.Contains(receipt.Error.Message, "wrong-password") {
		t.Fatalf("错误文案泄露了凭据: %q", receipt.Error.Message)
	}
}
