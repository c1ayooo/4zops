package probe

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zops/internal/sshtest"
	"github.com/c1ayooo/4zops/ops"
)

// fakeDB stands in for a registered driver; its fields are reset per test.
type fakeDB struct {
	version string
	err     error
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
	return &ops.Catalog{}, nil
}

func (f *fakeDB) Tables(context.Context, ops.DBRequest, string, string) (*ops.Catalog, error) {
	return &ops.Catalog{}, nil
}

func (f *fakeDB) Columns(context.Context, ops.DBRequest, string, string, string) (*ops.Catalog, error) {
	return &ops.Catalog{}, nil
}

func (f *fakeDB) Browse(context.Context, ops.DBRequest, ops.BrowseTarget, int, int) (*ops.BrowseResult, error) {
	return &ops.BrowseResult{}, nil
}

func (f *fakeDB) ReadOnlyQuery(context.Context, ops.DBRequest, string) (*ops.BrowseResult, error) {
	return &ops.BrowseResult{}, nil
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
