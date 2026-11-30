package extension

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/chainreactors/cyber/core/egress"
	coretool "github.com/chainreactors/cyber/core/tool"

	"github.com/c1ayooo/4zops/internal/sshtest"
	"github.com/c1ayooo/4zops/ops"
	"github.com/c1ayooo/4zops/ops/probe"
)

func sshTask(t *testing.T, fixture *sshtest.Server) probe.Task {
	t.Helper()
	host, port, err := net.SplitHostPort(fixture.Address)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return probe.Task{
		RequestID: "ext-probe-1",
		Op:        probe.OpProbe,
		Connection: ops.ConnectionSpec{
			Kind: ops.KindSSH, Host: host, Port: p, Username: "fixture",
			Auth: ops.AuthPassword, Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
		},
		Credential: probe.Credential{Password: fixture.Password},
	}
}

func runCommand(t *testing.T, args ...string) (probe.Receipt, string) {
	t.Helper()
	return runCommandContext(t, coretool.WithOperatorCommand(context.Background()), args...)
}

func runCommandContext(t *testing.T, ctx context.Context, args ...string) (probe.Receipt, string) {
	t.Helper()
	e := &Extension{endpoint: egress.Disabled()}
	var out bytes.Buffer
	_, err := e.run(ctx, &coretool.Execution{Args: args, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	var receipt probe.Receipt
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
		t.Fatalf("回执不是 JSON: %v (%q)", err, out.String())
	}
	return receipt, out.String()
}

func TestCommandRunsTaskAndDeletesTicket(t *testing.T) {
	fixture := sshtest.Start(t)
	task := sshTask(t, fixture)
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "task.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	receipt, output := runCommand(t, "probe", "--task", path)
	if !receipt.OK || receipt.Fingerprint != fixture.Fingerprint || receipt.Trust != probe.TrustFirstTrust {
		t.Fatalf("回执不对: %+v", receipt)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("任务票据没有被删除: %v", err)
	}
	if strings.Contains(output, fixture.Password) {
		t.Fatalf("回执泄露了口令: %s", output)
	}
}

func TestCommandRemovesTicketBeforeItCanRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "task.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	receipt, _ := runCommand(t, "probe", "--task", path)
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != probe.CodeInvalid {
		t.Fatalf("坏任务没有点名: %+v", receipt)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("坏任务的票据没有被删除: %v", err)
	}
}

func TestCommandRejectsModelSession(t *testing.T) {
	// The gate is the engine's structural operator-command marker, not a
	// session title: a model bash execution never carries it, and no ID or
	// title string can stand in for it.
	e := &Extension{endpoint: egress.Disabled()}
	for _, id := range []string{"model-session", "4zrcin ops probe"} {
		var out bytes.Buffer
		if _, err := e.run(context.Background(), &coretool.Execution{ID: id, Stdout: &out}); err != nil {
			t.Fatal(err)
		}
		var receipt probe.Receipt
		if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
		if receipt.OK || receipt.Error == nil || receipt.Error.Code != probe.CodeInvalid {
			t.Fatalf("模型会话 %q 没有被拒绝: %+v", id, receipt)
		}
	}
}

func TestCommandRejectsModelFileOperation(t *testing.T) {
	fixture := sshtest.Start(t)
	task := sshTask(t, fixture)
	task.Op = probe.OpMkdir
	task.Path = "/ops07"
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "task.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	receipt, _ := runCommandContext(t, context.Background(), "mkdir", "--task", path)
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != probe.CodeInvalid {
		t.Fatalf("模型的会话执行了文件操作: %+v", receipt)
	}
}

func TestCommandRunsFileOperationForOperator(t *testing.T) {
	fixture := sshtest.Start(t)
	task := sshTask(t, fixture)
	task.Op = probe.OpMkdir
	task.Path = "/ops07"
	task.Connection.Fingerprint = fixture.Fingerprint
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "task.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	receipt, _ := runCommand(t, "mkdir", "--task", path)
	if !receipt.OK {
		t.Fatalf("操作员文件任务失败: %+v", receipt)
	}
}

func TestCommandUsageNamesEveryWord(t *testing.T) {
	receipt, _ := runCommand(t)
	if receipt.Error == nil || !strings.Contains(receipt.Error.Message, "mkdir") || !strings.Contains(receipt.Error.Message, "delete") {
		t.Fatalf("用法没有列出完整词表: %+v", receipt)
	}
}

func TestCommandRejectsMissingArguments(t *testing.T) {
	for _, args := range [][]string{{}, {"probe"}, {"probe", "--task"}, {"drop", "--task", "x"}} {
		receipt, _ := runCommand(t, args...)
		if receipt.OK || receipt.Error == nil {
			t.Fatalf("参数 %v 没有点名: %+v", args, receipt)
		}
	}
}

func TestCommandRejectsTaskOpMismatch(t *testing.T) {
	fixture := sshtest.Start(t)
	task := sshTask(t, fixture)
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "task.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	receipt, _ := runCommand(t, "query", "--task", path)
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != probe.CodeInvalid {
		t.Fatalf("命令行与任务不一致没有点名: %+v", receipt)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("不一致的任务票据没有被删除: %v", err)
	}
}
