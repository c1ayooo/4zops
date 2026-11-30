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
	procbus "github.com/chainreactors/cyber/core/proc"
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
	e := &Extension{endpoint: egress.Disabled()}
	var out bytes.Buffer
	_, err := e.run(context.Background(), &coretool.Execution{Args: args, Stdout: &out})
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

func TestCommandRejectsNonControlSession(t *testing.T) {
	e := &Extension{endpoint: egress.Disabled(), sessions: procbus.NewManager()}
	var out bytes.Buffer
	if _, err := e.run(context.Background(), &coretool.Execution{ID: "model-session", Stdout: &out}); err != nil {
		t.Fatal(err)
	}
	var receipt probe.Receipt
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.OK || receipt.Error == nil || receipt.Error.Code != probe.CodeInvalid {
		t.Fatalf("非控制会话没有被拒绝: %+v", receipt)
	}
}

func TestCommandRejectsMissingArguments(t *testing.T) {
	for _, args := range [][]string{{}, {"probe"}, {"probe", "--task"}} {
		receipt, _ := runCommand(t, args...)
		if receipt.OK || receipt.Error == nil || receipt.Error.Code != probe.CodeInvalid {
			t.Fatalf("参数 %v 没有点名: %+v", args, receipt)
		}
	}
}
