package extension

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chainreactors/cyber/core/egress"
	procbus "github.com/chainreactors/cyber/core/proc"
	runtimeproc "github.com/chainreactors/utils/proc"

	"github.com/c1ayooo/4zops/internal/sshtest"
	"github.com/c1ayooo/4zops/ops"
	"github.com/c1ayooo/4zops/ops/probe"
)

func terminalTask(t *testing.T, fixture *sshtest.Server) probe.Task {
	t.Helper()
	host, port, err := net.SplitHostPort(fixture.Address)
	if err != nil {
		t.Fatal(err)
	}
	number, _ := strconv.Atoi(port)
	return probe.Task{
		RequestID: "term-1",
		Op:        probe.OpProbe,
		Connection: ops.ConnectionSpec{
			Kind: ops.KindSSH, Host: host, Port: number, Username: "fixture",
			Auth: ops.AuthPassword, Fingerprint: fixture.Fingerprint,
			Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
		},
		Credential: probe.Credential{Password: fixture.Password},
	}
}

func writeTerminalTicket(t *testing.T, task probe.Task) string {
	t.Helper()
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "terminal.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func terminalExtension(t *testing.T) (*Extension, *procbus.Manager) {
	t.Helper()
	manager := procbus.NewManager()
	t.Cleanup(func() { manager.Shutdown() })
	return &Extension{endpoint: egress.Disabled(), sessions: manager}, manager
}

func TestSSHTerminalOpenerCarriesInputOutputResize(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, manager := terminalExtension(t)
	task := terminalTask(t, fixture)
	path := writeTerminalTicket(t, task)
	opener := extension.TerminalOpener()
	result, err := opener(context.Background(), runtimeproc.OpenSpec{
		Kind: "ssh", Name: "ops-terminal", Cols: 80, Rows: 24, Args: []string{path},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Info.ID == "" || result.Info.Kind != "ssh" {
		t.Fatalf("会话信息不对: %+v", result.Info)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("终端任务票据没有被删除: %v", err)
	}
	if err := manager.Write(result.Info.ID, []byte("hello\r")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var output []byte
	for time.Now().Before(deadline) {
		output, _, err = manager.SnapshotBytes(result.Info.ID, 4096)
		if err == nil && strings.Contains(string(output), "hello") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(string(output), "hello") {
		t.Fatalf("SSH 输出没有回传: %q %v", output, err)
	}
	if err := manager.Resize(result.Info.ID, 120, 40); err != nil {
		t.Fatalf("窗口大小同步失败: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	for fixture.Resizes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fixture.Resizes.Load() == 0 {
		t.Fatal("目标没有收到窗口大小变化")
	}
	if err := manager.Kill(result.Info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Wait(context.Background(), result.Info.ID, 3*time.Second); err != nil {
		t.Fatalf("终止后的会话没有退出: %v", err)
	}
}

func TestSSHTerminalOpenerRefusesOverLimit(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, _ := terminalExtension(t)
	task := terminalTask(t, fixture)
	path := writeTerminalTicket(t, task)
	target := net.JoinHostPort(task.Connection.Host, strconv.Itoa(task.Connection.Port))
	extension.termActive = map[string]int{target: MaxSSHTerminals}
	_, err := extension.TerminalOpener()(context.Background(), runtimeproc.OpenSpec{
		Kind: "ssh", Name: "over-limit", Args: []string{path},
	})
	if err == nil || !strings.Contains(err.Error(), "忙") || !strings.Contains(err.Error(), target) {
		t.Fatalf("超限没有如实回答忙: %v", err)
	}
}

func TestSSHTerminalTicketMustBePrivateAndOneTime(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, _ := terminalExtension(t)
	task := terminalTask(t, fixture)
	path := writeTerminalTicket(t, task)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := extension.TerminalOpener()(context.Background(), runtimeproc.OpenSpec{
		Kind: "ssh", Name: "wide-ticket", Args: []string{path},
	}); err == nil || !strings.Contains(err.Error(), "权限") {
		t.Fatalf("过宽的票据没有被拒: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("被拒的票据没有被删除: %v", err)
	}
}

func TestSSHTerminalIdleClosesTheSession(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, manager := terminalExtension(t)
	extension.termIdle = 60 * time.Millisecond
	extension.termLive = 10 * time.Millisecond
	task := terminalTask(t, fixture)
	path := writeTerminalTicket(t, task)
	result, err := extension.TerminalOpener()(context.Background(), runtimeproc.OpenSpec{
		Kind: "ssh", Name: "idle-terminal", Cols: 80, Rows: 24, Args: []string{path},
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := manager.Wait(context.Background(), result.Info.ID, 3*time.Second)
	if err != nil {
		t.Fatalf("空闲会话没有关闭: %v", err)
	}
	if info.State == runtimeproc.StateRunning {
		t.Fatalf("空闲会话仍在运行: %+v", info)
	}
	if !strings.Contains(info.Reason, "空闲") {
		t.Fatalf("空闲关闭没有点名原因: %+v", info)
	}
}

func TestSSHTerminalAuthHappensBeforeTheSession(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, _ := terminalExtension(t)
	task := terminalTask(t, fixture)
	task.Credential.Password = "wrong-password"
	path := writeTerminalTicket(t, task)
	_, err := extension.TerminalOpener()(context.Background(), runtimeproc.OpenSpec{
		Kind: "ssh", Name: "bad-auth", Cols: 80, Rows: 24, Args: []string{path},
	})
	if err == nil {
		t.Fatal("错误口令建立出了终端会话")
	}
	if strings.Contains(err.Error(), "wrong-password") {
		t.Fatalf("认证错误泄露了口令: %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("失败的任务票据没有被删除: %v", statErr)
	}
}
