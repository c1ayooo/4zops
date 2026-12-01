package extension

// The ops executor dials the target from the node's own network by default.
// These tests pin that against the bug they were written for: the executor
// used to borrow the engine's egress endpoint, which is the model-tool lease
// proxy. An ops task carries no lease, so every dial was refused with 407.
//
// Each test provides an egress.Endpoint pointing at a tripwire that records
// connections and CONNECT requests. The default executor must reach the
// loopback fixture and leave the tripwire untouched; if the endpoint is ever
// consulted again, the tripwire sees the dial and the test fails.

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chainreactors/cyber/core/egress"
	coreext "github.com/chainreactors/cyber/core/extension"
	"github.com/chainreactors/cyber/core/hooks"
	procbus "github.com/chainreactors/cyber/core/proc"
	coretool "github.com/chainreactors/cyber/core/tool"
	runtimeproc "github.com/chainreactors/utils/proc"

	"github.com/c1ayooo/4zops/internal/sshtest"
	"github.com/c1ayooo/4zops/ops/probe"
	"github.com/c1ayooo/4zops/ops/proxydial"
	"github.com/c1ayooo/4zops/ops/transfer"
)

type proxyTripwire struct {
	listener net.Listener
	accepts  atomic.Int32
	requests atomic.Int32
}

func startProxyTripwire(t *testing.T) *proxyTripwire {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tripwire := &proxyTripwire{listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			tripwire.accepts.Add(1)
			go func() {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				if n, err := conn.Read(buf); err == nil && n > 0 {
					tripwire.requests.Add(1)
				}
				_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
			}()
		}
	}()
	return tripwire
}

// tripwireEndpoint is the engine's model-tool egress endpoint: a proxy URL
// that requires a lease. Nothing about ops should consult it.
type tripwireEndpoint struct{ url string }

func (e tripwireEndpoint) ProxyURL() string { return e.url }
func (e tripwireEndpoint) CAPath() string   { return "" }
func (e tripwireEndpoint) Egress(context.Context) (string, string, func()) {
	return e.url, "", func() {}
}

// loadWithEngineEgress loads the extension through the real extension set with
// the engine's egress endpoint and the node session registry provided. This is
// the composition the bug ran in.
func loadWithEngineEgress(t *testing.T, ext *Extension, manager *procbus.Manager, proxyURL string) {
	t.Helper()
	set, err := coreext.New(
		coreext.Provided[egress.Endpoint](tripwireEndpoint{url: proxyURL}),
		coreext.Provided[procbus.Sessions](manager),
		coreext.Provided[*hooks.Registry](hooks.New()),
		coretool.NewCommandRegistry(),
		ext,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = set.Close(context.Background()) })
}

func TestDialerIsDirectByDefaultAndProxyOnlyWhenConfigured(t *testing.T) {
	direct, err := New(Config{}).dialer()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := direct.(*net.Dialer); !ok {
		t.Fatalf("default dialer = %T, want *net.Dialer (direct)", direct)
	}
	proxied, err := New(Config{Proxy: "http://127.0.0.1:9"}).dialer()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := proxied.(*proxydial.Dialer); !ok {
		t.Fatalf("configured dialer = %T, want *proxydial.Dialer", proxied)
	}
}

func TestProbeDialsDirectAndIgnoresEngineEgress(t *testing.T) {
	fixture := sshtest.Start(t)
	tripwire := startProxyTripwire(t)
	manager := procbus.NewManager()
	t.Cleanup(manager.Shutdown)
	ext := New(Config{})
	loadWithEngineEgress(t, ext, manager, "http://"+tripwire.listener.Addr().String())

	task := sshTask(t, fixture)
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "task.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := ext.run(coretool.WithOperatorCommand(context.Background()),
		&coretool.Execution{Args: []string{"probe", "--task", path}, Stdout: &out}); err != nil {
		t.Fatal(err)
	}
	var receipt probe.Receipt
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if !receipt.OK || receipt.Fingerprint != fixture.Fingerprint {
		t.Fatalf("默认直连探测失败（可能仍在走引擎 egress 代理）: %+v", receipt)
	}
	if n := tripwire.accepts.Load(); n != 0 {
		t.Fatalf("默认直连却连了代理 %d 次", n)
	}
	if n := tripwire.requests.Load(); n != 0 {
		t.Fatalf("默认直连却发出了 %d 条代理请求", n)
	}
}

func TestSSHTerminalDialsDirectAndIgnoresEngineEgress(t *testing.T) {
	fixture := sshtest.Start(t)
	tripwire := startProxyTripwire(t)
	manager := procbus.NewManager()
	t.Cleanup(manager.Shutdown)
	ext := New(Config{})
	loadWithEngineEgress(t, ext, manager, "http://"+tripwire.listener.Addr().String())

	path := writeTerminalTicket(t, terminalTask(t, fixture))
	result, err := ext.TerminalOpener()(context.Background(), runtimeproc.OpenSpec{
		Kind: "ssh", Name: "direct-terminal", Cols: 80, Rows: 24, Args: []string{path},
	})
	if err != nil {
		t.Fatalf("默认直连终端打开失败（可能仍在走引擎 egress 代理）: %v", err)
	}
	if result.Info.ID == "" || result.Info.Kind != "ssh" {
		t.Fatalf("会话信息不对: %+v", result.Info)
	}
	if err := manager.Kill(result.Info.ID); err != nil {
		t.Fatal(err)
	}
	if n := tripwire.accepts.Load(); n != 0 {
		t.Fatalf("默认直连终端却连了代理 %d 次", n)
	}
	if n := tripwire.requests.Load(); n != 0 {
		t.Fatalf("默认直连终端却发出了 %d 条代理请求", n)
	}
}

func TestFileOpenerDialsDirectAndIgnoresEngineEgress(t *testing.T) {
	fixture := sshtest.Start(t)
	tripwire := startProxyTripwire(t)
	manager := procbus.NewManager()
	t.Cleanup(manager.Shutdown)
	ext := New(Config{})
	loadWithEngineEgress(t, ext, manager, "http://"+tripwire.listener.Addr().String())

	content := []byte("direct-dial-file")
	task := transferTask(t, fixture, transfer.Upload, "/direct.txt", int64(len(content)))
	info := openTransfer(t, ext, task, "direct-upload")
	if err := manager.Write(info.ID, beginFrame(t)); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, dataFrame(t, content)); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, frameBytes(t, transfer.FrameFinish, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Wait(context.Background(), info.ID, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	output, _, err := manager.SnapshotBytes(info.ID, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	final := terminalFrame(t, framesFrom(t, output))
	if final.Type != transfer.FrameDone {
		t.Fatalf("默认直连上传没有成功（可能仍在走引擎 egress 代理）: %+v", final)
	}
	if n := tripwire.accepts.Load(); n != 0 {
		t.Fatalf("默认直连传输却连了代理 %d 次", n)
	}
	if n := tripwire.requests.Load(); n != 0 {
		t.Fatalf("默认直连传输却发出了 %d 条代理请求", n)
	}
}
