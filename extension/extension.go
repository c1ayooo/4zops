// Package extension installs the ops node executor as one harness command.
//
// The command is the node's request/response entry point (`!ops <op> --task
// <file>`): the control plane writes a one-time task ticket into the case
// directory (local/direct nodes) and the command reads and deletes it before
// running. The tunnel path calls the same core from the launcher's directive
// loop. The extension owns no resource: the credential lives in the task and
// the executor's memory only.
package extension

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/chainreactors/cyber/core/extension"
	procbus "github.com/chainreactors/cyber/core/proc"
	coretool "github.com/chainreactors/cyber/core/tool"

	"github.com/c1ayooo/4zops/ops"
	"github.com/c1ayooo/4zops/ops/drivers"
	"github.com/c1ayooo/4zops/ops/probe"
	"github.com/c1ayooo/4zops/ops/proxydial"
)

// Config configures the extension. Proxy is the executor's only routing input:
// empty (the default) dials the target from the node's own network, which is
// what the control plane relies on. The engine's model-tool egress endpoint is
// deliberately not borrowed: that proxy requires a per-call lease, and an ops
// task is not a model tool call, so every dial through it would be refused.
// Only an embedding product that sets Proxy explicitly routes through HTTP
// CONNECT.
type Config struct {
	Proxy string
}

// Extension contributes the ops command.
type Extension struct {
	proxy    string
	sessions procbus.Sessions

	termMu     sync.Mutex
	termActive map[string]int
	termTotal  int
	termIdle   time.Duration
	termLive   time.Duration

	fileMu     sync.Mutex
	fileActive int
}

const (
	// MaxSSHTerminals bounds concurrent SSH terminal sessions to one target.
	// MaxSSHTerminalsPerNode bounds the node's total regardless of targets.
	MaxSSHTerminals        = 4
	MaxSSHTerminalsPerNode = 16
	// SSHTerminalIdle is how long a session may have no input or output before
	// the node closes it. It is reported as a normal close, not retried.
	SSHTerminalIdle = 30 * time.Minute
	// MaxFileTransfers bounds concurrent upload/download sessions on one node.
	MaxFileTransfers = 4
)

// New builds the extension and installs the database drivers the executor
// serves.
func New(cfg Config) *Extension {
	drivers.Register()
	return &Extension{proxy: cfg.Proxy, termIdle: SSHTerminalIdle, termLive: time.Minute}
}

// CommandName is the registered native command.
const CommandName = "ops"

func (e *Extension) Load(scope *extension.Scope) error {
	sessions, err := extension.Use[procbus.Sessions](scope)
	if err != nil {
		return err
	}
	e.sessions = sessions
	usage := "ops " + probe.OpList + " --task <file>"
	return extension.Add(scope, coretool.Command{
		Name:           CommandName,
		Usage:          "Usage: " + usage,
		QuickReference: usage + ": run one operator ops task",
		Run:            e.run,
	})
}

func (e *Extension) Close(context.Context) error { return nil }

func (e *Extension) run(ctx context.Context, execution *coretool.Execution) (any, error) {
	// The engine marks the operator's direct command channel structurally. A
	// model bash session never carries that marker, so it cannot drive the
	// executor around the control plane's scope check. This is not based on a
	// session title or any other caller-supplied string.
	if !coretool.IsOperatorCommand(ctx) {
		writeReceipt(execution.Stdout, probe.Receipt{
			Error: &probe.ReceiptError{Code: probe.CodeInvalid, Message: "该命令只能由控制面签发"},
		})
		return nil, nil
	}
	args := execution.Args
	usage := "用法：ops " + probe.OpList + " --task <file>"
	if len(args) == 0 {
		writeReceipt(execution.Stdout, probe.Receipt{
			Error: &probe.ReceiptError{Code: probe.CodeInvalid, Message: usage},
		})
		return nil, nil
	}
	op := probe.Op(args[0])
	if !op.Valid() {
		writeReceipt(execution.Stdout, probe.Receipt{
			Error: &probe.ReceiptError{Code: probe.CodeUnsupportedOp, Message: usage},
		})
		return nil, nil
	}
	fs := flag.NewFlagSet(CommandName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	taskPath := fs.String("task", "", "任务文件路径（0600，一次性）")
	if err := fs.Parse(args[1:]); err != nil || *taskPath == "" || fs.NArg() > 0 {
		writeReceipt(execution.Stdout, probe.Receipt{
			Error: &probe.ReceiptError{Code: probe.CodeInvalid, Message: usage},
		})
		return nil, nil
	}
	info, err := os.Stat(*taskPath)
	if err != nil {
		writeReceipt(execution.Stdout, probe.Receipt{
			Error: &probe.ReceiptError{Code: probe.CodeInvalid, Message: "任务文件无法读取"},
		})
		return nil, nil
	}
	if info.Size() > 1<<20 {
		writeReceipt(execution.Stdout, probe.Receipt{
			Error: &probe.ReceiptError{Code: probe.CodeInvalid, Message: "任务文件过大"},
		})
		return nil, nil
	}
	raw, err := os.ReadFile(*taskPath)
	// A task file is a one-time ticket: gone before anything runs, so a retry
	// cannot replay an operation that may have executed.
	_ = os.Remove(*taskPath)
	if err != nil {
		writeReceipt(execution.Stdout, probe.Receipt{
			Error: &probe.ReceiptError{Code: probe.CodeInvalid, Message: "任务文件无法读取"},
		})
		return nil, nil
	}
	var task probe.Task
	if err := json.Unmarshal(raw, &task); err != nil {
		writeReceipt(execution.Stdout, probe.Receipt{
			Error: &probe.ReceiptError{Code: probe.CodeInvalid, Message: "任务文件不是合法 JSON"},
		})
		return nil, nil
	}
	if task.Op != op {
		writeReceipt(execution.Stdout, probe.Receipt{
			RequestID: task.RequestID,
			Op:        task.Op,
			Error:     &probe.ReceiptError{Code: probe.CodeInvalid, Message: "命令行操作与任务文件不一致"},
		})
		return nil, nil
	}
	dialer, err := e.dialer()
	if err != nil {
		writeReceipt(execution.Stdout, probe.Receipt{
			RequestID: task.RequestID,
			Op:        task.Op,
			Error:     &probe.ReceiptError{Code: probe.CodeNetwork, Message: "节点出网代理不可用：" + err.Error()},
		})
		return nil, nil
	}
	writeReceipt(execution.Stdout, probe.Run(ctx, task, dialer))
	return nil, nil
}

// dialer is the one dial point for the command, the SSH terminal and file
// transfer. An empty Proxy returns a direct dialer, so the default path never
// constructs proxydial and never reaches the engine's model-tool lease proxy;
// only an explicitly configured proxy goes through HTTP CONNECT.
func (e *Extension) dialer() (ops.Dialer, error) {
	if e == nil || strings.TrimSpace(e.proxy) == "" {
		return &net.Dialer{Timeout: 10 * time.Second}, nil
	}
	return proxydial.New(e.proxy)
}

func writeReceipt(w io.Writer, receipt probe.Receipt) {
	if w == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(receipt); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		// The receipt is the only answer; a broken pipe means nobody can read
		// it. Nothing here can repair that.
		return
	}
}

var _ extension.Extension = (*Extension)(nil)
