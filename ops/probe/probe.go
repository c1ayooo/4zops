// Package probe is the node-side executor core for the ops channels. It takes
// one validated task, runs it with the protocol library, and returns one
// receipt. It imports no harness: the engine extension wraps it for the node's
// command registry and the launcher calls it for the directive channel.
//
// The task is the only place a plaintext credential lives on the node, and it
// dies with the task: the command deletes the ticket file before running, and
// the receipt never carries it.
package probe

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/c1ayooo/4zops/ops"
)

// Op is the closed task word list. Only probe exists in this ticket; later
// operations extend this set with their own validation.
type Op string

const OpProbe Op = "probe"

// Valid reports whether o is one of the task words.
func (o Op) Valid() bool { return o == OpProbe }

// ControlSessionTitle marks the operator control session the console opens for
// a probe. The engine adapter only runs the command from that session, so the
// model's own bash session cannot drive the executor around the control
// plane's scope check.
const ControlSessionTitle = "4zrcin ops probe"

// Credential is the task's secret block. It spells the fields out because the
// protocol library's Credential refuses JSON serialization; the task file or
// directive body is the transport the library allows.
type Credential struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

func (c Credential) String() string   { return "exec.Credential{redacted}" }
func (c Credential) GoString() string { return "exec.Credential{redacted}" }

func (c Credential) opsCredential() ops.Credential {
	return ops.Credential{Password: c.Password, PrivateKey: c.PrivateKey, Passphrase: c.Passphrase}
}

// Task is one instruction. RequestID pairs the receipt; NotAfter is the
// caller's deadline (zero means none); Connection is the ledger's validated
// spec.
type Task struct {
	RequestID  string             `json:"request_id"`
	Op         Op                 `json:"op"`
	NotAfter   time.Time          `json:"not_after,omitempty"`
	Connection ops.ConnectionSpec `json:"connection"`
	Credential Credential         `json:"credential"`
}

// TaskError names the task field that failed validation.
type TaskError struct {
	Field  string
	Reason string
}

func (e *TaskError) Error() string {
	return "ops task: 字段 " + e.Field + " " + e.Reason
}

func taskErr(field, format string, args ...any) error {
	return &TaskError{Field: field, Reason: fmt.Sprintf(format, args...)}
}

// Validate checks the closed op word and the connection/credential pair with
// the protocol library's own validation.
func (t Task) Validate() error {
	if t.RequestID == "" || len(t.RequestID) > 80 || strings.ContainsFunc(t.RequestID, unicode.IsControl) {
		return taskErr("request_id", "不能为空、不能超过 80 个字符或含控制字符")
	}
	if !t.Op.Valid() {
		return taskErr("op", "必须是 probe（得到 %q）", t.Op)
	}
	connection, err := ops.NewConnection(t.Connection)
	if err != nil {
		return err
	}
	return t.Credential.opsCredential().Validate(connection.Kind(), connection.Auth())
}

func (t Task) connection() (ops.Connection, error) {
	return ops.NewConnection(t.Connection)
}

// Receipt error codes. The node executor names every failure it can, and the
// control plane adds scope_denied / node_unsupported around it.
const (
	CodeInvalid         = "invalid"
	CodeAuth            = "auth_failed"
	CodeNetwork         = "network"
	CodeTimeout         = "timeout"
	CodeTrustChanged    = "trust_changed"
	CodeUnsupportedKind = "unsupported_kind"
	CodeUnsupportedOp   = "unsupported_op"
	CodeDriverMissing   = "driver_missing"
	CodeExpired         = "expired"
	CodeProbeFailed     = "probe_failed"
	CodeNodeUnsupported = "node_unsupported"
)

// Trust is the SSH trust state a successful probe reports.
type Trust string

const (
	TrustFirstTrust Trust = "first_trust"
	TrustTrusted    Trust = "trusted"
)

// ReceiptError names why a task did not succeed.
type ReceiptError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Receipt is the node's one answer. It never contains a credential.
type Receipt struct {
	RequestID   string        `json:"request_id"`
	Op          Op            `json:"op,omitempty"`
	OK          bool          `json:"ok"`
	Fingerprint string        `json:"fingerprint,omitempty"`
	Trust       Trust         `json:"trust,omitempty"`
	Version     string        `json:"version,omitempty"`
	Error       *ReceiptError `json:"error,omitempty"`
}

// Run executes one task. Failures are receipts, not Go errors: the caller
// always gets the named reason.
func Run(ctx context.Context, task Task, dialer ops.Dialer) Receipt {
	receipt := Receipt{RequestID: task.RequestID, Op: task.Op}
	if !task.Op.Valid() {
		return failed(receipt, CodeUnsupportedOp, fmt.Sprintf("不支持的操作 %q", task.Op))
	}
	if err := task.Validate(); err != nil {
		return failed(receipt, CodeInvalid, err.Error())
	}
	if !task.NotAfter.IsZero() && time.Now().After(task.NotAfter) {
		return failed(receipt, CodeExpired, "任务已过期，未执行")
	}
	connection, err := task.connection()
	if err != nil {
		return failed(receipt, CodeInvalid, err.Error())
	}
	credential := task.Credential.opsCredential()
	if connection.Kind() == ops.KindSSH {
		fingerprint, err := ops.Probe(ctx, dialer, connection)
		if err != nil {
			return failed(receipt, sshFailureCode(err), err.Error())
		}
		receipt.OK = true
		receipt.Fingerprint = fingerprint
		if connection.Fingerprint() == "" {
			// First trust: the operator has not accepted this key yet, so the
			// probe must not offer the credential. A later probe after the
			// fingerprint is recorded verifies authentication.
			receipt.Trust = TrustFirstTrust
			return receipt
		}
		receipt.Trust = TrustTrusted
		client, err := ops.Dial(ctx, dialer, connection, credential)
		if err != nil {
			receipt.OK = false
			receipt.Fingerprint = ""
			receipt.Trust = ""
			return failed(receipt, sshFailureCode(err), err.Error())
		}
		client.Close()
		return receipt
	}
	version, err := ops.ProbeDatabase(ctx, ops.DBRequest{Connection: connection, Credential: credential, Dialer: dialer})
	if err != nil {
		return failed(receipt, databaseFailureCode(err), err.Error())
	}
	receipt.OK = true
	receipt.Version = version
	return receipt
}

func failed(receipt Receipt, code, message string) Receipt {
	receipt.OK = false
	receipt.Error = &ReceiptError{Code: code, Message: Clip(message, 512)}
	return receipt
}

func sshFailureCode(err error) string {
	switch {
	case errors.Is(err, ops.ErrHostKeyChanged):
		return CodeTrustChanged
	case errors.Is(err, ops.ErrDial):
		return CodeNetwork
	case errors.Is(err, ops.ErrCredential):
		return CodeAuth
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return CodeTimeout
	case errors.Is(err, ops.ErrTrust):
		return CodeTrustChanged
	case errors.Is(err, ops.ErrUnsupported):
		return CodeUnsupportedKind
	default:
		return CodeProbeFailed
	}
}

func databaseFailureCode(err error) string {
	switch {
	case errors.Is(err, ops.ErrDriverMissing):
		return CodeDriverMissing
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return CodeTimeout
	}
	var probeErr *ops.ProbeError
	if errors.As(err, &probeErr) {
		switch probeErr.Failure {
		case ops.ProbeFailureAuth:
			return CodeAuth
		case ops.ProbeFailureNetwork:
			return CodeNetwork
		case ops.ProbeFailureTimeout:
			return CodeTimeout
		case ops.ProbeFailureUnsupported:
			return CodeUnsupportedKind
		}
	}
	return CodeProbeFailed
}

// Clip trims a message and caps it at max runes, appending an ellipsis.
func Clip(message string, max int) string {
	message = strings.TrimSpace(message)
	if max <= 0 {
		return message
	}
	runes := []rune(message)
	if len(runes) > max {
		return string(runes[:max]) + "…"
	}
	return message
}
