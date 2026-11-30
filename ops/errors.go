package ops

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalid is the parent of every validation failure. FieldError
	// unwraps to it, so callers test errors.Is(err, ErrInvalid) instead of
	// matching messages.
	ErrInvalid = errors.New("ops: 连接或凭据不合法")
	// ErrConflict means the revision a caller based an update on no longer
	// matches the stored one: someone else changed the connection.
	ErrConflict = errors.New("ops: 连接已被别人改过，请重新读取后再保存")
	// ErrTrust means no host fingerprint is recorded yet. The caller probes
	// first and records what the operator confirms; Dial sends no credential
	// until then.
	ErrTrust = errors.New("ops: 主机指纹未记录，请先探测并确认")
	// ErrHostKeyChanged means the host presented a different key than the
	// recorded fingerprint. Dial refuses before sending any credential.
	ErrHostKeyChanged = errors.New("ops: 主机指纹变了")
	// ErrCredential means the SSH handshake or authentication failed.
	ErrCredential = errors.New("ops: SSH 握手或认证失败")
	// ErrDial means the TCP connection to the target could not be opened.
	ErrDial = errors.New("ops: 拨号目标失败")
	// ErrNoDialer means the consumer did not inject a Dialer.
	ErrNoDialer = errors.New("ops: 未注入拨号器")
	// ErrDriverMissing means no driver package registered an opener for this
	// database kind. The build still works; the operation does not.
	ErrDriverMissing = errors.New("ops: 数据库驱动未注册")
	// ErrReadOnly means a query was refused because only read-only statements
	// may run through this path. Writes need the connection's allow-write
	// switch and the write path.
	ErrReadOnly = errors.New("ops: 只允许只读查询（写操作需要连接打开写开关，走写操作接口）")
	// ErrUnsupported means the connection kind has no such level or operation
	// (for example tables and columns on Redis).
	ErrUnsupported = errors.New("ops: 该连接类型不支持这个操作")
)

// ProbeFailure classifies why a database probe failed, so the node executor
// can name the reason without matching driver error text.
type ProbeFailure string

const (
	ProbeFailureAuth        ProbeFailure = "auth"
	ProbeFailureNetwork     ProbeFailure = "network"
	ProbeFailureTimeout     ProbeFailure = "timeout"
	ProbeFailureUnsupported ProbeFailure = "unsupported"
	ProbeFailureFailed      ProbeFailure = "failed"
)

// ProbeError wraps a database probe failure with its classification.
type ProbeError struct {
	Failure ProbeFailure
	Err     error
}

func (e *ProbeError) Error() string {
	if e == nil {
		return "ops: 数据库探测失败"
	}
	if e.Err == nil {
		return "ops: 数据库探测失败（" + string(e.Failure) + "）"
	}
	return "ops: 数据库探测失败（" + string(e.Failure) + "）：" + e.Err.Error()
}

func (e *ProbeError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// QueryFailure classifies why a database query failed, so the node executor
// can name the reason without matching driver error text. A write refused by
// the allow-write switch is ErrReadOnly instead: that is a policy decision,
// not a database failure.
type QueryFailure string

const (
	QueryFailureDatabase   QueryFailure = "database_missing"
	QueryFailurePermission QueryFailure = "permission"
	QueryFailureSyntax     QueryFailure = "syntax"
	QueryFailureTimeout    QueryFailure = "timeout"
	QueryFailureNetwork    QueryFailure = "network"
	QueryFailureFailed     QueryFailure = "failed"
)

// QueryError wraps a database query failure with its classification.
type QueryError struct {
	Failure QueryFailure
	Err     error
}

func (e *QueryError) Error() string {
	if e == nil {
		return "ops: 数据库查询失败"
	}
	if e.Err == nil {
		return "ops: 数据库查询失败（" + string(e.Failure) + "）"
	}
	return "ops: 数据库查询失败（" + string(e.Failure) + "）：" + e.Err.Error()
}

func (e *QueryError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// FieldError names the input field that failed validation and why.
type FieldError struct {
	Field  string
	Reason string
}

func (e *FieldError) Error() string {
	return fmt.Sprintf("ops: 字段 %s %s", e.Field, e.Reason)
}

// Unwrap lets errors.Is(err, ErrInvalid) match every field error.
func (e *FieldError) Unwrap() error { return ErrInvalid }

// fieldErr builds a FieldError; the reason carries the offending value when
// that helps the caller fix it.
func fieldErr(field, format string, args ...any) error {
	return &FieldError{Field: field, Reason: fmt.Sprintf(format, args...)}
}
