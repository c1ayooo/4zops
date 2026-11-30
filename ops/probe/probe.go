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

// Op is the closed task word list. Each word has its own validation and its
// own execution branch; there is no free-form command channel.
type Op string

const (
	OpProbe   Op = "probe"
	OpCatalog Op = "catalog"
	OpBrowse  Op = "browse"
	OpQuery   Op = "query"
	OpListDir Op = "list"
	OpMkdir   Op = "mkdir"
	OpRename  Op = "rename"
	OpDelete  Op = "delete"
)

// Valid reports whether o is one of the task words.
func (o Op) Valid() bool {
	switch o {
	case OpProbe, OpCatalog, OpBrowse, OpQuery, OpListDir, OpMkdir, OpRename, OpDelete:
		return true
	default:
		return false
	}
}

// File reports whether the word is a directory-level file operation. Those
// operations require an SSH connection; the database words require a database
// connection.
func (o Op) File() bool {
	return o == OpListDir || o == OpMkdir || o == OpRename || o == OpDelete
}

// OpList is the closed word list as it appears in usage text. It must stay in
// sync with Valid; the test suite checks every word here is accepted.
const OpList = "probe|catalog|browse|query|list|mkdir|rename|delete"

// MaxStatementBytes bounds one query's text. It matches the task file's size
// budget so a statement cannot turn the ticket into an unbounded payload.
const MaxStatementBytes = 128 << 10

// CatalogRequest names one level of the database tree. The dispatcher and the
// driver validate the identifiers; the executor only checks the level and the
// fields that level requires.
type CatalogRequest struct {
	Level    ops.CatalogLevel `json:"level"`
	Database string           `json:"database,omitempty"`
	Schema   string           `json:"schema,omitempty"`
	Table    string           `json:"table,omitempty"`
}

// Credential is the task's secret block. It spells the fields out because the
// protocol library's Credential refuses JSON serialization; the task file or
// directive body is the transport the library allows.
type Credential struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

func (c Credential) String() string   { return "probe.Credential{redacted}" }
func (c Credential) GoString() string { return "probe.Credential{redacted}" }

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

	// One operation's payload. Each op rejects the fields that belong to
	// another op, so an illegal combination cannot reach execution.
	Catalog   *CatalogRequest   `json:"catalog,omitempty"`
	Browse    *ops.BrowseTarget `json:"browse,omitempty"`
	Limit     int               `json:"limit,omitempty"`
	Offset    int               `json:"offset,omitempty"`
	Statement string            `json:"statement,omitempty"`
	Path      string            `json:"path,omitempty"`
	Target    string            `json:"target,omitempty"`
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
		return taskErr("op", "必须是封闭词表之一（得到 %q）；可选：%s", t.Op, OpList)
	}
	connection, err := ops.NewConnection(t.Connection)
	if err != nil {
		return err
	}
	if err := t.Credential.opsCredential().Validate(connection.Kind(), connection.Auth()); err != nil {
		return err
	}
	if t.Op == OpProbe {
		if t.Catalog != nil || t.Browse != nil || t.Statement != "" || t.Limit != 0 || t.Offset != 0 || t.Path != "" || t.Target != "" {
			return taskErr("payload", "probe 不接受其他操作的载荷")
		}
		return nil
	}
	if t.Op.File() {
		return t.validateFile()
	}
	if !connection.Kind().IsDatabase() {
		// Run names the unsupported kind; validating a shape it will never use
		// would hide the real reason.
		return nil
	}
	if t.Path != "" || t.Target != "" {
		return taskErr("payload", "数据库操作不接受文件路径")
	}
	switch t.Op {
	case OpCatalog:
		if t.Browse != nil || t.Statement != "" || t.Limit != 0 || t.Offset != 0 {
			return taskErr("payload", "catalog 不接受 browse/query 的载荷")
		}
		if t.Catalog == nil {
			return taskErr("catalog", "不能为空")
		}
		switch t.Catalog.Level {
		case ops.CatalogLevelDatabases:
			if t.Catalog.Table != "" {
				return taskErr("catalog.table", "数据库层级不接受表名")
			}
		case ops.CatalogLevelTables:
			if t.Catalog.Table != "" {
				return taskErr("catalog.table", "表层级不接受表名")
			}
		case ops.CatalogLevelColumns:
			if t.Catalog.Table == "" {
				return taskErr("catalog.table", "列层级需要表名")
			}
		default:
			return taskErr("catalog.level", "必须是 databases/tables/columns（得到 %q）", t.Catalog.Level)
		}
	case OpBrowse:
		if t.Catalog != nil || t.Statement != "" {
			return taskErr("payload", "browse 不接受 catalog/query 的载荷")
		}
		if t.Browse == nil {
			return taskErr("browse", "不能为空")
		}
		if err := t.Browse.Validate(connection.Kind()); err != nil {
			return err
		}
		if t.Limit < 0 || t.Offset < 0 {
			return taskErr("limit", "不能为负数")
		}
	case OpQuery:
		if t.Catalog != nil || t.Browse != nil || t.Limit != 0 || t.Offset != 0 {
			return taskErr("payload", "query 不接受 catalog/browse 的载荷")
		}
		if strings.TrimSpace(t.Statement) == "" {
			return taskErr("statement", "不能为空")
		}
		if len(t.Statement) > MaxStatementBytes {
			return taskErr("statement", "不能超过 %d 字节", MaxStatementBytes)
		}
	}
	return nil
}

func (t Task) validateFile() error {
	if t.Catalog != nil || t.Browse != nil || t.Statement != "" || t.Limit != 0 || t.Offset != 0 {
		return taskErr("payload", "文件操作不接受数据库载荷")
	}
	if t.Path == "" {
		return taskErr("path", "不能为空")
	}
	if err := ops.ValidatePath(t.Path); err != nil {
		return err
	}
	switch t.Op {
	case OpRename:
		if t.Target == "" {
			return taskErr("target", "不能为空")
		}
		if err := ops.ValidateTarget(t.Target); err != nil {
			return err
		}
	default:
		if t.Target != "" {
			return taskErr("target", "只有 rename 接受目标路径")
		}
	}
	return nil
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
	CodeWriteDisabled   = "write_disabled"
	CodeDatabaseMissing = "database_missing"
	CodePermission      = "permission"
	CodeSyntax          = "syntax"
	CodeQueryFailed     = "query_failed"
	CodeNotFound        = "not_found"
	CodeNotEmpty        = "not_empty"
	CodeExists          = "exists"
	CodeFileFailed      = "failed"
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
	RequestID   string            `json:"request_id"`
	Op          Op                `json:"op,omitempty"`
	OK          bool              `json:"ok"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	Trust       Trust             `json:"trust,omitempty"`
	Version     string            `json:"version,omitempty"`
	Catalog     *ops.Catalog      `json:"catalog,omitempty"`
	Rows        *ops.BrowseResult `json:"rows,omitempty"`
	Query       *ops.QueryResult  `json:"query,omitempty"`
	Listing     *ops.DirListing   `json:"listing,omitempty"`
	Error       *ReceiptError     `json:"error,omitempty"`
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
	if task.Op == OpProbe {
		if connection.Kind() != ops.KindSSH {
			version, err := ops.ProbeDatabase(ctx, ops.DBRequest{Connection: connection, Credential: credential, Dialer: dialer})
			if err != nil {
				return failed(receipt, databaseFailureCode(err), err.Error())
			}
			receipt.OK = true
			receipt.Version = version
			return receipt
		}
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
	if task.Op.File() {
		if connection.Kind() != ops.KindSSH {
			return failed(receipt, CodeUnsupportedKind, fmt.Sprintf("%s 连接不支持文件操作", connection.Kind()))
		}
		return runFile(ctx, task, connection, credential, dialer, receipt)
	}
	if !connection.Kind().IsDatabase() {
		return failed(receipt, CodeUnsupportedKind, fmt.Sprintf("%s 连接不支持%s", connection.Kind(), task.Op))
	}
	req := ops.DBRequest{Connection: connection, Credential: credential, Dialer: dialer}
	switch task.Op {
	case OpCatalog:
		catalog, err := runCatalog(ctx, req, *task.Catalog)
		if err != nil {
			return failed(receipt, databaseFailureCode(err), err.Error())
		}
		receipt.OK = true
		receipt.Catalog = catalog
	case OpBrowse:
		rows, err := ops.Browse(ctx, req, *task.Browse, task.Limit, task.Offset)
		if err != nil {
			return failed(receipt, databaseFailureCode(err), err.Error())
		}
		receipt.OK = true
		receipt.Rows = rows
	case OpQuery:
		result, err := ops.ExecuteQuery(ctx, req, task.Statement)
		if err != nil {
			return failed(receipt, queryFailureCode(err), err.Error())
		}
		receipt.OK = true
		receipt.Query = result
	default:
		return failed(receipt, CodeUnsupportedOp, fmt.Sprintf("不支持的操作 %q", task.Op))
	}
	return receipt
}

func runFile(ctx context.Context, task Task, connection ops.Connection, credential ops.Credential, dialer ops.Dialer, receipt Receipt) Receipt {
	client, err := ops.Dial(ctx, dialer, connection, credential)
	if err != nil {
		return failed(receipt, sshFailureCode(err), err.Error())
	}
	defer client.Close()
	switch task.Op {
	case OpListDir:
		listing, err := ops.ListDirectory(ctx, client, task.Path)
		if err != nil {
			return failed(receipt, fileFailureCode(err), err.Error())
		}
		receipt.OK = true
		receipt.Listing = listing
	case OpMkdir:
		if err := ops.MakeDirectory(ctx, client, task.Path); err != nil {
			return failed(receipt, fileFailureCode(err), err.Error())
		}
		receipt.OK = true
	case OpRename:
		if err := ops.RenamePath(ctx, client, task.Path, task.Target); err != nil {
			return failed(receipt, fileFailureCode(err), err.Error())
		}
		receipt.OK = true
	case OpDelete:
		if err := ops.RemovePath(ctx, client, task.Path); err != nil {
			return failed(receipt, fileFailureCode(err), err.Error())
		}
		receipt.OK = true
	default:
		return failed(receipt, CodeUnsupportedOp, fmt.Sprintf("不支持的文件操作 %q", task.Op))
	}
	return receipt
}

func fileFailureCode(err error) string {
	switch {
	case errors.Is(err, ops.ErrInvalid):
		return CodeInvalid
	case errors.Is(err, ops.ErrUnsupported):
		return CodeUnsupportedKind
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return CodeTimeout
	}
	var fileErr *ops.FileError
	if errors.As(err, &fileErr) {
		switch fileErr.Failure {
		case ops.FileFailureNotFound:
			return CodeNotFound
		case ops.FileFailurePermission:
			return CodePermission
		case ops.FileFailureNotEmpty:
			return CodeNotEmpty
		case ops.FileFailureExists:
			return CodeExists
		case ops.FileFailureUnsupported:
			return CodeUnsupportedKind
		case ops.FileFailureTimeout:
			return CodeTimeout
		case ops.FileFailureNetwork:
			return CodeNetwork
		}
	}
	return CodeFileFailed
}

func runCatalog(ctx context.Context, req ops.DBRequest, catalog CatalogRequest) (*ops.Catalog, error) {
	switch catalog.Level {
	case ops.CatalogLevelDatabases:
		return ops.Databases(ctx, req)
	case ops.CatalogLevelTables:
		return ops.Tables(ctx, req, catalog.Database, catalog.Schema)
	case ops.CatalogLevelColumns:
		return ops.Columns(ctx, req, catalog.Database, catalog.Schema, catalog.Table)
	default:
		return nil, fmt.Errorf("%w: 未知的目录层级 %q", ops.ErrInvalid, catalog.Level)
	}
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
	case errors.Is(err, ops.ErrReadOnly):
		return CodeWriteDisabled
	case errors.Is(err, ops.ErrInvalid):
		return CodeInvalid
	case errors.Is(err, ops.ErrUnsupported):
		return CodeUnsupportedKind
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
	var queryErr *ops.QueryError
	if errors.As(err, &queryErr) {
		return queryCode(queryErr.Failure)
	}
	return CodeProbeFailed
}

func queryCode(failure ops.QueryFailure) string {
	switch failure {
	case ops.QueryFailureDatabase:
		return CodeDatabaseMissing
	case ops.QueryFailurePermission:
		return CodePermission
	case ops.QueryFailureSyntax:
		return CodeSyntax
	case ops.QueryFailureTimeout:
		return CodeTimeout
	case ops.QueryFailureNetwork:
		return CodeNetwork
	default:
		return CodeQueryFailed
	}
}

func queryFailureCode(err error) string {
	if code := databaseFailureCode(err); code != CodeProbeFailed {
		return code
	}
	return CodeQueryFailed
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
