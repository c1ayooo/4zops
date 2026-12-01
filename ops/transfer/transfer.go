// Package transfer is the framed protocol for one file upload or download over
// the node PTY bridge. The bridge carries bytes; this package gives those bytes
// a direction, a path, a bounded size and one final result. File content never
// enters probe.Task or a Receipt.
package transfer

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/c1ayooo/4zops/ops"
)

// Direction is the closed set of transfer directions.
type Direction string

const (
	Upload   Direction = "upload"
	Download Direction = "download"
)

func (d Direction) Valid() bool { return d == Upload || d == Download }

const (
	// MaxFileBytes bounds one file. The control plane and the node both enforce
	// it; a transfer cannot grow past the declared size either.
	MaxFileBytes = 64 << 20
	// MaxFramePayload bounds one data frame on the bridge.
	MaxFramePayload = 256 << 10
)

// Frame types. Upload sessions read Begin/Data/Finish/Abort; both directions
// write Meta/Progress/Done/Error.
const (
	FrameBegin    byte = 1
	FrameData     byte = 2
	FrameFinish   byte = 3
	FrameAbort    byte = 4
	FrameMeta     byte = 10
	FrameProgress byte = 11
	FrameDone     byte = 12
	FrameError    byte = 13
)

// Task is the one-time ticket a transfer session receives. Credential is the
// transport copy; it never travels in a frame or result.
type Task struct {
	RequestID  string             `json:"request_id"`
	Direction  Direction          `json:"direction"`
	Path       string             `json:"path"`
	Size       int64              `json:"size,omitempty"`
	Connection ops.ConnectionSpec `json:"connection"`
	Credential Credential         `json:"credential"`
}

// Credential is the ticket's secret block.
type Credential struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

func (c Credential) String() string   { return "transfer.Credential{redacted}" }
func (c Credential) GoString() string { return "transfer.Credential{redacted}" }

// OpsCredential converts the ticket copy into the dialer's credential type.
func (c Credential) OpsCredential() ops.Credential {
	return ops.Credential{Password: c.Password, PrivateKey: c.PrivateKey, Passphrase: c.Passphrase}
}

func (t Task) Validate() error {
	if strings.TrimSpace(t.RequestID) == "" {
		return fmt.Errorf("transfer: request_id 不能为空")
	}
	if !t.Direction.Valid() {
		return fmt.Errorf("transfer: direction 必须是 upload 或 download")
	}
	if err := ops.ValidatePath(t.Path); err != nil {
		return err
	}
	if t.Size < 0 || t.Size > MaxFileBytes {
		return fmt.Errorf("transfer: 文件大小必须在 0..%d 字节内", MaxFileBytes)
	}
	connection, err := ops.NewConnection(t.Connection)
	if err != nil {
		return err
	}
	if connection.Kind() != ops.KindSSH {
		return fmt.Errorf("transfer: 只能对 SSH 连接传文件（得到 %q）", connection.Kind())
	}
	return t.Credential.OpsCredential().Validate(connection.Kind(), connection.Auth())
}

// Frame is one length-prefixed payload. The header is one type byte followed by
// a big-endian uint32 length.
type Frame struct {
	Type    byte
	Payload []byte
}

// WriteFrame writes one frame, refusing a payload over the bridge budget.
func WriteFrame(w io.Writer, kind byte, payload []byte) error {
	if len(payload) > MaxFramePayload {
		return fmt.Errorf("transfer: 帧超过 %d 字节", MaxFramePayload)
	}
	header := [5]byte{kind}
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads one frame and rejects an impossible length before allocating.
func ReadFrame(r io.Reader) (Frame, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Frame{}, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > MaxFramePayload {
		return Frame{}, fmt.Errorf("transfer: 帧长度 %d 超过上限", size)
	}
	payload := make([]byte, size)
	if size > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{Type: header[0], Payload: payload}, nil
}

// JSONFrame writes one JSON frame.
func JSONFrame(w io.Writer, kind byte, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return WriteFrame(w, kind, payload)
}

// Meta is the download's first frame.
type Meta struct {
	Size int64 `json:"size"`
}

// Progress reports bytes moved so far and the known total (0 can mean an
// upload whose declared size is still being enforced, never an invented total).
type Progress struct {
	Sent  int64 `json:"sent"`
	Total int64 `json:"total"`
}

// Done is the successful terminal frame.
type Done struct {
	Bytes int64  `json:"bytes"`
	Path  string `json:"path,omitempty"`
}

// Failure is the named error terminal frame.
type Failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Failure codes are the closed vocabulary shown to the operator and written to
// the action log.
const (
	CodeInvalid    = "invalid"
	CodeTooLarge   = "too_large"
	CodeNotFound   = "not_found"
	CodePermission = "permission"
	CodeAuth       = "auth_failed"
	CodeNetwork    = "network"
	CodeTimeout    = "timeout"
	CodeAborted    = "aborted"
	CodeResidual   = "residual"
	CodeFailed     = "failed"
)

// KnownFailure reports whether code belongs to the closed failure vocabulary.
// A result outside it is presented as failed rather than inventing a code.
func KnownFailure(code string) bool {
	switch code {
	case CodeInvalid, CodeTooLarge, CodeNotFound, CodePermission, CodeAuth,
		CodeNetwork, CodeTimeout, CodeAborted, CodeResidual, CodeFailed:
		return true
	}
	return false
}
