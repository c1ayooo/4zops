package transfer

import (
	"bytes"
	"strings"
	"testing"

	"github.com/c1ayooo/4zops/ops"
)

func sshTask(path string, size int64) Task {
	return Task{
		RequestID: "t-1", Direction: Upload, Path: path, Size: size,
		Connection: ops.ConnectionSpec{
			Kind: ops.KindSSH, Host: "host.example.test", Port: 22, Username: "root",
			Auth: ops.AuthPassword, Fingerprint: "SHA256:" + strings.Repeat("a", 43),
			Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
		},
		Credential: Credential{Password: "secret"},
	}
}

func TestTaskValidation(t *testing.T) {
	if err := sshTask("/tmp/file", 3).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Task){
		func(task *Task) { task.RequestID = "" },
		func(task *Task) { task.Direction = "sideways" },
		func(task *Task) { task.Path = "relative" },
		func(task *Task) { task.Size = MaxFileBytes + 1 },
		func(task *Task) { task.Credential = Credential{} },
		func(task *Task) { task.Connection.Kind = ops.KindMySQL },
	} {
		task := sshTask("/tmp/file", 1)
		mutate(&task)
		if err := task.Validate(); err == nil {
			t.Fatalf("非法任务被接受: %+v", task)
		}
	}
}

func TestFrameRoundTripAndBound(t *testing.T) {
	var buf bytes.Buffer
	payload := bytes.Repeat([]byte{1}, 1024)
	if err := WriteFrame(&buf, FrameData, payload); err != nil {
		t.Fatal(err)
	}
	frame, err := ReadFrame(&buf)
	if err != nil || frame.Type != FrameData || !bytes.Equal(frame.Payload, payload) {
		t.Fatalf("frame = %+v %v", frame, err)
	}
	var huge bytes.Buffer
	huge.WriteByte(FrameData)
	huge.Write([]byte{0, 4, 0, 1}) // 256 KiB + 1
	if _, err := ReadFrame(&huge); err == nil {
		t.Fatal("oversized frame accepted")
	}
	if err := WriteFrame(&buf, FrameData, make([]byte, MaxFramePayload+1)); err == nil {
		t.Fatal("oversized payload written")
	}
}

func TestUnknownFailureCodeIsNotPartOfTheVocabulary(t *testing.T) {
	if KnownFailure("made_up") {
		t.Fatal("未定义的失败码被当成已知")
	}
	for _, code := range []string{
		CodeInvalid, CodeTooLarge, CodeNotFound,
		CodePermission, CodeAuth, CodeNetwork,
		CodeTimeout, CodeAborted, CodeResidual, CodeFailed,
	} {
		if !KnownFailure(code) {
			t.Fatalf("已定义的失败码 %q 未被识别", code)
		}
	}
}

func TestJSONFrameCarriesNamedFailure(t *testing.T) {
	var buf bytes.Buffer
	if err := JSONFrame(&buf, FrameError, Failure{Code: CodeTooLarge, Message: "too big"}); err != nil {
		t.Fatal(err)
	}
	frame, err := ReadFrame(&buf)
	if err != nil || frame.Type != FrameError || !bytes.Contains(frame.Payload, []byte(CodeTooLarge)) {
		t.Fatalf("failure frame = %+v %v", frame, err)
	}
}
