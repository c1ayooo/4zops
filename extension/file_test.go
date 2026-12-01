package extension

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/chainreactors/cyber/core/egress"
	procbus "github.com/chainreactors/cyber/core/proc"
	runtimeproc "github.com/chainreactors/utils/proc"
	"github.com/pkg/sftp"

	"github.com/c1ayooo/4zops/internal/sshtest"
	"github.com/c1ayooo/4zops/ops"
	"github.com/c1ayooo/4zops/ops/proxydial"
	"github.com/c1ayooo/4zops/ops/transfer"
)

func transferTask(t *testing.T, fixture *sshtest.Server, direction transfer.Direction, target string, size int64) transfer.Task {
	t.Helper()
	host, port, err := net.SplitHostPort(fixture.Address)
	if err != nil {
		t.Fatal(err)
	}
	number, _ := strconv.Atoi(port)
	return transfer.Task{
		RequestID: "xfer-1",
		Direction: direction,
		Path:      target,
		Size:      size,
		Connection: ops.ConnectionSpec{
			Kind: ops.KindSSH, Host: host, Port: number, Username: "fixture",
			Auth: ops.AuthPassword, Fingerprint: fixture.Fingerprint,
			Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
		},
		Credential: transfer.Credential{Password: fixture.Password},
	}
}

func writeTransferTicket(t *testing.T, task transfer.Task) string {
	t.Helper()
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "transfer.json")
	if err := os.WriteFile(name, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func transferExtension(t *testing.T) (*Extension, *procbus.Manager) {
	t.Helper()
	manager := procbus.NewManager()
	t.Cleanup(func() { manager.Shutdown() })
	return &Extension{endpoint: egress.Disabled(), sessions: manager}, manager
}

func openTransfer(t *testing.T, extension *Extension, task transfer.Task, name string) runtimeproc.Info {
	t.Helper()
	result, err := extension.FileOpener()(context.Background(), runtimeproc.OpenSpec{
		Kind: "file", Name: name, Args: []string{writeTransferTicket(t, task)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return result.Info
}

func framesFrom(t *testing.T, raw []byte) []transfer.Frame {
	t.Helper()
	var frames []transfer.Frame
	reader := bytes.NewReader(raw)
	for reader.Len() > 0 {
		frame, err := transfer.ReadFrame(reader)
		if err != nil {
			t.Fatalf("输出不是完整帧 %q: %v", raw, err)
		}
		frames = append(frames, frame)
	}
	return frames
}

func terminalFrame(t *testing.T, frames []transfer.Frame) transfer.Frame {
	t.Helper()
	for i := len(frames) - 1; i >= 0; i-- {
		if frames[i].Type == transfer.FrameDone || frames[i].Type == transfer.FrameError {
			return frames[i]
		}
	}
	t.Fatalf("没有终止帧: %v", frames)
	return transfer.Frame{}
}

func withRemoteSFTP(t *testing.T, fixture *sshtest.Server, run func(*sftp.Client)) {
	t.Helper()
	dialer, err := proxydial.New("")
	if err != nil {
		t.Fatal(err)
	}
	connection := ops.ConnectionSpec{
		Kind: ops.KindSSH, Host: strings.Split(fixture.Address, ":")[0],
		Port: fixturePort(t, fixture), Username: "fixture", Auth: ops.AuthPassword,
		Fingerprint: fixture.Fingerprint,
		Source:      ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
	}
	parsed, err := ops.NewConnection(connection)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ops.Dial(context.Background(), dialer, parsed, ops.Credential{Password: fixture.Password})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	fileClient, err := sftp.NewClient(client)
	if err != nil {
		t.Fatal(err)
	}
	defer fileClient.Close()
	run(fileClient)
}

func fixturePort(t *testing.T, fixture *sshtest.Server) int {
	t.Helper()
	_, port, err := net.SplitHostPort(fixture.Address)
	if err != nil {
		t.Fatal(err)
	}
	number, _ := strconv.Atoi(port)
	return number
}

func remoteEntries(t *testing.T, fixture *sshtest.Server, dir string) []string {
	t.Helper()
	var names []string
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		entries, err := client.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
	})
	return names
}

func TestFileOpenerUploadsThroughATemporaryName(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, manager := transferExtension(t)
	content := bytes.Repeat([]byte("upload-data-"), 100)
	task := transferTask(t, fixture, transfer.Upload, "/upload.txt", int64(len(content)))
	info := openTransfer(t, extension, task, "upload")

	if err := manager.Write(info.ID, beginFrame(t)); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, dataFrame(t, content)); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, frameBytes(t, transfer.FrameFinish, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Wait(context.Background(), info.ID, 3e9); err != nil {
		t.Fatal(err)
	}
	output, _, err := manager.SnapshotBytes(info.ID, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	final := terminalFrame(t, framesFrom(t, output))
	if final.Type != transfer.FrameDone {
		t.Fatalf("上传没有成功终止: %+v", final)
	}
	var done transfer.Done
	if err := json.Unmarshal(final.Payload, &done); err != nil {
		t.Fatal(err)
	}
	if done.Bytes != int64(len(content)) || done.Path != "/upload.txt" {
		t.Fatalf("完成帧不对: %+v", done)
	}
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		remote, err := client.Open("/upload.txt")
		if err != nil {
			t.Fatal(err)
		}
		defer remote.Close()
		got, err := io.ReadAll(remote)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, content) {
			t.Fatalf("目标内容不一致: %d 字节", len(got))
		}
	})
	for _, name := range remoteEntries(t, fixture, "/") {
		if strings.HasPrefix(name, ".zrcin-") {
			t.Fatalf("上传完成后仍有临时文件: %s", name)
		}
	}
}

// An abort must remove the temporary name; the requested path must never
// appear even for an instant after the operator cancelled.
func TestFileOpenerAbortRemovesTheTemporaryFile(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, manager := transferExtension(t)
	task := transferTask(t, fixture, transfer.Upload, "/aborted.txt", 1024)
	info := openTransfer(t, extension, task, "abort-upload")
	if err := manager.Write(info.ID, beginFrame(t)); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, dataFrame(t, []byte("partial"))); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, frameBytes(t, transfer.FrameAbort, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Wait(context.Background(), info.ID, 3e9); err != nil {
		t.Fatal(err)
	}
	output, _, err := manager.SnapshotBytes(info.ID, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	final := terminalFrame(t, framesFrom(t, output))
	if final.Type != transfer.FrameError {
		t.Fatalf("取消后没有错误终止帧: %+v", final)
	}
	var failure transfer.Failure
	if err := json.Unmarshal(final.Payload, &failure); err != nil {
		t.Fatal(err)
	}
	if failure.Code != transfer.CodeAborted {
		t.Fatalf("取消的错误码不对: %+v", failure)
	}
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		if _, err := client.Stat("/aborted.txt"); !transferNotExist(err) {
			t.Fatalf("取消后目标文件存在: %v", err)
		}
	})
	for _, name := range remoteEntries(t, fixture, "/") {
		if strings.HasPrefix(name, ".zrcin-") {
			t.Fatalf("取消后仍留下临时文件: %s", name)
		}
	}
}

// A dropped session ends input without a FrameAbort; the same cleanup must run.
func TestFileOpenerDisconnectRemovesTheTemporaryFile(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, manager := transferExtension(t)
	task := transferTask(t, fixture, transfer.Upload, "/disconnected.txt", 1024)
	info := openTransfer(t, extension, task, "disconnect-upload")
	if err := manager.Write(info.ID, beginFrame(t)); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, dataFrame(t, []byte("partial"))); err != nil {
		t.Fatal(err)
	}
	if err := manager.Kill(info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Wait(context.Background(), info.ID, 3e9); err != nil {
		t.Fatal(err)
	}
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		if _, err := client.Stat("/disconnected.txt"); !transferNotExist(err) {
			t.Fatalf("断开后目标文件存在: %v", err)
		}
	})
	for _, name := range remoteEntries(t, fixture, "/") {
		if strings.HasPrefix(name, ".zrcin-") {
			t.Fatalf("断开后仍留下临时文件: %s", name)
		}
	}
}

// Finish with an impossible rename: the old target must survive and the
// temporary file must not be left behind.
func TestFileOpenerRenameFailureKeepsTheTargetAndRemovesTheTemporaryFile(t *testing.T) {
	fixture := sshtest.Start(t)
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		if err := client.Mkdir("/taken"); err != nil {
			t.Fatal(err)
		}
	})
	extension, manager := transferExtension(t)
	task := transferTask(t, fixture, transfer.Upload, "/taken", 2)
	info := openTransfer(t, extension, task, "rename-fails")
	if err := manager.Write(info.ID, beginFrame(t)); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, dataFrame(t, []byte("xx"))); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, frameBytes(t, transfer.FrameFinish, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Wait(context.Background(), info.ID, 3e9); err != nil {
		t.Fatal(err)
	}
	output, _, err := manager.SnapshotBytes(info.ID, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	final := terminalFrame(t, framesFrom(t, output))
	if final.Type != transfer.FrameError {
		t.Fatalf("改名失败没有按失败收尾: %+v", final)
	}
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		info, err := client.Stat("/taken")
		if err != nil || !info.IsDir() {
			t.Fatalf("改名失败后目标目录被改变: %+v %v", info, err)
		}
	})
	for _, name := range remoteEntries(t, fixture, "/") {
		if strings.HasPrefix(name, ".zrcin-") {
			t.Fatalf("改名失败后仍留下临时文件: %s", name)
		}
	}
}

// One byte over the declared size is a named too_large, not a truncated file.
func TestFileOpenerRefusesContentOverTheDeclaredSize(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, manager := transferExtension(t)
	task := transferTask(t, fixture, transfer.Upload, "/too-big.txt", 4)
	info := openTransfer(t, extension, task, "too-big")
	if err := manager.Write(info.ID, beginFrame(t)); err != nil {
		t.Fatal(err)
	}
	if err := manager.Write(info.ID, dataFrame(t, []byte("12345"))); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Wait(context.Background(), info.ID, 3e9); err != nil {
		t.Fatal(err)
	}
	output, _, err := manager.SnapshotBytes(info.ID, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	final := terminalFrame(t, framesFrom(t, output))
	var failure transfer.Failure
	if err := json.Unmarshal(final.Payload, &failure); err != nil {
		t.Fatal(err)
	}
	if final.Type != transfer.FrameError || failure.Code != transfer.CodeTooLarge {
		t.Fatalf("超声明大小没有点名 too_large: %+v %+v", final, failure)
	}
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		if _, err := client.Stat("/too-big.txt"); !transferNotExist(err) {
			t.Fatalf("超限后目标文件存在: %v", err)
		}
	})
}

func TestFileOpenerDownloadsMetaDataAndDone(t *testing.T) {
	fixture := sshtest.Start(t)
	content := bytes.Repeat([]byte("download-data-"), 200)
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		file, err := client.Create("/download.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	})
	extension, manager := transferExtension(t)
	task := transferTask(t, fixture, transfer.Download, "/download.txt", 0)
	info := openTransfer(t, extension, task, "download")
	if _, err := manager.Wait(context.Background(), info.ID, 3e9); err != nil {
		t.Fatal(err)
	}
	output, _, err := manager.SnapshotBytes(info.ID, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	frames := framesFrom(t, output)
	if len(frames) < 3 || frames[0].Type != transfer.FrameMeta {
		t.Fatalf("下载没有先给元数据: %v", frames)
	}
	var meta transfer.Meta
	if err := json.Unmarshal(frames[0].Payload, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Size != int64(len(content)) {
		t.Fatalf("元数据大小不对: %+v", meta)
	}
	var got []byte
	for _, frame := range frames {
		if frame.Type == transfer.FrameData {
			got = append(got, frame.Payload...)
		}
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("下载内容不一致: %d 字节", len(got))
	}
	final := terminalFrame(t, frames)
	if final.Type != transfer.FrameDone {
		t.Fatalf("下载没有成功终止: %+v", final)
	}
	var done transfer.Done
	if err := json.Unmarshal(final.Payload, &done); err != nil {
		t.Fatal(err)
	}
	if done.Bytes != int64(len(content)) {
		t.Fatalf("下载完成字节数不对: %+v", done)
	}
}

// Dialing happens after Opened so a slow target is not retried with a consumed
// ticket; an authentication failure must still be a named frame.
func TestFileOpenerReportsAuthenticationFailureInTheSession(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, manager := transferExtension(t)
	task := transferTask(t, fixture, transfer.Download, "/x", 0)
	task.Credential.Password = "wrong-password"
	info := openTransfer(t, extension, task, "bad-auth")
	if _, err := manager.Wait(context.Background(), info.ID, 3e9); err != nil {
		t.Fatal(err)
	}
	output, _, err := manager.SnapshotBytes(info.ID, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	final := terminalFrame(t, framesFrom(t, output))
	var failure transfer.Failure
	if err := json.Unmarshal(final.Payload, &failure); err != nil {
		t.Fatal(err)
	}
	if final.Type != transfer.FrameError || failure.Code != transfer.CodeAuth {
		t.Fatalf("认证失败没有点名 auth_failed: %+v %+v", final, failure)
	}
	if strings.Contains(failure.Message, "wrong-password") {
		t.Fatalf("认证错误泄露了口令: %s", failure.Message)
	}
}

func TestFileOpenerDownloadAbortStopsTheStream(t *testing.T) {
	fixture := sshtest.Start(t)
	content := bytes.Repeat([]byte("download-abort-"), 1<<17)
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		file, err := client.Create("/large.bin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	})
	extension, manager := transferExtension(t)
	task := transferTask(t, fixture, transfer.Download, "/large.bin", 0)
	info := openTransfer(t, extension, task, "abort-download")
	if err := manager.Write(info.ID, frameBytes(t, transfer.FrameAbort, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Wait(context.Background(), info.ID, 5e9); err != nil {
		t.Fatal(err)
	}
	withRemoteSFTP(t, fixture, func(client *sftp.Client) {
		remote, err := client.Open("/large.bin")
		if err != nil {
			t.Fatal(err)
		}
		defer remote.Close()
		got, err := io.ReadAll(remote)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, content) {
			t.Fatalf("取消下载改变了目标文件: %d 字节", len(got))
		}
	})
}

func TestFileTransferTicketMustBePrivateAndOneTime(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, _ := transferExtension(t)
	task := transferTask(t, fixture, transfer.Download, "/x", 0)
	name := writeTransferTicket(t, task)
	if err := os.Chmod(name, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := extension.FileOpener()(context.Background(), runtimeproc.OpenSpec{
		Kind: "file", Name: "wide-ticket", Args: []string{name},
	})
	if err == nil || !strings.Contains(err.Error(), "权限") {
		t.Fatalf("过宽的票据没有被拒: %v", err)
	}
	if _, statErr := os.Stat(name); !os.IsNotExist(statErr) {
		t.Fatalf("被拒的票据没有被删除: %v", statErr)
	}
}

func TestFileTransferRefusesOverTheNodeLimit(t *testing.T) {
	fixture := sshtest.Start(t)
	extension, _ := transferExtension(t)
	extension.fileActive = MaxFileTransfers
	task := transferTask(t, fixture, transfer.Download, "/x", 0)
	_, err := extension.FileOpener()(context.Background(), runtimeproc.OpenSpec{
		Kind: "file", Name: "busy", Args: []string{writeTransferTicket(t, task)},
	})
	if err == nil || !strings.Contains(err.Error(), "忙") {
		t.Fatalf("节点超限没有回答忙: %v", err)
	}
}

func beginFrame(t *testing.T) []byte {
	t.Helper()
	return frameBytes(t, transfer.FrameBegin, nil)
}

func dataFrame(t *testing.T, data []byte) []byte {
	t.Helper()
	return frameBytes(t, transfer.FrameData, data)
}

func frameBytes(t *testing.T, kind byte, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	if err := transfer.WriteFrame(&buffer, kind, payload); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}
