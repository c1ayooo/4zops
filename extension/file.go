package extension

// File transfer source for the engine's PTY bridge. The control plane writes
// one transfer ticket (connection, sealed credential, direction, path, size)
// and opens kind=file. The ticket is read and deleted before SFTP starts; file
// bytes travel only as frames on the bridge. An upload writes a temporary name
// in the destination directory and renames on Finish, so an interrupted
// transfer never leaves a file under the requested name.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sync"
	"sync/atomic"
	"time"

	runtimeproc "github.com/chainreactors/utils/proc"
	"github.com/pkg/sftp"

	"github.com/c1ayooo/4zops/ops"
	"github.com/c1ayooo/4zops/ops/transfer"
)

const transferProgressStep = transfer.MaxFramePayload

// FileOpener is the PTY bridge's kind=file source. It shares the terminal
// opener's session registry; Load supplies it before the bridge calls the
// opener. Dialing uses the extension's explicit proxy input (empty means
// direct), never the engine's model-tool egress endpoint.
func (e *Extension) FileOpener() runtimeproc.OpenFunc {
	return func(ctx context.Context, spec runtimeproc.OpenSpec) (runtimeproc.OpenResult, error) {
		if e == nil || e.sessions == nil {
			return runtimeproc.OpenResult{}, errors.New("文件传输执行体未装配")
		}
		starter, ok := e.sessions.(sessionStarter)
		if !ok {
			return runtimeproc.OpenResult{}, errors.New("节点进程注册表不支持启动会话")
		}
		if len(spec.Args) != 1 || spec.Args[0] == "" {
			return runtimeproc.OpenResult{}, errors.New("文件传输任务票据缺失")
		}
		task, err := readTransferTask(spec.Args[0])
		if err != nil {
			return runtimeproc.OpenResult{}, err
		}
		connection, err := ops.NewConnection(task.Connection)
		if err != nil {
			return runtimeproc.OpenResult{}, err
		}
		dialer, err := e.dialer()
		if err != nil {
			return runtimeproc.OpenResult{}, fmt.Errorf("节点出网代理不可用：%w", err)
		}
		if !e.acquireFile() {
			return runtimeproc.OpenResult{}, fmt.Errorf("文件传输忙：节点并发传输已达上限（%d），请稍后再试", MaxFileTransfers)
		}
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(e.releaseFile) }
		input, inputWriter := io.Pipe()
		output, outputWriter := io.Pipe()
		var outputOnce sync.Once
		closeOutput := func() { outputOnce.Do(func() { _ = outputWriter.Close() }) }
		sessionCtx, cancel := context.WithCancel(ctx)
		var transportMu sync.Mutex
		var transportClose func()
		setTransport := func(close func()) {
			transportMu.Lock()
			transportClose = close
			transportMu.Unlock()
		}
		closeTransport := func() {
			transportMu.Lock()
			close := transportClose
			transportClose = nil
			transportMu.Unlock()
			if close != nil {
				close()
			}
		}
		completed := make(chan runtimeproc.Result, 1)
		go func() {
			result := runFileSession(sessionCtx, task, connection, dialer, input, outputWriter, setTransport)
			closeTransport()
			closeOutput()
			release()
			completed <- result
		}()

		var closeOnce sync.Once
		closeAll := func() error {
			closeOnce.Do(func() {
				cancel()
				// Closing input is what makes an interrupted upload remove its
				// temporary file. The transport is torn down after a short
				// grace period so cleanup can use it; normal completion has
				// already closed it.
				_ = inputWriter.Close()
				closeOutput()
				time.AfterFunc(5*time.Second, closeTransport)
			})
			return nil
		}

		attachment := runtimeproc.Attached{
			Shape: runtimeproc.ShapeExtern,
			Wait:  func() runtimeproc.Result { return <-completed },
			Signal: func(runtimeproc.Signal) error {
				return closeAll()
			},
			Output: output,
			Input:  inputWriter,
			Close:  closeAll,
		}
		info, err := starter.Start(ctx, runtimeproc.Spec{
			Name:    spec.Name,
			Kind:    "file",
			Command: "file " + string(task.Direction) + " " + task.Path,
		}, runtimeproc.AttachFunc(func(context.Context) (*runtimeproc.Attached, error) {
			return &attachment, nil
		}))
		if err != nil {
			_ = closeAll()
			return runtimeproc.OpenResult{}, err
		}
		return runtimeproc.OpenResult{Info: info}, nil
	}
}

// runFileSession dials the target inside the started session. The opener
// returns before this work so the engine sees Opened immediately and does not
// retry a slow target with an already-consumed one-time ticket. Dial and SFTP
// failures become named Error frames instead of an Open failure.
func runFileSession(ctx context.Context, task transfer.Task, connection ops.Connection, dialer ops.Dialer, input io.Reader, output io.Writer, setTransport func(func())) runtimeproc.Result {
	fail := func(code, message string) runtimeproc.Result {
		_ = transfer.JSONFrame(output, transfer.FrameError, transfer.Failure{Code: code, Message: message})
		return runtimeproc.Result{Err: errors.New(message), Exited: true, ExitCode: 1}
	}
	credential := task.Credential
	task.Credential = transfer.Credential{}
	client, err := ops.Dial(ctx, dialer, connection, credential.OpsCredential())
	credential = transfer.Credential{}
	if err != nil {
		return fail(dialFailureCode(err), err.Error())
	}
	fileClient, err := sftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		return fail(transfer.CodeNetwork, "目标 SFTP 不可用："+err.Error())
	}
	setTransport(func() {
		_ = fileClient.Close()
		_ = client.Close()
	})
	return runTransfer(ctx, task, fileClient, input, output)
}

func dialFailureCode(err error) string {
	switch {
	case errors.Is(err, ops.ErrCredential):
		return transfer.CodeAuth
	case errors.Is(err, ops.ErrDial):
		return transfer.CodeNetwork
	case errors.Is(err, context.DeadlineExceeded):
		return transfer.CodeTimeout
	case errors.Is(err, context.Canceled):
		return transfer.CodeAborted
	default:
		return transfer.CodeFailed
	}
}

func (e *Extension) acquireFile() bool {
	e.fileMu.Lock()
	defer e.fileMu.Unlock()
	if e.fileActive >= MaxFileTransfers {
		return false
	}
	e.fileActive++
	return true
}

func (e *Extension) releaseFile() {
	e.fileMu.Lock()
	if e.fileActive > 0 {
		e.fileActive--
	}
	e.fileMu.Unlock()
}

func readTransferTask(name string) (transfer.Task, error) {
	raw, err := readPrivateTicket(name)
	if err != nil {
		return transfer.Task{}, err
	}
	var task transfer.Task
	if err := json.Unmarshal(raw, &task); err != nil {
		return transfer.Task{}, errors.New("文件传输任务票据不是合法 JSON")
	}
	if err := task.Validate(); err != nil {
		return transfer.Task{}, err
	}
	return task, nil
}

func runTransfer(ctx context.Context, task transfer.Task, fileClient *sftp.Client, input io.Reader, output io.Writer) runtimeproc.Result {
	fail := func(code, message string) runtimeproc.Result {
		_ = transfer.JSONFrame(output, transfer.FrameError, transfer.Failure{Code: code, Message: message})
		return runtimeproc.Result{Err: errors.New(message), Exited: true, ExitCode: 1}
	}
	if ctx.Err() != nil {
		return fail(transfer.CodeAborted, "文件传输已取消")
	}
	if task.Direction == transfer.Upload {
		return runUpload(task, fileClient, input, output, fail)
	}
	return runDownload(ctx, task, fileClient, input, output, fail)
}

func runUpload(task transfer.Task, fileClient *sftp.Client, input io.Reader, output io.Writer, fail func(string, string) runtimeproc.Result) runtimeproc.Result {
	if task.Path == "/" {
		return fail(transfer.CodeInvalid, "上传目标不能是根目录")
	}
	tempPath, err := transferTempPath(task.Path)
	if err != nil {
		return fail(transfer.CodeInvalid, err.Error())
	}
	file, err := fileClient.Create(tempPath)
	if err != nil {
		return fail(failureCode(err), "无法创建临时文件："+err.Error())
	}
	committed := false
	begin := false
	var total int64
	progressed := int64(0)
	cleanup := func() string {
		if committed {
			return ""
		}
		_ = file.Close()
		if removeErr := fileClient.Remove(tempPath); removeErr != nil && !transferNotExist(removeErr) {
			return fmt.Sprintf("临时文件 %s 未能删除（%v），请在目标上按此路径清理", tempPath, removeErr)
		}
		return ""
	}
	failAfterCleanup := func(code, message string) runtimeproc.Result {
		if left := cleanup(); left != "" {
			return fail(transfer.CodeResidual, message+"；"+left)
		}
		return fail(code, message)
	}
	for {
		frame, readErr := transfer.ReadFrame(input)
		if readErr != nil {
			return failAfterCleanup(transfer.CodeAborted, "上传在完成前中断，未生成目标文件")
		}
		switch frame.Type {
		case transfer.FrameBegin:
			if begin || total > 0 {
				return failAfterCleanup(transfer.CodeInvalid, "上传序列重复开始")
			}
			begin = true
		case transfer.FrameData:
			if !begin {
				return failAfterCleanup(transfer.CodeInvalid, "上传数据出现在开始帧之前")
			}
			total += int64(len(frame.Payload))
			if total > task.Size {
				return failAfterCleanup(transfer.CodeTooLarge, fmt.Sprintf("上传内容超过声明的 %d 字节，未生成目标文件", task.Size))
			}
			written, writeErr := file.Write(frame.Payload)
			if writeErr != nil || written != len(frame.Payload) {
				if writeErr == nil {
					writeErr = io.ErrShortWrite
				}
				return failAfterCleanup(failureCode(writeErr), "写入临时文件失败："+writeErr.Error())
			}
			if total-progressed >= transferProgressStep {
				progressed = total
				_ = transfer.JSONFrame(output, transfer.FrameProgress, transfer.Progress{Sent: total, Total: task.Size})
			}
		case transfer.FrameFinish:
			if !begin {
				return failAfterCleanup(transfer.CodeInvalid, "上传在开始帧之前结束")
			}
			if total != task.Size {
				return failAfterCleanup(transfer.CodeFailed, fmt.Sprintf("收到 %d 字节，与声明的 %d 字节不一致，未生成目标文件", total, task.Size))
			}
			if closeErr := file.Close(); closeErr != nil {
				return failAfterCleanup(failureCode(closeErr), "关闭临时文件失败："+closeErr.Error())
			}
			if renameErr := transferRename(fileClient, tempPath, task.Path); renameErr != nil {
				return failAfterCleanup(failureCode(renameErr), "改名到目标失败："+renameErr.Error())
			}
			committed = true
			if total > progressed {
				_ = transfer.JSONFrame(output, transfer.FrameProgress, transfer.Progress{Sent: total, Total: task.Size})
			}
			_ = transfer.JSONFrame(output, transfer.FrameDone, transfer.Done{Bytes: total, Path: task.Path})
			return runtimeproc.Result{Exited: true}
		case transfer.FrameAbort:
			code, message := transfer.CodeAborted, "上传已取消，未生成目标文件"
			if len(frame.Payload) > 0 {
				var requested transfer.Failure
				if json.Unmarshal(frame.Payload, &requested) == nil && transfer.KnownFailure(requested.Code) &&
					requested.Code != transfer.CodeResidual {
					code, message = requested.Code, requested.Message
				}
			}
			return failAfterCleanup(code, message)
		default:
			return failAfterCleanup(transfer.CodeInvalid, fmt.Sprintf("上传收到未知帧类型 %d", frame.Type))
		}
	}
}

func runDownload(ctx context.Context, task transfer.Task, fileClient *sftp.Client, input io.Reader, output io.Writer, fail func(string, string) runtimeproc.Result) runtimeproc.Result {
	info, err := fileClient.Stat(task.Path)
	if err != nil {
		return fail(failureCode(err), "无法读取目标文件："+err.Error())
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return fail(transfer.CodeInvalid, "下载目标不是普通文件")
	}
	if info.Size() > transfer.MaxFileBytes {
		return fail(transfer.CodeTooLarge, fmt.Sprintf("目标文件 %d 字节，超过单文件上限 %d 字节", info.Size(), transfer.MaxFileBytes))
	}
	file, err := fileClient.Open(task.Path)
	if err != nil {
		return fail(failureCode(err), "无法打开目标文件："+err.Error())
	}
	defer file.Close()
	if closer, ok := input.(io.Closer); ok {
		defer closer.Close()
	}

	var aborted atomic.Bool
	var completed atomic.Bool
	go func() {
		for {
			frame, readErr := transfer.ReadFrame(input)
			if readErr != nil {
				if !completed.Load() {
					aborted.Store(true)
					_ = file.Close()
				}
				return
			}
			if frame.Type == transfer.FrameAbort {
				if !completed.Load() {
					aborted.Store(true)
					_ = file.Close()
				}
				return
			}
		}
	}()
	if err := transfer.JSONFrame(output, transfer.FrameMeta, transfer.Meta{Size: info.Size()}); err != nil {
		return runtimeproc.Result{Err: err, Exited: true, ExitCode: 1}
	}
	buf := make([]byte, transfer.MaxFramePayload)
	var total int64
	progressed := int64(0)
	for {
		if ctx.Err() != nil || aborted.Load() {
			return fail(transfer.CodeAborted, "下载已取消")
		}
		n, readErr := file.Read(buf)
		if n > 0 {
			if err := transfer.WriteFrame(output, transfer.FrameData, buf[:n]); err != nil {
				return runtimeproc.Result{Err: err, Exited: true, ExitCode: 1}
			}
			total += int64(n)
			if total > transfer.MaxFileBytes {
				return fail(transfer.CodeTooLarge, fmt.Sprintf("目标文件超过单文件上限 %d 字节", transfer.MaxFileBytes))
			}
			if total-progressed >= transferProgressStep {
				progressed = total
				_ = transfer.JSONFrame(output, transfer.FrameProgress, transfer.Progress{Sent: total, Total: info.Size()})
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			if aborted.Load() {
				return fail(transfer.CodeAborted, "下载已取消")
			}
			return fail(failureCode(readErr), "读取目标文件失败："+readErr.Error())
		}
	}
	if aborted.Load() {
		return fail(transfer.CodeAborted, "下载已取消")
	}
	if total != info.Size() {
		return fail(transfer.CodeFailed, fmt.Sprintf("读取 %d 字节，与开始时的 %d 字节不一致，文件可能在传输中发生变化，未报告完成", total, info.Size()))
	}
	completed.Store(true)
	if total > progressed {
		_ = transfer.JSONFrame(output, transfer.FrameProgress, transfer.Progress{Sent: total, Total: info.Size()})
	}
	_ = transfer.JSONFrame(output, transfer.FrameDone, transfer.Done{Bytes: total, Path: task.Path})
	return runtimeproc.Result{Exited: true}
}

func transferTempPath(target string) (string, error) {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("无法生成临时文件名称：%w", err)
	}
	temp := path.Join(path.Dir(target), ".zrcin-"+hex.EncodeToString(random[:])+".part")
	if len(temp) > 4096 {
		return "", errors.New("临时文件路径超过 4096 字节")
	}
	return temp, nil
}

// transferRename prefers the OpenSSH posix-rename extension, which replaces an
// existing destination, and falls back to the standard rename for servers that
// do not advertise it. A failed standard rename leaves the target untouched and
// the caller removes the temporary file.
func transferRename(fileClient *sftp.Client, oldPath, newPath string) error {
	err := fileClient.PosixRename(oldPath, newPath)
	if err == nil {
		return nil
	}
	var status *sftp.StatusError
	if errors.As(err, &status) && status.FxCode() == sftp.ErrSSHFxOpUnsupported {
		return fileClient.Rename(oldPath, newPath)
	}
	return err
}

func failureCode(err error) string {
	var fileErr *ops.FileError
	if errors.As(err, &fileErr) {
		switch fileErr.Failure {
		case ops.FileFailureNotFound:
			return transfer.CodeNotFound
		case ops.FileFailurePermission:
			return transfer.CodePermission
		case ops.FileFailureTimeout:
			return transfer.CodeTimeout
		case ops.FileFailureNetwork:
			return transfer.CodeNetwork
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return transfer.CodeTimeout
	}
	if errors.Is(err, context.Canceled) {
		return transfer.CodeAborted
	}
	if transferNotExist(err) {
		return transfer.CodeNotFound
	}
	var status *sftp.StatusError
	if errors.As(err, &status) {
		switch status.FxCode() {
		case sftp.ErrSSHFxPermissionDenied:
			return transfer.CodePermission
		case sftp.ErrSSHFxNoSuchFile:
			return transfer.CodeNotFound
		}
	}
	if errors.Is(err, os.ErrPermission) {
		return transfer.CodePermission
	}
	return transfer.CodeFailed
}

func transferNotExist(err error) bool {
	var status *sftp.StatusError
	if errors.As(err, &status) && status.FxCode() == sftp.ErrSSHFxNoSuchFile {
		return true
	}
	return errors.Is(err, os.ErrNotExist)
}
