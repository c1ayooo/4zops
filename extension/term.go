package extension

// SSH terminal session source for the engine's PTY bridge. The control plane
// writes one task ticket (connection + sealed credential) into the case
// directory and opens kind=ssh with the ticket path as the only argument. The
// node reads and deletes the ticket, dials the target with ops.Dial, and hands
// the engine a byte-exact attachment: input goes to the SSH channel, output
// comes back live, resize maps to the channel's window, and waiting reports
// the exit. No credential travels through the terminal stream.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	runtimeproc "github.com/chainreactors/utils/proc"
	"golang.org/x/crypto/ssh"

	"github.com/c1ayooo/4zops/ops"
	"github.com/c1ayooo/4zops/ops/probe"
	"github.com/c1ayooo/4zops/ops/proxydial"
)

const maxTerminalTicket = 1 << 20

type sessionStarter interface {
	Start(context.Context, runtimeproc.Spec, runtimeproc.Attachment) (runtimeproc.Info, error)
}

// TerminalOpener is the PTY bridge's kind=ssh source. It is a closure over the
// extension because the composition installs the bridge before either
// extension is loaded; by the time the opener is called, Load has supplied the
// session registry and egress endpoint.
func (e *Extension) TerminalOpener() runtimeproc.OpenFunc {
	return func(ctx context.Context, spec runtimeproc.OpenSpec) (runtimeproc.OpenResult, error) {
		if e == nil || e.sessions == nil {
			return runtimeproc.OpenResult{}, errors.New("SSH 终端执行体未装配")
		}
		starter, ok := e.sessions.(sessionStarter)
		if !ok {
			return runtimeproc.OpenResult{}, errors.New("节点进程注册表不支持启动会话")
		}
		if len(spec.Args) != 1 || spec.Args[0] == "" {
			return runtimeproc.OpenResult{}, errors.New("SSH 终端任务票据缺失")
		}
		task, err := readTerminalTask(spec.Args[0])
		if err != nil {
			return runtimeproc.OpenResult{}, err
		}
		connection, err := ops.NewConnection(task.Connection)
		if err != nil {
			return runtimeproc.OpenResult{}, err
		}
		target := connection.Address()
		if !e.acquireTerminal(target) {
			return runtimeproc.OpenResult{}, fmt.Errorf("SSH 终端忙：目标 %s 的并发会话已达上限（每目标 %d，每节点 %d），请稍后再试", target, MaxSSHTerminals, MaxSSHTerminalsPerNode)
		}
		release := func() { e.releaseTerminal(target) }
		fail := func(err error) (runtimeproc.OpenResult, error) {
			release()
			return runtimeproc.OpenResult{}, err
		}
		credential := ops.Credential{
			Password: task.Credential.Password, PrivateKey: task.Credential.PrivateKey,
			Passphrase: task.Credential.Passphrase,
		}
		dialer, err := proxydial.New(e.proxyURL())
		if err != nil {
			return fail(fmt.Errorf("节点出网代理不可用：%w", err))
		}
		client, err := ops.Dial(ctx, dialer, connection, credential)
		if err != nil {
			return fail(err)
		}
		session, err := client.NewSession()
		if err != nil {
			client.Close()
			return fail(err)
		}
		failSession := func(err error) (runtimeproc.OpenResult, error) {
			_ = session.Close()
			_ = client.Close()
			return fail(err)
		}
		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := session.RequestPty("xterm-256color", spec.Rows, spec.Cols, modes); err != nil {
			return failSession(err)
		}
		stdin, err := session.StdinPipe()
		if err != nil {
			return failSession(err)
		}
		stdout, err := session.StdoutPipe()
		if err != nil {
			return failSession(err)
		}
		stderr, err := session.StderrPipe()
		if err != nil {
			return failSession(err)
		}
		if err := session.Shell(); err != nil {
			return failSession(err)
		}

		output, outputWriter := io.Pipe()
		var lastActivity atomic.Int64
		lastActivity.Store(time.Now().UnixNano())
		var pumps sync.WaitGroup
		pumps.Add(2)
		copyOutput := func(reader io.Reader) {
			defer pumps.Done()
			buf := make([]byte, 32*1024)
			for {
				n, err := reader.Read(buf)
				if n > 0 {
					lastActivity.Store(time.Now().UnixNano())
					if _, writeErr := outputWriter.Write(buf[:n]); writeErr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}
		go copyOutput(stdout)
		go copyOutput(stderr)
		go func() {
			pumps.Wait()
			_ = outputWriter.Close()
		}()

		var closeOnce sync.Once
		closeAll := func() error {
			closeOnce.Do(func() {
				_ = stdin.Close()
				_ = session.Close()
				_ = client.Close()
				release()
			})
			return nil
		}
		waitResult := make(chan runtimeproc.Result, 1)
		go func() {
			err := session.Wait()
			result := runtimeproc.Result{Err: err, Exited: true}
			var exit *ssh.ExitError
			if errors.As(err, &exit) {
				result.ExitCode = exit.ExitStatus()
			}
			waitResult <- result
		}()
		attachment := runtimeproc.Attached{
			Shape: runtimeproc.ShapeExtern,
			Wait:  func() runtimeproc.Result { return <-waitResult },
			Signal: func(runtimeproc.Signal) error {
				// Any stop rung ends the SSH channel; the manager then observes
				// Wait returning and records the terminal state.
				return closeAll()
			},
			Output: output,
			Input:  activityWriter{writer: stdin, last: &lastActivity},
			Resize: func(cols, rows int) error {
				return session.WindowChange(rows, cols)
			},
			Live: func(context.Context) error {
				idleLimit := e.termIdle
				if idleLimit <= 0 {
					idleLimit = SSHTerminalIdle
				}
				if idle := time.Since(time.Unix(0, lastActivity.Load())); idle > idleLimit {
					return fmt.Errorf("SSH 终端空闲超过 %s", idleLimit)
				}
				return nil
			},
			Close: closeAll,
		}
		liveEvery := e.termLive
		if liveEvery <= 0 {
			liveEvery = time.Minute
		}
		info, err := starter.Start(ctx, runtimeproc.Spec{
			Name: spec.Name, Kind: "ssh", Command: "ssh " + connection.Username() + "@" + connection.Address(),
			// Idle is enforced by Live; Spec.Timeout stays zero so an active
			// session is not cut at a fixed wall clock.
			LiveEvery: liveEvery,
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

type activityWriter struct {
	writer io.WriteCloser
	last   *atomic.Int64
}

func (w activityWriter) Write(data []byte) (int, error) {
	w.last.Store(time.Now().UnixNano())
	return w.writer.Write(data)
}

func (w activityWriter) Close() error { return w.writer.Close() }

func (e *Extension) acquireTerminal(target string) bool {
	e.termMu.Lock()
	defer e.termMu.Unlock()
	if e.termActive == nil {
		e.termActive = make(map[string]int)
	}
	if e.termActive[target] >= MaxSSHTerminals || e.termTotal >= MaxSSHTerminalsPerNode {
		return false
	}
	e.termActive[target]++
	e.termTotal++
	return true
}

func (e *Extension) releaseTerminal(target string) {
	e.termMu.Lock()
	if e.termActive[target] > 0 {
		e.termActive[target]--
		if e.termActive[target] == 0 {
			delete(e.termActive, target)
		}
	}
	if e.termTotal > 0 {
		e.termTotal--
	}
	e.termMu.Unlock()
}

func readTerminalTask(path string) (probe.Task, error) {
	info, err := os.Stat(path)
	if err != nil {
		return probe.Task{}, errors.New("SSH 终端任务票据无法读取")
	}
	if info.Size() > maxTerminalTicket {
		_ = os.Remove(path)
		return probe.Task{}, errors.New("SSH 终端任务票据过大")
	}
	// Windows synthesises a permission string for regular files; the 0600
	// ticket contract is a POSIX property. The file is still deleted before
	// use, and Windows nodes rely on the case directory ACL.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		_ = os.Remove(path)
		return probe.Task{}, errors.New("SSH 终端任务票据权限过宽")
	}
	raw, err := os.ReadFile(path)
	// One-time ticket: gone before the credential can be replayed.
	_ = os.Remove(path)
	if err != nil {
		return probe.Task{}, errors.New("SSH 终端任务票据无法读取")
	}
	var task probe.Task
	if err := json.Unmarshal(raw, &task); err != nil {
		return probe.Task{}, errors.New("SSH 终端任务票据不是合法 JSON")
	}
	if task.Op != probe.OpProbe {
		return probe.Task{}, errors.New("SSH 终端任务票据的操作词不匹配")
	}
	if err := task.Validate(); err != nil {
		return probe.Task{}, err
	}
	return task, nil
}
