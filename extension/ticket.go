package extension

// One-time task tickets for the PTY bridge sources. The control plane writes
// the ticket 0600; the node reads and deletes it before using any credential.
// Terminal and file transfer share this file-level contract so the permission,
// size and one-time rules cannot drift apart.

import (
	"errors"
	"os"
	"runtime"
)

const maxOneTimeTicket = 1 << 20

func readPrivateTicket(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, errors.New("任务票据无法读取")
	}
	if info.Size() > maxOneTimeTicket {
		_ = os.Remove(name)
		return nil, errors.New("任务票据过大")
	}
	// Windows synthesises a permission string for regular files; the 0600
	// ticket contract is a POSIX property. The file is still deleted before
	// use, and Windows nodes rely on the case directory ACL.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		_ = os.Remove(name)
		return nil, errors.New("任务票据权限过宽")
	}
	raw, err := os.ReadFile(name)
	// One-time ticket: gone before the credential can be replayed.
	_ = os.Remove(name)
	if err != nil {
		return nil, errors.New("任务票据无法读取")
	}
	return raw, nil
}
