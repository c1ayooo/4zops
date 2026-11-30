package ops

// Request/response file operations on an SSH connection. Only directory-level
// work lives here: list one directory, make one directory, rename one path,
// remove one path without recursion. Large reads and writes belong to the
// interactive bridge in a later ticket.
//
// Every path goes through ValidatePath in this package. The node executor
// calls these functions; the control plane does not keep a second path check.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// SFTP v3 status codes from draft-ietf-secsh-filexfer-02. pkg/sftp exposes
// them as unexported fxerr values; matching the numeric code keeps this
// classification independent of that type.
const (
	sftpNoSuchFile  = 2
	sftpPermission  = 3
	sftpUnsupported = 8
)

// FileFailure classifies a file operation failure so the node executor can
// name the reason without matching SFTP error text.
type FileFailure string

const (
	FileFailureNotFound    FileFailure = "not_found"
	FileFailurePermission  FileFailure = "permission"
	FileFailureNotEmpty    FileFailure = "not_empty"
	FileFailureExists      FileFailure = "exists"
	FileFailureUnsupported FileFailure = "unsupported"
	FileFailureTimeout     FileFailure = "timeout"
	FileFailureNetwork     FileFailure = "network"
	FileFailureFailed      FileFailure = "failed"
)

// FileError wraps a file operation failure with its classification.
type FileError struct {
	Failure FileFailure
	Err     error
}

func (e *FileError) Error() string {
	if e == nil {
		return "ops: 文件操作失败"
	}
	if e.Err == nil {
		return "ops: 文件操作失败（" + string(e.Failure) + "）"
	}
	return "ops: 文件操作失败（" + string(e.Failure) + "）：" + e.Err.Error()
}

func (e *FileError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// FileEntry is one directory entry as the interface shows it. Mode is the
// POSIX permission string (for example "-rw-r--r--").
type FileEntry struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"mod_time"`
	IsDir   bool      `json:"is_dir"`
}

// DirListing is one bounded directory read. Truncated means the directory
// exceeded MaxDirectoryEntries; Note says so in the operator's language.
type DirListing struct {
	Path      string      `json:"path"`
	Entries   []FileEntry `json:"entries"`
	Truncated bool        `json:"truncated,omitempty"`
	Note      string      `json:"note,omitempty"`
}

// ValidatePath checks one remote path before any SFTP request. Paths are
// absolute and already clean: "." / ".." components, duplicate or trailing
// slashes and control characters are rejected instead of being rewritten.
func ValidatePath(value string) error {
	return validateFileField("path", value)
}

// ValidateTarget checks a rename destination with the same rules as
// ValidatePath but names the target field in the error.
func ValidateTarget(value string) error {
	return validateFileField("target", value)
}

func validateFileField(field, value string) error {
	if value == "" {
		return fieldErr(field, "不能为空")
	}
	if len(value) > 4096 {
		return fieldErr(field, "不能超过 4096 字节")
	}
	if strings.ContainsFunc(value, unicode.IsControl) {
		return fieldErr(field, "不能包含控制字符")
	}
	if !strings.HasPrefix(value, "/") {
		return fieldErr(field, "必须是绝对路径")
	}
	if path.Clean(value) != value {
		return fieldErr(field, "不能包含 .、..、重复斜杠或末尾斜杠")
	}
	return nil
}

// ListDirectory lists one directory with the bounded reader. Dot entries are
// omitted; the caller sees names, sizes, permissions and modification times.
func ListDirectory(ctx context.Context, client *ssh.Client, remote string) (*DirListing, error) {
	if err := ValidatePath(remote); err != nil {
		return nil, err
	}
	files, truncated, err := ReadDirBounded(ctx, client, remote)
	if err != nil {
		return nil, wrapFileError(err)
	}
	entries := make([]FileEntry, 0, len(files))
	for _, file := range files {
		if file.Name() == "." || file.Name() == ".." {
			continue
		}
		entries = append(entries, FileEntry{
			Name: file.Name(), Size: file.Size(), Mode: file.Mode().String(),
			ModTime: file.ModTime(), IsDir: file.IsDir(),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	listing := &DirListing{Path: remote, Entries: entries, Truncated: truncated}
	if truncated {
		listing.Note = fmt.Sprintf("目录超过 %d 条，已截断", MaxDirectoryEntries)
	}
	return listing, nil
}

// MakeDirectory creates exactly one directory. An existing path is refused
// instead of being reused: this is not mkdir -p.
func MakeDirectory(ctx context.Context, client *ssh.Client, remote string) error {
	if err := ValidatePath(remote); err != nil {
		return err
	}
	return withFileClient(ctx, client, func(c *sftp.Client) error {
		if _, err := c.Stat(remote); err == nil {
			return &FileError{Failure: FileFailureExists, Err: fmt.Errorf("目标 %s 已存在，未创建", remote)}
		} else if !isNotExist(err) {
			return wrapFileError(err)
		}
		if err := c.Mkdir(remote); err != nil {
			return wrapFileError(err)
		}
		return nil
	})
}

// RenamePath renames one path. It refuses when the destination already exists,
// because the server's overwrite behavior would otherwise be implicit; the
// error says that nothing ran.
func RenamePath(ctx context.Context, client *ssh.Client, from, to string) error {
	if err := ValidatePath(from); err != nil {
		return err
	}
	if err := validateFileField("target", to); err != nil {
		return err
	}
	if from == "/" || to == "/" {
		return fieldErr("path", "不能重命名根目录")
	}
	if from == to {
		return fieldErr("target", "不能与源路径相同")
	}
	return withFileClient(ctx, client, func(c *sftp.Client) error {
		if _, err := c.Stat(from); err != nil {
			return wrapFileError(err)
		}
		if _, err := c.Stat(to); err == nil {
			return &FileError{Failure: FileFailureExists, Err: fmt.Errorf("目标 %s 已存在；重命名会覆盖目标，未执行", to)}
		} else if !isNotExist(err) {
			return wrapFileError(err)
		}
		if err := c.Rename(from, to); err != nil {
			return wrapFileError(err)
		}
		return nil
	})
}

// RemovePath removes one file or one empty directory. A non-empty directory is
// refused with FileFailureNotEmpty; this function never recurses.
func RemovePath(ctx context.Context, client *ssh.Client, remote string) error {
	if err := ValidatePath(remote); err != nil {
		return err
	}
	if remote == "/" {
		return fieldErr("path", "不能删除根目录")
	}
	info, err := statPath(ctx, client, remote)
	if err != nil {
		return err
	}
	if info.IsDir() {
		entries, truncated, err := ReadDirBounded(ctx, client, remote)
		if err != nil {
			return wrapFileError(err)
		}
		count := 0
		for _, entry := range entries {
			if entry.Name() != "." && entry.Name() != ".." {
				count++
			}
		}
		if count > 0 {
			return &FileError{Failure: FileFailureNotEmpty, Err: fmt.Errorf("目录 %s 不是空的（%d 项），拒绝删除；不做递归删除", remote, count)}
		}
		if truncated {
			return &FileError{Failure: FileFailureFailed, Err: fmt.Errorf("目录 %s 的读取被截断，无法确认是否为空，未删除", remote)}
		}
		return withFileClient(ctx, client, func(c *sftp.Client) error {
			if err := c.RemoveDirectory(remote); err != nil {
				return wrapFileError(err)
			}
			return nil
		})
	}
	return withFileClient(ctx, client, func(c *sftp.Client) error {
		if err := c.Remove(remote); err != nil {
			return wrapFileError(err)
		}
		return nil
	})
}

func statPath(ctx context.Context, client *ssh.Client, remote string) (os.FileInfo, error) {
	var info os.FileInfo
	err := withFileClient(ctx, client, func(c *sftp.Client) error {
		got, err := c.Stat(remote)
		if err != nil {
			return wrapFileError(err)
		}
		info = got
		return nil
	})
	return info, err
}

func withFileClient(ctx context.Context, client *ssh.Client, fn func(*sftp.Client) error) error {
	if err := ctx.Err(); err != nil {
		return &FileError{Failure: FileFailureTimeout, Err: err}
	}
	fileClient, err := sftp.NewClient(client)
	if err != nil {
		return wrapFileError(err)
	}
	defer fileClient.Close()
	stop := context.AfterFunc(ctx, func() { fileClient.Close() })
	defer stop()
	return fn(fileClient)
}

func isNotExist(err error) bool {
	var status *sftp.StatusError
	if errors.As(err, &status) && status.Code == sftpNoSuchFile {
		return true
	}
	return errors.Is(err, os.ErrNotExist)
}

func wrapFileError(err error) error {
	if err == nil {
		return nil
	}
	var fileErr *FileError
	if errors.As(err, &fileErr) {
		return err
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &FileError{Failure: FileFailureTimeout, Err: err}
	}
	var status *sftp.StatusError
	if errors.As(err, &status) {
		switch status.Code {
		case sftpNoSuchFile:
			return &FileError{Failure: FileFailureNotFound, Err: err}
		case sftpPermission:
			return &FileError{Failure: FileFailurePermission, Err: err}
		case sftpUnsupported:
			return &FileError{Failure: FileFailureUnsupported, Err: err}
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return &FileError{Failure: FileFailureNotFound, Err: err}
	}
	if errors.Is(err, os.ErrPermission) {
		return &FileError{Failure: FileFailurePermission, Err: err}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return &FileError{Failure: FileFailureNetwork, Err: err}
	}
	return &FileError{Failure: FileFailureFailed, Err: err}
}
