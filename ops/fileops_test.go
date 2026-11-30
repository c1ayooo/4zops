package ops

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/c1ayooo/4zops/internal/sshtest"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func sftpFixture(t *testing.T, options ...sshtest.Option) (*ssh.Client, *sshtest.Server) {
	t.Helper()
	fixture := sshtest.Start(t, options...)
	host, port, err := net.SplitHostPort(fixture.Address)
	if err != nil {
		t.Fatal(err)
	}
	number, _ := strconv.Atoi(port)
	connection, err := NewConnection(ConnectionSpec{
		Kind: KindSSH, Host: host, Port: number, Username: "fixture",
		Auth: AuthPassword, Fingerprint: fixture.Fingerprint,
		Source: Source{Kind: SourceManual, Operator: "fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := Dial(context.Background(), &net.Dialer{}, connection, Credential{Password: fixture.Password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, fixture
}

func TestFilePathValidation(t *testing.T) {
	for _, value := range []string{"", "relative/path", "/a/../b", "/a/./b", "/a//b", "/a/", "/a\x00b", "/a\nb"} {
		if err := ValidatePath(value); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ValidatePath(%q) = %v, want ErrInvalid", value, err)
		}
	}
	for _, value := range []string{"/", "/tmp", "/tmp/a-b_c.txt", "/.hidden"} {
		if err := ValidatePath(value); err != nil {
			t.Fatalf("ValidatePath(%q) = %v", value, err)
		}
	}
}

func TestFileOperationsRoundTrip(t *testing.T) {
	client, _ := sftpFixture(t)
	ctx := context.Background()
	if err := MakeDirectory(ctx, client, "/ops07"); err != nil {
		t.Fatal(err)
	}
	if err := MakeDirectory(ctx, client, "/ops07"); err == nil {
		t.Fatal("重复创建没有被拒绝")
	} else {
		var fileErr *FileError
		if !errors.As(err, &fileErr) || fileErr.Failure != FileFailureExists {
			t.Fatalf("重复创建没有点名 exists: %v", err)
		}
	}
	if err := MakeDirectory(ctx, client, "/ops07/sub"); err != nil {
		t.Fatal(err)
	}
	listing, err := ListDirectory(ctx, client, "/ops07")
	if err != nil {
		t.Fatal(err)
	}
	if listing.Truncated || len(listing.Entries) != 1 || listing.Entries[0].Name != "sub" || !listing.Entries[0].IsDir {
		t.Fatalf("目录列表不对: %+v", listing)
	}
	if err := RenamePath(ctx, client, "/ops07/sub", "/ops07/renamed"); err != nil {
		t.Fatal(err)
	}
	if err := RenamePath(ctx, client, "/ops07/renamed", "/ops07"); err == nil {
		t.Fatal("重命名到已存在目标没有被拒绝")
	} else {
		var fileErr *FileError
		if !errors.As(err, &fileErr) || fileErr.Failure != FileFailureExists {
			t.Fatalf("覆盖目标没有点名 exists: %v", err)
		}
		if !strings.Contains(err.Error(), "覆盖") || !strings.Contains(err.Error(), "未执行") {
			t.Fatalf("覆盖目标没有说清后果: %q", err.Error())
		}
	}
	if err := RemovePath(ctx, client, "/ops07/renamed"); err != nil {
		t.Fatal(err)
	}
	fileClient, err := sftp.NewClient(client)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := fileClient.Create("/ops07/file.txt")
	if err != nil {
		fileClient.Close()
		t.Fatal(err)
	}
	_ = handle.Close()
	_ = fileClient.Close()
	if err := RemovePath(ctx, client, "/ops07/file.txt"); err != nil {
		t.Fatalf("删除文件失败: %v", err)
	}
	if err := RemovePath(ctx, client, "/ops07/renamed"); err == nil {
		t.Fatal("删除不存在的目录没有被拒绝")
	} else {
		var fileErr *FileError
		if !errors.As(err, &fileErr) || fileErr.Failure != FileFailureNotFound {
			t.Fatalf("不存在没有点名: %v", err)
		}
	}
	if err := RemovePath(ctx, client, "/ops07"); err != nil {
		t.Fatal(err)
	}
}

func TestFileRemoveRefusesNonEmptyDirectory(t *testing.T) {
	client, _ := sftpFixture(t)
	ctx := context.Background()
	if err := MakeDirectory(ctx, client, "/full"); err != nil {
		t.Fatal(err)
	}
	file, err := sftp.NewClient(client)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := file.Create("/full/inside.txt")
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	_ = handle.Close()
	_ = file.Close()

	err = RemovePath(ctx, client, "/full")
	var fileErr *FileError
	if !errors.As(err, &fileErr) || fileErr.Failure != FileFailureNotEmpty {
		t.Fatalf("非空目录没有被点名拒绝: %v", err)
	}
	if !strings.Contains(err.Error(), "不") || !strings.Contains(err.Error(), "递归") {
		t.Fatalf("非空目录的错误没有说清后果: %q", err.Error())
	}
}

func TestFileListTruncatesLargeDirectory(t *testing.T) {
	client, _ := sftpFixture(t, sshtest.WithFileLister(&sshtest.Directory{Count: MaxDirectoryEntries + 1, NameLength: 4}))
	listing, err := ListDirectory(context.Background(), client, "/")
	if err != nil {
		t.Fatal(err)
	}
	if !listing.Truncated || len(listing.Entries) != MaxDirectoryEntries || listing.Note == "" {
		t.Fatalf("大目录没有如实截断: len=%d truncated=%v note=%q", len(listing.Entries), listing.Truncated, listing.Note)
	}
	if listing.Entries[0].Mode == "" {
		t.Fatalf("目录项没有权限: %+v", listing.Entries[0])
	}
}

func TestFileErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want FileFailure
	}{
		{&sftp.StatusError{Code: 2}, FileFailureNotFound},
		{&sftp.StatusError{Code: 3}, FileFailurePermission},
		{&sftp.StatusError{Code: 8}, FileFailureUnsupported},
		{&sftp.StatusError{Code: 4}, FileFailureFailed},
		{os.ErrPermission, FileFailurePermission},
		{context.DeadlineExceeded, FileFailureTimeout},
		{errors.New("peer vanished"), FileFailureFailed},
	} {
		var fileErr *FileError
		if err := wrapFileError(tc.err); !errors.As(err, &fileErr) || fileErr.Failure != tc.want {
			t.Fatalf("wrapFileError(%v) = %v, want %s", tc.err, err, tc.want)
		}
	}
}

func TestFileRootIsProtected(t *testing.T) {
	client, _ := sftpFixture(t)
	if err := RemovePath(context.Background(), client, "/"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("删除根目录没有被拒: %v", err)
	}
	if err := RenamePath(context.Background(), client, "/", "/root2"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("重命名根目录没有被拒: %v", err)
	}
}

func TestFileRenameMissingSource(t *testing.T) {
	client, _ := sftpFixture(t)
	err := RenamePath(context.Background(), client, "/missing", "/target")
	var fileErr *FileError
	if !errors.As(err, &fileErr) || fileErr.Failure != FileFailureNotFound {
		t.Fatalf("缺失源没有点名: %v", err)
	}
}

func TestFileErrorsDoNotNeedCredentials(t *testing.T) {
	// The file error type never stores the connection or credential; a fixture
	// password must not appear in the rendered error.
	client, fixture := sftpFixture(t)
	err := MakeDirectory(context.Background(), client, "/ops07")
	if err != nil {
		t.Fatal(err)
	}
	err = MakeDirectory(context.Background(), client, "/ops07")
	if err == nil || strings.Contains(err.Error(), fixture.Password) {
		t.Fatalf("文件错误泄露了凭据: %v", err)
	}
}
