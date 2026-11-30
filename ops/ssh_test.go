package ops

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zops/ops/internal/sshtest"
)

// testDialer is the plain direct dialer the fixtures need; the library itself
// ships no egress implementation.
var testDialer = &net.Dialer{Timeout: 10 * time.Second}

func fixtureSpec(f *sshtest.Server) ConnectionSpec {
	host, port, _ := net.SplitHostPort(f.Address)
	p, _ := strconv.Atoi(port)
	return ConnectionSpec{
		Kind:        KindSSH,
		Host:        host,
		Port:        p,
		Username:    "fixture",
		Auth:        AuthPassword,
		Fingerprint: f.Fingerprint,
		Source:      Source{Kind: SourceManual, Operator: "fixture"},
	}
}

func mustConnection(t *testing.T, spec ConnectionSpec) Connection {
	t.Helper()
	c, err := NewConnection(spec)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProbeAndHostKeyValidationBeforeCredentials(t *testing.T) {
	f := sshtest.Start(t)
	c := mustConnection(t, fixtureSpec(f))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fingerprint, err := Probe(ctx, testDialer, c)
	if err != nil || fingerprint != f.Fingerprint || f.AuthCalls.Load() != 0 {
		t.Fatal("探测发送了认证材料或拿到的指纹不对", err)
	}

	untrustedSpec := fixtureSpec(f)
	untrustedSpec.Fingerprint = ""
	if _, err = Dial(ctx, testDialer, mustConnection(t, untrustedSpec), Credential{Password: f.Password}); !errors.Is(err, ErrTrust) || f.AuthCalls.Load() != 0 {
		t.Fatal("未记录的指纹未被拒绝或泄露了口令", err)
	}
	if _, err = Dial(ctx, testDialer, mustConnection(t, untrustedSpec), Credential{}); !errors.Is(err, ErrTrust) {
		t.Fatal("未记录指纹时先报了凭据错误，而不是 ErrTrust", err)
	}

	changedSpec := fixtureSpec(f)
	changedSpec.Fingerprint = "SHA256:" + strings.Repeat("a", 43)
	changed := mustConnection(t, changedSpec)
	if _, err = Probe(ctx, testDialer, changed); !errors.Is(err, ErrHostKeyChanged) || f.AuthCalls.Load() != 0 {
		t.Fatal("探测没有拒绝变化的主机指纹或泄露了认证材料", err)
	}
	_, err = Dial(ctx, testDialer, changed, Credential{Password: f.Password})
	if !errors.Is(err, ErrHostKeyChanged) || f.AuthCalls.Load() != 0 {
		t.Fatal("主机指纹变化未被拒绝或泄露了口令", err)
	}
	if !strings.Contains(err.Error(), "主机指纹变了") {
		t.Fatal("错误没有说明主机指纹变了", err)
	}

	for _, auth := range []Auth{AuthPassword, AuthKey} {
		spec := fixtureSpec(f)
		spec.Auth = auth
		credential := Credential{Password: f.Password}
		if auth == AuthKey {
			credential = Credential{PrivateKey: f.EncryptedKey, Passphrase: "fixture-passphrase"}
		}
		client, err := Dial(ctx, testDialer, mustConnection(t, spec), credential)
		if err != nil {
			t.Fatal(auth, err)
		}
		client.Close()
	}

	keySpec := fixtureSpec(f)
	keySpec.Auth = AuthKey
	client, err := Dial(ctx, testDialer, mustConnection(t, keySpec), Credential{PrivateKey: f.PrivateKey})
	if err != nil {
		t.Fatal("未加密的私钥未被接受", err)
	}
	client.Close()

	if _, err = Dial(ctx, testDialer, c, Credential{Password: "wrong"}); !errors.Is(err, ErrCredential) {
		t.Fatal("错误的口令未被拒绝", err)
	}
}

func TestDialHandshakeCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("本机回环监听不可用（%v），跳过握手取消用例", err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		var b [1024]byte
		for {
			if _, err = raw.Read(b[:]); err != nil {
				return
			}
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	p, _ := strconv.Atoi(port)
	c := mustConnection(t, ConnectionSpec{
		Kind: KindSSH, Host: host, Port: p, Username: "fixture", Auth: AuthPassword,
		Source: Source{Kind: SourceManual, Operator: "fixture"},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Probe(ctx, testDialer, c)
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("握手取消没有被及时限制", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("原始连接泄漏")
	}
}

func TestSSHClientRejectsNonSSHAndMissingDialer(t *testing.T) {
	ctx := context.Background()
	database := mustConnection(t, ConnectionSpec{
		Kind: KindMySQL, Host: "db.example.test", Port: 3306, Username: "reader", Auth: AuthPassword,
		Source: Source{Kind: SourceManual, Operator: "fixture"},
	})
	if _, err := Probe(ctx, testDialer, database); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "kind") {
		t.Fatalf("SSH 客户端接受了数据库连接: %v", err)
	}
	ssh := mustConnection(t, manualSpec())
	if _, err := Probe(ctx, nil, ssh); !errors.Is(err, ErrNoDialer) {
		t.Fatalf("未注入拨号器时没有报错: %v", err)
	}
}

func TestReadDirBoundedEntriesAndMetadata(t *testing.T) {
	for _, tc := range []struct {
		count, nameLength int
		truncated         bool
	}{{0, 0, false}, {3, 0, false}, {1000, 0, false}, {1001, 0, true}, {2500, 0, true}, {1000, 900, true}} {
		t.Run(fmt.Sprintf("%d_names_%d_bytes", tc.count, tc.nameLength), func(t *testing.T) {
			directory := &sshtest.Directory{Count: tc.count, NameLength: tc.nameLength}
			fixture := sshtest.Start(t, sshtest.WithFileLister(directory))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client, err := Dial(ctx, testDialer, mustConnection(t, fixtureSpec(fixture)), Credential{Password: fixture.Password})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			stop := context.AfterFunc(ctx, func() { client.Close() })
			defer stop()
			items, truncated, err := ReadDirBounded(ctx, client, ".")
			if err != nil || truncated != tc.truncated {
				t.Fatalf("truncated=%v want=%v error=%v", truncated, tc.truncated, err)
			}
			if len(items) > MaxDirectoryEntries || (tc.count > 0 && len(items) == 0) {
				t.Fatal("结果条数不合法", len(items))
			}
			if tc.nameLength == 0 && len(items) != min(tc.count, MaxDirectoryEntries) {
				t.Fatal("缺少目录条目", len(items))
			}
			if tc.nameLength > 0 && len(items) >= tc.count {
				t.Fatal("元数据字节预算没有停止枚举")
			}
			if directory.Emitted.Load() > 1100 {
				t.Fatal("读完了整个目录", directory.Emitted.Load())
			}
		})
	}
}

func TestDirectoryReaderBoundsPacketsAndBytes(t *testing.T) {
	t.Run("oversized packet rejected before payload allocation", func(t *testing.T) {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], ^uint32(0))
		r := &directoryReader{source: bytes.NewReader(header[:])}
		if _, err := io.ReadAll(r); !errors.Is(err, errDirectoryLimit) || !r.limited.Load() {
			t.Fatal("超大包没有被限制", err)
		}
	})
	t.Run("aggregate budget also stops empty name responses", func(t *testing.T) {
		packet := make([]byte, (32<<10)+4)
		binary.BigEndian.PutUint32(packet[:4], uint32(len(packet)-4))
		packet[4] = sftpNamePacket
		r := &directoryReader{source: bytes.NewReader(bytes.Repeat(packet, 40))}
		got, err := io.ReadAll(r)
		if !errors.Is(err, errDirectoryLimit) || len(got) > maxDirectoryBytes {
			t.Fatal("缺少总字节上限", len(got), err)
		}
	})
	t.Run("truncated packet remains a protocol error", func(t *testing.T) {
		data := []byte{0, 0, 0, 9, sftpNamePacket, 0}
		r := &directoryReader{source: bytes.NewReader(data)}
		if _, err := io.ReadAll(r); !errors.Is(err, io.ErrUnexpectedEOF) || r.limited.Load() {
			t.Fatal("畸形包被当成了截断", err)
		}
	})
}
