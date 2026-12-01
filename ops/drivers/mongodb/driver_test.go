package mongodb

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"

	"github.com/c1ayooo/4zops/ops"
)

type recordingDialer struct {
	mu   sync.Mutex
	addr string
	err  error
}

func (d *recordingDialer) DialContext(_ context.Context, _ string, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addr = addr
	d.mu.Unlock()
	return nil, d.err
}

func (d *recordingDialer) Addr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.addr
}

func testConnection(t *testing.T) ops.Connection {
	t.Helper()
	c, err := ops.NewConnection(ops.ConnectionSpec{
		Kind: ops.KindMongoDB, Host: "db.example.test", Port: 27017, Username: "reader",
		Auth: ops.AuthPassword, Database: "app",
		Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUnsupportedQuery(t *testing.T) {
	req := ops.DBRequest{Connection: testConnection(t), Credential: ops.Credential{Password: "secret"}}
	if _, err := Driver().ReadOnlyQuery(context.Background(), req, "SELECT 1"); !errors.Is(err, ops.ErrUnsupported) {
		t.Fatalf("MongoDB SQL 查询没有如实报不支持: %v", err)
	}
}

func TestInjectedDialerIsUsed(t *testing.T) {
	c := testConnection(t)
	dialer := &recordingDialer{err: errors.New("stop")}
	client, err := clientFor(c, ops.Credential{Password: "secret"}, dialer)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Disconnect(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := client.Ping(ctx, nil); err == nil {
		t.Fatal("注入的拨号器返回错误，Ping 却成功了")
	}
	if dialer.Addr() != c.Address() {
		t.Fatalf("注入拨号器没有拿到目标地址: %q", dialer.Addr())
	}
}

// The option must decide the wire protocol, not just sit in a struct: off
// speaks plaintext MongoDB, verify and skip-verify start a TLS handshake. A
// plain listener sees the first byte the driver sends, which is 0x16 for a TLS
// ClientHello and the message length's high byte otherwise.
func TestTLSModeDecidesTheHandshake(t *testing.T) {
	for _, tc := range []struct {
		mode    ops.TLSMode
		wantTLS bool
	}{
		{ops.TLSOff, false},
		{ops.TLSVerify, true},
		{ops.TLSSkipVerify, true},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			first := make(chan byte, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 1)
				if _, err := conn.Read(buf); err == nil {
					first <- buf[0]
				}
			}()
			port := listener.Addr().(*net.TCPAddr).Port
			connection, err := ops.NewConnection(ops.ConnectionSpec{
				Kind: ops.KindMongoDB, Host: "127.0.0.1", Port: port, Username: "reader",
				Auth: ops.AuthPassword, TLS: tc.mode,
				Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
			})
			if err != nil {
				t.Fatal(err)
			}
			client, err := clientFor(connection, ops.Credential{Password: "secret"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Disconnect(context.Background())
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = client.Ping(ctx, nil)
			}()
			select {
			case b := <-first:
				if got := b == 0x16; got != tc.wantTLS {
					t.Fatalf("tls=%s 的首字节是 %#x（TLS=%v），期望 TLS=%v", tc.mode, b, got, tc.wantTLS)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("tls=%s 没有向目标发送任何字节", tc.mode)
			}
		})
	}
}

func TestBsonToString(t *testing.T) {
	if got := bsonToString(nil); got != "" {
		t.Fatalf("nil = %q", got)
	}
	if got := bsonToString("text"); got != "text" {
		t.Fatalf("string = %q", got)
	}
	got := bsonToString(bson.M{"a": 1, "b": bson.A{"x"}})
	if !strings.Contains(got, `"a":1`) || !strings.Contains(got, `"b"`) {
		t.Fatalf("嵌套文档 = %q", got)
	}
}

func TestDriverKind(t *testing.T) {
	if Driver().Kind() != ops.KindMongoDB {
		t.Fatal("驱动类型不对")
	}
}

func TestProbeErrorClassification(t *testing.T) {
	var probeErr *ops.ProbeError
	if err := mongoProbeError(mongo.CommandError{Code: 18, Message: "auth"}); !errors.As(err, &probeErr) || probeErr.Failure != ops.ProbeFailureAuth {
		t.Fatalf("认证失败没有分类: %v", err)
	}
	if err := mongoProbeError(&net.OpError{Op: "dial", Err: errors.New("refused")}); !errors.As(err, &probeErr) || probeErr.Failure != ops.ProbeFailureNetwork {
		t.Fatalf("网络失败没有分类: %v", err)
	}
}
