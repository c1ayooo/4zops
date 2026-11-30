package proxydial

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// startConnectProxy runs a loopback HTTP CONNECT proxy. It records the CONNECT
// request line, optionally requires one Proxy-Authorization value, replies with
// status and echoes tunnel bytes.
func startConnectProxy(t *testing.T, status int, early, wantAuth string) (addr string, requests <-chan string, stop func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("本机回环监听不可用（%v），跳过代理拨号用例", err)
	}
	seen := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				reader := bufio.NewReader(c)
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				seen <- strings.TrimSpace(line)
				auth := ""
				for {
					header, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					header = strings.TrimSpace(header)
					if header == "" {
						break
					}
					if strings.HasPrefix(strings.ToLower(header), "proxy-authorization:") {
						auth = strings.TrimSpace(header[len("proxy-authorization:"):])
					}
				}
				if wantAuth != "" && auth != wantAuth {
					_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				response := fmt.Sprintf("HTTP/1.1 %d %s\r\n\r\n", status, statusText(status))
				if _, err := io.WriteString(c, response+early); err != nil {
					return
				}
				if status != 200 {
					return
				}
				_ = c.SetDeadline(time.Time{})
				buf := make([]byte, 256)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return listener.Addr().String(), seen, func() { _ = listener.Close(); <-done }
}

func statusText(status int) string {
	if status == 200 {
		return "Connection established"
	}
	return "Denied"
}

func startEchoServer(t *testing.T) (addr string, stop func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("本机回环监听不可用（%v），跳过直连拨号用例", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return listener.Addr().String(), func() { _ = listener.Close(); <-done }
}

func TestNewRejectsUnsupportedProxy(t *testing.T) {
	for _, raw := range []string{"socks5://127.0.0.1:1080", "ftp://127.0.0.1:21", "https://127.0.0.1:8443", "http://", "://bad"} {
		if _, err := New(raw); err == nil {
			t.Fatalf("代理地址 %q 被接受", raw)
		}
	}
	for _, raw := range []string{"", "http://127.0.0.1:8080", "http://user:pass@127.0.0.1:8080"} {
		if _, err := New(raw); err != nil {
			t.Fatalf("代理地址 %q 被拒: %v", raw, err)
		}
	}
}

func TestDirectDial(t *testing.T) {
	addr, stop := startEchoServer(t)
	defer stop()
	d, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("echo")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "echo" {
		t.Fatalf("直连没有透传: %q %v", buf, err)
	}
}

func TestConnectProxyTunnel(t *testing.T) {
	addr, requests, stop := startConnectProxy(t, 200, "", "")
	defer stop()
	d, err := New("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "db.internal.example:3306")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case line := <-requests:
		if line != "CONNECT db.internal.example:3306 HTTP/1.1" {
			t.Fatalf("CONNECT 请求不对: %q", line)
		}
	case <-time.After(time.Second):
		t.Fatal("代理没有收到 CONNECT")
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("隧道没有透传: %q %v", buf, err)
	}
}

func TestConnectProxyEarlyTunnelDataIsKept(t *testing.T) {
	addr, _, stop := startConnectProxy(t, 200, "early-bytes", "")
	defer stop()
	d, err := New("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "db.internal.example:3306")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, len("early-bytes"))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "early-bytes" {
		t.Fatalf("响应头后同包的隧道数据丢了: %q %v", buf, err)
	}
}

func TestConnectProxyBasicAuth(t *testing.T) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
	addr, _, stop := startConnectProxy(t, 200, "", want)
	defer stop()
	d, err := New("http://user:pass@" + addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "db.internal.example:3306")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	missing, err := New("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := missing.DialContext(ctx, "tcp", "db.internal.example:3306"); err == nil {
		t.Fatal("代理要求认证但无凭据的拨号成功了")
	}
}

func TestReadConnectResponseCapsHeaders(t *testing.T) {
	normal := "HTTP/1.1 200 Connection established\r\nX-Test: ok\r\n\r\n"
	status, err := readConnectResponse(bufio.NewReaderSize(strings.NewReader(normal), 1024))
	if err != nil || status != 200 {
		t.Fatalf("正常响应解析失败: %d %v", status, err)
	}
	huge := "HTTP/1.1 200 Connection established\r\n" + strings.Repeat("X-Long: y\r\n", 2000) + "\r\n"
	if _, err := readConnectResponse(bufio.NewReaderSize(strings.NewReader(huge), 1024)); err == nil || !strings.Contains(err.Error(), "过大") {
		t.Fatalf("超大响应头没有被限制: %v", err)
	}
}

func TestConnectProxyRejects(t *testing.T) {
	addr, _, stop := startConnectProxy(t, 403, "", "")
	defer stop()
	d, err := New("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = d.DialContext(ctx, "tcp", "db.internal.example:3306")
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("代理拒绝没有报状态码: %v", err)
	}
}
