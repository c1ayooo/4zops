// Package proxydial provides an injectable Dialer that carries raw TCP through
// an HTTP CONNECT proxy. The protocol library only defines the Dialer seam; this
// package is optional, holds no global configuration, and supports plain HTTP
// proxies only (no TLS to the proxy, no SOCKS).
//
// Adapted from the 4zreco project's netproxy.DialContext (snapshot of
// 2026-09-15, Apache-2.0), same author; this repository is released with
// 4zrcin under AGPL-3.0.
package proxydial

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	dialTimeout       = 10 * time.Second
	handshakeTimeout  = 15 * time.Second
	maxProxyHeadBytes = 8192
)

// Dialer dials through the proxy. A zero value (or a nil *Dialer) dials
// directly.
type Dialer struct {
	proxy *url.URL
}

// New parses proxyURL. Empty means direct; only http:// URLs with a host are
// accepted.
func New(proxyURL string) (*Dialer, error) {
	raw := strings.TrimSpace(proxyURL)
	if raw == "" {
		return &Dialer{}, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("代理地址无效: %w", err)
	}
	if strings.ToLower(u.Scheme) != "http" {
		return nil, fmt.Errorf("不支持的代理协议 %q（仅 http）", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("代理地址缺少主机")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("代理地址不能带路径: %q", u.Path)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("代理地址不能带查询或片段")
	}
	return &Dialer{proxy: u}, nil
}

// DialContext opens network through the proxy. Only TCP is meaningful for a
// CONNECT tunnel.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("代理拨号只支持 tcp（得到 %q）", network)
	}
	if d == nil || d.proxy == nil {
		return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, network, address)
	}
	return d.connect(ctx, address)
}

func (d *Dialer) connect(ctx context.Context, address string) (net.Conn, error) {
	raw, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", d.proxy.Host)
	if err != nil {
		return nil, fmt.Errorf("连接代理失败: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	success := false
	defer func() {
		if !stop() || !success {
			raw.Close()
		}
	}()

	deadline := time.Now().Add(handshakeTimeout)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	_ = raw.SetDeadline(deadline)

	request := "CONNECT " + address + " HTTP/1.1\r\nHost: " + address + "\r\nProxy-Connection: keep-alive\r\n"
	if d.proxy.User != nil {
		user := d.proxy.User.Username()
		pass, _ := d.proxy.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		request += "Proxy-Authorization: Basic " + token + "\r\n"
	}
	request += "\r\n"
	if _, err := io.WriteString(raw, request); err != nil {
		return nil, fmt.Errorf("发送 CONNECT 失败: %w", err)
	}

	// The reader may pull tunnel bytes that arrive with the response headers;
	// keep them by returning a connection whose reads start at the reader.
	reader := bufio.NewReaderSize(raw, 4096)
	status, err := readConnectResponse(reader)
	if err != nil {
		return nil, err
	}
	if status < 200 || status > 299 {
		return nil, fmt.Errorf("代理拒绝 CONNECT（HTTP %d）", status)
	}
	_ = raw.SetDeadline(time.Time{})
	success = true
	return &bufferedConn{Conn: raw, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func readConnectResponse(reader *bufio.Reader) (int, error) {
	headBytes := 0
	line, err := readHeadLine(reader, &headBytes)
	if err != nil {
		return 0, err
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0, fmt.Errorf("代理响应格式异常: %q", strings.TrimSpace(line))
	}
	var status int
	if _, err := fmt.Sscanf(parts[1], "%d", &status); err != nil {
		return 0, fmt.Errorf("代理响应状态码异常: %q", strings.TrimSpace(line))
	}
	for {
		header, err := readHeadLine(reader, &headBytes)
		if err != nil {
			return 0, err
		}
		if strings.TrimSpace(header) == "" {
			return status, nil
		}
	}
}

// readHeadLine reads one header line without letting a hostile proxy grow the
// buffer past maxProxyHeadBytes. ReadSlice bounds each chunk; the budget bounds
// the whole head.
func readHeadLine(reader *bufio.Reader, total *int) (string, error) {
	var line []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		line = append(line, chunk...)
		*total += len(chunk)
		if *total > maxProxyHeadBytes {
			return "", errors.New("代理响应头过大")
		}
		if err == nil {
			return string(line), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", fmt.Errorf("读取代理响应失败: %w", err)
		}
	}
}
