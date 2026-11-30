package ops

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// handshakeTimeout bounds one probe or dial. The caller's context can shorten
// it, never extend it.
const handshakeTimeout = 15 * time.Second

// errHostKeyObserved is the sentinel a probe's host key callback returns after
// recording the fingerprint, before any authentication material is offered.
var errHostKeyObserved = errors.New("ops: 探测已取得主机指纹，主动跳过认证")

// Probe returns the host's SHA256 fingerprint without offering any
// authentication method. The host key check completes before the client would
// authenticate, so a probe never sends a password or key. An empty ledger
// fingerprint is the first-trust case: the operator confirms what Probe
// returned. A recorded fingerprint that does not match returns
// ErrHostKeyChanged; re-trusting a host means clearing the record on purpose
// and probing again.
func Probe(ctx context.Context, dialer Dialer, c Connection) (string, error) {
	if err := requireSSH(c); err != nil {
		return "", err
	}
	var fingerprint string
	_, err := open(ctx, dialer, c, nil, func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint = ssh.FingerprintSHA256(key)
		return errHostKeyObserved
	})
	if errors.Is(err, errHostKeyObserved) && fingerprint != "" {
		if recorded := c.Fingerprint(); recorded != "" && subtle.ConstantTimeCompare([]byte(fingerprint), []byte(recorded)) != 1 {
			return "", fmt.Errorf("%w：记录 %s，实际 %s", ErrHostKeyChanged, recorded, fingerprint)
		}
		return fingerprint, nil
	}
	return "", err
}

// Dial connects and authenticates. It refuses to offer the credential unless
// the recorded fingerprint matches the host key: an empty fingerprint is
// ErrTrust (probe and record it first), a different one is ErrHostKeyChanged.
// The host key check always finishes before authentication starts.
func Dial(ctx context.Context, dialer Dialer, c Connection, credential Credential) (*ssh.Client, error) {
	if err := requireSSH(c); err != nil {
		return nil, err
	}
	if !ValidFingerprint(c.Fingerprint()) {
		return nil, ErrTrust
	}
	if err := credential.Validate(c.Kind(), c.Auth()); err != nil {
		return nil, err
	}
	var auth ssh.AuthMethod
	if c.Auth() == AuthPassword {
		auth = ssh.Password(credential.Password)
	} else {
		signer, err := credentialSigner(credential)
		if err != nil {
			return nil, fmt.Errorf("%w: 私钥无法解析", ErrCredential)
		}
		auth = ssh.PublicKeys(signer)
	}
	return open(ctx, dialer, c, []ssh.AuthMethod{auth}, func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if subtle.ConstantTimeCompare([]byte(ssh.FingerprintSHA256(key)), []byte(c.Fingerprint())) != 1 {
			return ErrHostKeyChanged
		}
		return nil
	})
}

func requireSSH(c Connection) error {
	if c.Kind() != KindSSH {
		return fieldErr("kind", "SSH 客户端只能拨号 ssh 连接（得到 %q）", c.Kind())
	}
	return nil
}

func open(ctx context.Context, dialer Dialer, c Connection, auth []ssh.AuthMethod, check ssh.HostKeyCallback) (*ssh.Client, error) {
	if dialer == nil {
		return nil, ErrNoDialer
	}
	raw, err := dialer.DialContext(ctx, "tcp", c.Address())
	if err != nil {
		if raw != nil {
			raw.Close()
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("%w: %s: %v", ErrDial, c.Address(), err)
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	deadline := time.Now().Add(handshakeTimeout)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	_ = raw.SetDeadline(deadline)
	conn, chans, requests, err := ssh.NewClientConn(raw, c.Address(), &ssh.ClientConfig{
		User:            c.Username(),
		Auth:            auth,
		HostKeyCallback: check,
		ClientVersion:   "SSH-2.0-OpenSSH_9.6",
	})
	if err != nil {
		stop()
		raw.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if errors.Is(err, errHostKeyObserved) || errors.Is(err, ErrHostKeyChanged) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	if !stop() {
		conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, context.Canceled
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(conn, chans, requests), nil
}
