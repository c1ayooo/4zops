package ops

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testKeyPair(t *testing.T) (plain, encrypted string) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(private, "test", []byte("test-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), string(pem.EncodeToMemory(locked))
}

func manualSpec() ConnectionSpec {
	return ConnectionSpec{
		Kind:     KindSSH,
		Host:     "127.0.0.1",
		Port:     22,
		Username: "fixture",
		Auth:     AuthPassword,
		Source:   Source{Kind: SourceManual, Operator: "operator"},
	}
}

func TestConnectionValidation(t *testing.T) {
	if _, err := NewConnection(manualSpec()); err != nil {
		t.Fatalf("合法连接被拒: %v", err)
	}

	for _, host := range []string{
		"http://example.test", "host\nx", "-oProxyCommand=x", "0.0.0.0", "169.254.169.254",
		"a..b", "x:22", "[::1]", "-bad.test", "bad-.test", strings.Repeat("a", 254),
	} {
		spec := manualSpec()
		spec.Host = host
		_, err := NewConnection(spec)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "host") {
			t.Fatalf("非法主机 %q 未被点名拒绝: %v", host, err)
		}
	}
	for _, host := range []string{"localhost", "example.test", "::1", "192.168.0.1", "2001:db8::1"} {
		spec := manualSpec()
		spec.Host = host
		if _, err := NewConnection(spec); err != nil {
			t.Fatalf("合法主机 %q 被拒: %v", host, err)
		}
	}
	trimmed := manualSpec()
	trimmed.Host = "  example.test  "
	c, err := NewConnection(trimmed)
	if err != nil || c.Host() != "example.test" {
		t.Fatalf("主机首尾空白没有被归一: %q %v", c.Host(), err)
	}

	for _, port := range []int{0, -1, 65536} {
		spec := manualSpec()
		spec.Port = port
		if _, err := NewConnection(spec); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "port") {
			t.Fatalf("非法端口 %d 未被点名拒绝: %v", port, err)
		}
	}
	for _, port := range []int{1, 65535} {
		spec := manualSpec()
		spec.Port = port
		if _, err := NewConnection(spec); err != nil {
			t.Fatalf("合法端口 %d 被拒: %v", port, err)
		}
	}

	for _, kind := range []Kind{"", "oracle", "SSH"} {
		spec := manualSpec()
		spec.Kind = kind
		if _, err := NewConnection(spec); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "kind") {
			t.Fatalf("非法类型 %q 未被点名拒绝: %v", kind, err)
		}
	}
	for _, def := range kindDefs {
		spec := manualSpec()
		spec.Kind = def.kind
		spec.Username = "reader"
		spec.Auth = AuthPassword
		if _, err := NewConnection(spec); err != nil {
			t.Fatalf("合法类型 %q 被拒: %v", def.kind, err)
		}
	}

	for _, auth := range []Auth{"", "none", "PASSWORD"} {
		spec := manualSpec()
		spec.Auth = auth
		if _, err := NewConnection(spec); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "auth") {
			t.Fatalf("非法认证方式 %q 未被点名拒绝: %v", auth, err)
		}
	}
	for _, def := range kindDefs {
		if def.kind == KindSSH {
			continue
		}
		spec := manualSpec()
		spec.Kind = def.kind
		spec.Username = "reader"
		spec.Auth = AuthKey
		if _, err := NewConnection(spec); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "auth") {
			t.Fatalf("数据库类型 %q 接受了私钥认证: %v", def.kind, err)
		}
	}

	sshWithDatabase := manualSpec()
	sshWithDatabase.Database = "app"
	if _, err := NewConnection(sshWithDatabase); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "database") {
		t.Fatalf("SSH 连接接受了数据库名: %v", err)
	}
	sshWithWrite := manualSpec()
	sshWithWrite.AllowWrite = true
	if _, err := NewConnection(sshWithWrite); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "allow_write") {
		t.Fatalf("SSH 连接接受了写操作开关: %v", err)
	}
	sshWithFingerprint := manualSpec()
	sshWithFingerprint.Fingerprint = "SHA256:" + strings.Repeat("a", 43)
	if _, err := NewConnection(sshWithFingerprint); err != nil {
		t.Fatalf("合法指纹被拒: %v", err)
	}
	badFingerprint := manualSpec()
	badFingerprint.Fingerprint = "md5:abc"
	if _, err := NewConnection(badFingerprint); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("非法指纹未被点名拒绝: %v", err)
	}
	dbWithFingerprint := ConnectionSpec{
		Kind: KindMySQL, Host: "db.example.test", Port: 3306, Username: "reader", Auth: AuthPassword,
		Fingerprint: "SHA256:" + strings.Repeat("a", 43),
		Source:      Source{Kind: SourceManual, Operator: "operator"},
	}
	if _, err := NewConnection(dbWithFingerprint); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("数据库连接接受了主机指纹: %v", err)
	}
	dbWithWrite := dbWithFingerprint
	dbWithWrite.Fingerprint = ""
	dbWithWrite.AllowWrite = true
	if _, err := NewConnection(dbWithWrite); err != nil {
		t.Fatalf("数据库连接拒绝了写操作开关: %v", err)
	}

	emptyUsername := manualSpec()
	emptyUsername.Username = ""
	if _, err := NewConnection(emptyUsername); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "username") {
		t.Fatalf("SSH 连接接受了空用户名: %v", err)
	}
	for _, kind := range []Kind{KindRedis, KindMongoDB} {
		spec := manualSpec()
		spec.Kind = kind
		spec.Username = ""
		if _, err := NewConnection(spec); err != nil {
			t.Fatalf("%s 拒绝了空用户名: %v", kind, err)
		}
	}
	controlUsername := manualSpec()
	controlUsername.Username = "bad\x00user"
	if _, err := NewConnection(controlUsername); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "username") {
		t.Fatalf("用户名里的控制字符未被拒绝: %v", err)
	}

	for _, source := range []Source{
		{},
		{Kind: SourceFact},
		{Kind: SourceFact, FactID: "fact-1", Operator: "operator"},
		{Kind: SourceManual},
		{Kind: SourceManual, Operator: "operator", FactID: "fact-1"},
	} {
		spec := manualSpec()
		spec.Source = source
		if _, err := NewConnection(spec); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "source") {
			t.Fatalf("非法来源 %+v 未被点名拒绝: %v", source, err)
		}
	}
	fact := manualSpec()
	fact.Source = Source{Kind: SourceFact, FactID: "fact-1"}
	if _, err := NewConnection(fact); err != nil {
		t.Fatalf("合法事实来源被拒: %v", err)
	}

	negativeRevision := manualSpec()
	negativeRevision.Revision = -1
	if _, err := NewConnection(negativeRevision); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "revision") {
		t.Fatalf("负修订号未被拒绝: %v", err)
	}
}

func TestCredentialValidation(t *testing.T) {
	plain, encrypted := testKeyPair(t)

	spaces := Credential{Password: "  keep spaces  "}
	if err := spaces.Validate(KindSSH, AuthPassword); err != nil || spaces.Password != "  keep spaces  " {
		t.Fatalf("口令被改写或被拒: %v", err)
	}

	for _, tc := range []struct {
		name   string
		kind   Kind
		auth   Auth
		cred   Credential
		field  string
		accept bool
	}{
		{"ssh password empty", KindSSH, AuthPassword, Credential{}, "credential.password", false},
		{"mysql password empty", KindMySQL, AuthPassword, Credential{}, "credential.password", false},
		{"redis password empty", KindRedis, AuthPassword, Credential{}, "", true},
		{"mongodb password empty", KindMongoDB, AuthPassword, Credential{}, "", true},
		{"password with key", KindSSH, AuthPassword, Credential{Password: "x", PrivateKey: plain}, "credential.private_key", false},
		{"password with passphrase", KindSSH, AuthPassword, Credential{Password: "x", Passphrase: "y"}, "credential.passphrase", false},
		{"key unparsable", KindSSH, AuthKey, Credential{PrivateKey: "not a key"}, "credential.private_key", false},
		{"key missing passphrase", KindSSH, AuthKey, Credential{PrivateKey: encrypted}, "credential.passphrase", false},
		{"key wrong passphrase", KindSSH, AuthKey, Credential{PrivateKey: encrypted, Passphrase: "wrong"}, "credential.passphrase", false},
		{"key with passphrase", KindSSH, AuthKey, Credential{PrivateKey: encrypted, Passphrase: "test-passphrase"}, "", true},
		{"key without passphrase", KindSSH, AuthKey, Credential{PrivateKey: plain}, "", true},
		{"key with needless passphrase", KindSSH, AuthKey, Credential{PrivateKey: plain, Passphrase: "x"}, "credential.passphrase", false},
		{"key with password", KindSSH, AuthKey, Credential{Password: "x", PrivateKey: plain}, "credential.password", false},
		{"db key", KindMySQL, AuthKey, Credential{PrivateKey: plain}, "auth", false},
		{"password too long", KindSSH, AuthPassword, Credential{Password: strings.Repeat("x", maxPassword+1)}, "credential.password", false},
		{"key too long", KindSSH, AuthKey, Credential{PrivateKey: plain + strings.Repeat("x", maxPrivateKey)}, "credential.private_key", false},
		{"passphrase too long", KindSSH, AuthKey, Credential{PrivateKey: encrypted, Passphrase: strings.Repeat("x", maxPassphrase+1)}, "credential.passphrase", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cred.Validate(tc.kind, tc.auth)
			if tc.accept {
				if err != nil {
					t.Fatalf("合法凭据被拒: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("凭据未被点名拒绝（期望字段 %s）: %v", tc.field, err)
			}
		})
	}
}

func TestValidateChecksBothHalves(t *testing.T) {
	if err := Validate(manualSpec(), Credential{Password: "secret"}); err != nil {
		t.Fatalf("合法输入被拒: %v", err)
	}
	if err := Validate(manualSpec(), Credential{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("空凭据被接受: %v", err)
	}
	spec := manualSpec()
	spec.Database = "app"
	if err := Validate(spec, Credential{Password: "secret"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法连接被接受: %v", err)
	}
}

// The TLS option is MongoDB's transport choice: absent means direct (off), the
// three values are accepted, anything else is named and rejected, and kinds
// whose drivers do not dial TLS cannot claim it.
func TestConnectionTLSValidation(t *testing.T) {
	mongoSpec := func() ConnectionSpec {
		return ConnectionSpec{
			Kind: KindMongoDB, Host: "db.example.test", Port: 27017, Username: "reader",
			Auth: AuthPassword, Source: Source{Kind: SourceManual, Operator: "operator"},
		}
	}
	for _, tc := range []struct {
		mode TLSMode
		want TLSMode
	}{
		{"", TLSOff},
		{TLSOff, TLSOff},
		{TLSVerify, TLSVerify},
		{TLSSkipVerify, TLSSkipVerify},
		{"  verify  ", TLSVerify},
	} {
		spec := mongoSpec()
		spec.TLS = tc.mode
		connection, err := NewConnection(spec)
		if err != nil {
			t.Fatalf("tls=%q 被拒: %v", tc.mode, err)
		}
		if connection.TLS() != tc.want {
			t.Fatalf("tls=%q 归一成 %q，期望 %q", tc.mode, connection.TLS(), tc.want)
		}
	}
	for _, mode := range []TLSMode{"on", "require", "VERIFY", "skip_verify"} {
		spec := mongoSpec()
		spec.TLS = mode
		_, err := NewConnection(spec)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "tls") {
			t.Fatalf("非法 tls %q 未被点名拒绝: %v", mode, err)
		}
	}
	for _, kind := range []Kind{KindMySQL, KindPostgres, KindMSSQL, KindRedis} {
		spec := mongoSpec()
		spec.Kind = kind
		spec.Port = DefaultPort(kind)
		spec.TLS = TLSVerify
		if _, err := NewConnection(spec); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "tls") {
			t.Fatalf("%s 接受了 TLS 选项: %v", kind, err)
		}
		spec.TLS = TLSOff
		if _, err := NewConnection(spec); err != nil {
			t.Fatalf("%s 拒绝了默认 TLS=off: %v", kind, err)
		}
	}
	ssh := manualSpec()
	ssh.TLS = TLSSkipVerify
	if _, err := NewConnection(ssh); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "tls") {
		t.Fatalf("SSH 接受了 TLS 选项: %v", err)
	}

	// A ledger row written before the option existed has no tls field; it must
	// load as the direct default rather than fail or become TLS.
	var legacy Connection
	if err := json.Unmarshal([]byte(`{"kind":"mongodb","host":"db.example.test","port":27017,"username":"reader","auth":"password","source":{"kind":"manual","operator":"op"}}`), &legacy); err != nil {
		t.Fatalf("缺 tls 字段的旧台账行载入失败: %v", err)
	}
	if legacy.TLS() != TLSOff {
		t.Fatalf("缺 tls 字段的旧台账行按 %q 载入，期望 off", legacy.TLS())
	}

	spec := mongoSpec()
	spec.TLS = TLSVerify
	original, err := NewConnection(spec)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Connection
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.TLS() != TLSVerify {
		t.Fatalf("tls=verify 往返后变成 %q（%s）", decoded.TLS(), raw)
	}
}

func TestConnectionJSONRoundTrip(t *testing.T) {
	original := mustConnection(t, ConnectionSpec{
		Kind: KindMySQL, Host: "db.example.test", Port: 3306, Username: "reader", Auth: AuthPassword,
		Database: "app", Source: Source{Kind: SourceFact, FactID: "fact-1"}, AllowWrite: true, Revision: 3,
	})
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("credential")) || bytes.Contains(raw, []byte("private_key")) || bytes.Contains(raw, []byte("passphrase")) {
		t.Fatalf("连接序列化带出了凭据字段: %s", raw)
	}
	var decoded Connection
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Spec() != original.Spec() {
		t.Fatalf("往返后连接不一致: %+v", decoded.Spec())
	}

	invalid := []byte(`{"kind":"ssh","host":"example.test","port":22,"username":"u","auth":"password","source":{"kind":"manual","operator":"op"},"allow_write":true}`)
	if err = json.Unmarshal(invalid, &decoded); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法组合从 JSON 载入: %v", err)
	}
}

// The old project's TestEncryptedStoreOwnershipRevisionAndKeyPersistence
// covered its storage table, master key and owner filter, all of which stay in
// the shell's ledger. Only the revision-conflict rule is credential-free and
// belongs here.
func TestCheckRevision(t *testing.T) {
	if err := CheckRevision(4, 4); err != nil {
		t.Fatalf("相同修订号被拒: %v", err)
	}
	if err := CheckRevision(5, 4); !errors.Is(err, ErrConflict) {
		t.Fatalf("过期修订号未被拒绝: %v", err)
	}
}

func TestGenerateKeyPair(t *testing.T) {
	public, private, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil || len(rest) != 0 {
		t.Fatalf("公钥无法解析: %v", err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		t.Fatalf("私钥无法解析: %v", err)
	}
	if !bytes.Equal(key.Marshal(), signer.PublicKey().Marshal()) {
		t.Fatal("公私钥不匹配")
	}
	block, _ := pem.Decode([]byte(private))
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" || !bytes.Contains(block.Bytes, []byte("4zops")) {
		t.Fatalf("私钥格式或注释不对: %s", private[:min(len(private), 80)])
	}
}

func TestCredentialStringRedacted(t *testing.T) {
	credential := Credential{Password: "top-secret", PrivateKey: "key-material", Passphrase: "passphrase-material"}
	for _, format := range []string{"%v", "%+v", "%s", "%#v"} {
		out := fmt.Sprintf(format, credential)
		for _, secret := range []string{"top-secret", "key-material", "passphrase-material"} {
			if strings.Contains(out, secret) {
				t.Fatalf("%s 输出泄露了凭据: %s", format, out)
			}
		}
	}
	if _, err := json.Marshal(credential); err == nil {
		t.Fatal("凭据被 JSON 序列化了")
	}
}
