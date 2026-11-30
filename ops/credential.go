package ops

import (
	"errors"

	"golang.org/x/crypto/ssh"
)

const (
	maxPassword   = 16384
	maxPrivateKey = 65536
	maxPassphrase = 16384
)

// Credential is the secret half of a connection: a password, a private key and
// the private key's passphrase. It travels separately from Connection and is
// sealed as one block. Plaintext may exist only while sealing or opening, in
// transit to the node executor, and in the executor's memory; it never enters
// views, logs, records or notifications.
type Credential struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

// String keeps secrets out of %v output.
func (c Credential) String() string { return "ops.Credential{redacted}" }

// GoString keeps secrets out of %#v output. Direct field access remains the
// sealing path.
func (c Credential) GoString() string { return "ops.Credential{redacted}" }

// MarshalJSON refuses to serialize a credential. A sealer or a node-transport
// encoder must encode the three fields explicitly; views, logs, records and
// notifications must never carry them.
func (c Credential) MarshalJSON() ([]byte, error) {
	return nil, errors.New("ops: 凭据不能直接序列化；封存实现需显式编码字段")
}

// Validate checks the credential against a connection's kind and
// authentication method. It does not rewrite values: a field that does not
// belong to the chosen method is rejected.
func (c Credential) Validate(kind Kind, auth Auth) error {
	rules, ok := rulesFor(kind)
	if !ok {
		return invalidKind(kind)
	}
	if err := validateAuth(kind, auth, rules); err != nil {
		return err
	}
	switch auth {
	case AuthPassword:
		if c.PrivateKey != "" {
			return fieldErr("credential.private_key", "口令认证不接受私钥")
		}
		if c.Passphrase != "" {
			return fieldErr("credential.passphrase", "口令认证不接受私钥口令")
		}
		if len(c.Password) > maxPassword {
			return fieldErr("credential.password", "长度超过 %d（得到 %d）", maxPassword, len(c.Password))
		}
		if c.Password == "" && !rules.passwordOptional {
			return fieldErr("credential.password", "不能为空")
		}
	case AuthKey:
		if c.Password != "" {
			return fieldErr("credential.password", "私钥认证不接受口令")
		}
		if len(c.PrivateKey) > maxPrivateKey {
			return fieldErr("credential.private_key", "长度超过 %d（得到 %d）", maxPrivateKey, len(c.PrivateKey))
		}
		if c.PrivateKey == "" {
			return fieldErr("credential.private_key", "不能为空")
		}
		if len(c.Passphrase) > maxPassphrase {
			return fieldErr("credential.passphrase", "长度超过 %d（得到 %d）", maxPassphrase, len(c.Passphrase))
		}
		if err := checkPrivateKey(c); err != nil {
			return err
		}
	}
	return nil
}

// Validate runs the connection validation and the credential validation
// together. It is the single entry point for input that carries both halves;
// callers that only have one half call NewConnection or Credential.Validate.
func Validate(spec ConnectionSpec, credential Credential) error {
	connection, err := NewConnection(spec)
	if err != nil {
		return err
	}
	return credential.Validate(connection.Kind(), connection.Auth())
}

func checkPrivateKey(c Credential) error {
	_, err := ssh.ParsePrivateKey([]byte(c.PrivateKey))
	if err == nil {
		if c.Passphrase != "" {
			return fieldErr("credential.passphrase", "私钥没有口令保护，口令字段必须为空")
		}
		return nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return fieldErr("credential.private_key", "无法解析：%v", err)
	}
	if c.Passphrase == "" {
		return fieldErr("credential.passphrase", "私钥有口令保护，不能为空")
	}
	if _, err := ssh.ParsePrivateKeyWithPassphrase([]byte(c.PrivateKey), []byte(c.Passphrase)); err != nil {
		return fieldErr("credential.passphrase", "无法用该口令解开私钥")
	}
	return nil
}

func credentialSigner(c Credential) (ssh.Signer, error) {
	if c.Passphrase != "" {
		return ssh.ParsePrivateKeyWithPassphrase([]byte(c.PrivateKey), []byte(c.Passphrase))
	}
	return ssh.ParsePrivateKey([]byte(c.PrivateKey))
}
