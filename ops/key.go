package ops

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"

	"golang.org/x/crypto/ssh"
)

// GenerateKeyPair creates an ed25519 key pair. The public key is in
// authorized_keys form; the private key is PEM-encoded and meant to be sealed
// by the consumer, never returned to a model or written into a view.
func GenerateKeyPair() (publicKey, privateKeyPEM string, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", "", err
	}
	public := ssh.MarshalAuthorizedKey(signer.PublicKey())
	// MarshalPrivateKey emits the standard OpenSSH format; handing it a
	// comment keeps the key identifiable without touching the key material.
	block, err := ssh.MarshalPrivateKey(priv, "4zops")
	if err != nil {
		return "", "", err
	}
	return string(public), string(pem.EncodeToMemory(block)), nil
}
