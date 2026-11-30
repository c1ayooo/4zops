package ops

import (
	"context"
	"net"
)

// Sealer seals and opens credential blocks for a ledger. connectionID is
// authenticated associated data: a sealed block cannot be moved onto another
// connection. The implementation lives in the consumer (the shell derives its
// key from the instance signing key); this package ships none and never falls
// back to a derivable key.
type Sealer interface {
	Seal(connectionID string, credential Credential) ([]byte, error)
	Open(connectionID string, sealed []byte) (Credential, error)
}

// Dialer opens the raw TCP connection a probe or dial uses. The consumer
// injects it and decides egress (direct, outbound proxy, tunnel); this package
// ships no implementation. *net.Dialer satisfies it directly.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}
