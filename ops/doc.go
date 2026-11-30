// Package ops is the protocol library for 4zrcin's remote operations channels.
//
// It holds the connection model and the single validation every caller shares,
// the Sealer and Dialer seams that consumers inject, and the SSH client that
// probes, dials, reads directories and generates key pairs. The package
// depends on the standard library, golang.org/x/crypto/ssh and
// github.com/pkg/sftp only; it does not import any harness, and every product
// can use it on its own.
//
// Operations run on a node, never on the control plane: the target sees the
// node's egress address. Credentials are a separate block that the consumer
// seals into its ledger; plaintext may exist only while sealing or opening, in
// transit to the node executor, and in the executor's memory. Views, logs,
// records and notifications never carry it.
//
// The SSH probe/dial path, the bounded directory reader, the key pair
// generator and the loopback test fixture were adapted from the 4zreco
// project (snapshot of 2026-09-15, Apache-2.0), same author; this repository
// is released with 4zrcin under AGPL-3.0. See docs/ops.md for the capability
// range and known limits.
package ops
