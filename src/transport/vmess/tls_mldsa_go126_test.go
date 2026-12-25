//go:build !go1.27

package vmess

import "testing"

// Fail instead of leaving the ML-DSA test out unnoticed.
func TestStreamTLSConnMLDSA(t *testing.T) {
	t.Fatal("ML-DSA certificates need Go 1.27 or later; run the tests with that toolchain")
}
