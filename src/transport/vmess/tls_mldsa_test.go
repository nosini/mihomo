//go:build go1.27

package vmess

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
)

type mldsaCert struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
	pem  string
}

func newMLDSACert(t *testing.T, name string, issuer *mldsaCert, usage x509.ExtKeyUsage) *mldsaCert {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	parent, signer := template, crypto.Signer(key)
	if issuer == nil {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage |= x509.KeyUsageCertSign
	} else {
		template.DNSNames = []string{name}
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &mldsaCert{cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (c *mldsaCert) keyPEM(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// The server is Go's own TLS, as in sing-box: ML-DSA-87 certificates in both
// directions, and a key exchange the client only reaches by a retry.
func TestStreamTLSConnMLDSA(t *testing.T) {
	root := newMLDSACert(t, "root", nil, 0)
	otherRoot := newMLDSACert(t, "other root", nil, 0)
	server := newMLDSACert(t, "server.example", root, x509.ExtKeyUsageServerAuth)
	client := newMLDSACert(t, "client.example", root, x509.ExtKeyUsageClientAuth)
	otherClient := newMLDSACert(t, "client.example", otherRoot, x509.ExtKeyUsageClientAuth)

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(root.cert)
	serverConfig := &stdtls.Config{
		MinVersion:       stdtls.VersionTLS13,
		CurvePreferences: []stdtls.CurveID{stdtls.SecP384r1MLKEM1024},
		Certificates:     []stdtls.Certificate{{Certificate: [][]byte{server.cert.Raw}, PrivateKey: server.key}},
		ClientAuth:       stdtls.RequireAndVerifyClientCert,
		ClientCAs:        clientCAs,
	}

	// connect returns the client's and the server's result of one exchange.
	connect := func(t *testing.T, clientCert *mldsaCert) (clientErr, serverErr error) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		done := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			tlsConn := stdtls.Server(conn, serverConfig)
			if err = tlsConn.Handshake(); err == nil {
				_, err = tlsConn.Write([]byte("ok"))
			}
			done <- err
		}()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		tlsConn, err := StreamTLSConn(context.Background(), conn, &TLSConfig{
			Host:        "server.example",
			Certificate: clientCert.pem,
			PrivateKey:  clientCert.keyPEM(t),
		})
		if err == nil {
			// A TLS 1.3 client learns of a rejected certificate on its first read.
			_, err = io.ReadFull(tlsConn, make([]byte, 2))
		}
		conn.Close()
		return err, <-done
	}

	t.Cleanup(ca.ResetCertificate)
	t.Run("unknown server CA is rejected", func(t *testing.T) {
		if clientErr, serverErr := connect(t, client); clientErr == nil || serverErr == nil {
			t.Fatalf("client error = %v, server error = %v; want both to fail", clientErr, serverErr)
		}
	})
	if err := ca.AddCertificate(root.pem); err != nil {
		t.Fatal(err)
	}
	t.Run("mutual authentication", func(t *testing.T) {
		if clientErr, serverErr := connect(t, client); clientErr != nil || serverErr != nil {
			t.Fatalf("client error = %v, server error = %v", clientErr, serverErr)
		}
	})
	t.Run("client certificate from another CA is rejected", func(t *testing.T) {
		if clientErr, serverErr := connect(t, otherClient); clientErr == nil || serverErr == nil {
			t.Fatalf("client error = %v, server error = %v; want both to fail", clientErr, serverErr)
		}
	})
}
