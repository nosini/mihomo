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
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"

	"github.com/metacubex/tls"
	"golang.org/x/crypto/cryptobyte"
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

// Servers are Go's own TLS, as in sing-box, and the TLS of mihomo's listeners.
// Both use ML-DSA-87 certificates in both directions and a key exchange the
// client only reaches by a retry.
func TestStreamTLSConnMLDSA(t *testing.T) {
	root := newMLDSACert(t, "root", nil, 0)
	otherRoot := newMLDSACert(t, "other root", nil, 0)
	server := newMLDSACert(t, "server.example", root, x509.ExtKeyUsageServerAuth)
	client := newMLDSACert(t, "client.example", root, x509.ExtKeyUsageClientAuth)
	otherClient := newMLDSACert(t, "client.example", otherRoot, x509.ExtKeyUsageClientAuth)

	clientCAs, err := ca.LoadCertificates(root.pem)
	if err != nil {
		t.Fatal(err)
	}
	loadCert, err := ca.NewTLSKeyPairLoader(server.pem, server.keyPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	listenerCert, err := loadCert()
	if err != nil {
		t.Fatal(err)
	}
	type handshaker interface {
		net.Conn
		Handshake() error
	}
	servers := map[string]func(net.Conn) handshaker{
		"Go server": func(conn net.Conn) handshaker {
			return stdtls.Server(conn, &stdtls.Config{
				MinVersion:       stdtls.VersionTLS13,
				CurvePreferences: []stdtls.CurveID{stdtls.SecP384r1MLKEM1024},
				Certificates:     []stdtls.Certificate{{Certificate: [][]byte{server.cert.Raw}, PrivateKey: server.key}},
				ClientAuth:       stdtls.RequireAndVerifyClientCert,
				ClientCAs:        clientCAs,
			})
		},
		"mihomo server": func(conn net.Conn) handshaker {
			return tls.Server(conn, &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
				Certificates:     []tls.Certificate{*listenerCert},
				ClientAuth:       tls.RequireAndVerifyClientCert,
				ClientCAs:        clientCAs,
			})
		},
	}

	// connect returns the client's and the server's result of one exchange.
	connect := func(t *testing.T, newServer func(net.Conn) handshaker, clientCert *mldsaCert, cfg TLSConfig) (clientErr, serverErr error) {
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
			tlsConn := newServer(conn)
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
		cfg.Host = "server.example"
		cfg.Certificate, cfg.PrivateKey = clientCert.pem, clientCert.keyPEM(t)
		tlsConn, err := StreamTLSConn(context.Background(), conn, &cfg)
		if err == nil {
			// A TLS 1.3 client learns of a rejected certificate on its first read.
			_, err = io.ReadFull(tlsConn, make([]byte, 2))
		}
		conn.Close()
		return err, <-done
	}

	for name, newServer := range servers {
		t.Run(name, func(t *testing.T) {
			ca.ResetCertificate()
			t.Cleanup(ca.ResetCertificate)
			var unknownCA x509.UnknownAuthorityError
			clientErr, serverErr := connect(t, newServer, client, TLSConfig{})
			if !errors.As(clientErr, &unknownCA) || serverErr == nil {
				t.Fatalf("unknown server CA: client error = %v, server error = %v", clientErr, serverErr)
			}
			// A pinned certificate needs no CA.
			fingerprint := TLSConfig{FingerPrint: ca.CalculateFingerprint(server.cert.Raw)}
			if clientErr, serverErr = connect(t, newServer, client, fingerprint); clientErr != nil || serverErr != nil {
				t.Fatalf("fingerprint: client error = %v, server error = %v", clientErr, serverErr)
			}

			if err := ca.AddCertificate(root.pem); err != nil {
				t.Fatal(err)
			}
			if clientErr, serverErr = connect(t, newServer, client, TLSConfig{}); clientErr != nil || serverErr != nil {
				t.Fatalf("mutual authentication: client error = %v, server error = %v", clientErr, serverErr)
			}
			if clientErr, serverErr = connect(t, newServer, client, TLSConfig{NameCertVerify: "server.example"}); clientErr != nil || serverErr != nil {
				t.Fatalf("name-cert-verify: client error = %v, server error = %v", clientErr, serverErr)
			}
			var wrongName x509.HostnameError
			if clientErr, _ = connect(t, newServer, client, TLSConfig{NameCertVerify: "other.example"}); !errors.As(clientErr, &wrongName) {
				t.Fatalf("wrong name-cert-verify: client error = %v; want a hostname error", clientErr)
			}
			clientErr, serverErr = connect(t, newServer, otherClient, TLSConfig{})
			if clientErr == nil || !errors.As(serverErr, &unknownCA) {
				t.Fatalf("client certificate from another CA: client error = %v, server error = %v", clientErr, serverErr)
			}
		})
	}
}

// Some middleboxes reject any connection that lists ML-DSA in
// signature_algorithms_cert, see https://go.dev/issue/82536. It belongs in
// signature_algorithms only.
func TestClientHelloMLDSAExtensions(t *testing.T) {
	const signatureAlgorithms, signatureAlgorithmsCert = 13, 50
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		_, _ = StreamTLSConn(context.Background(), client, &TLSConfig{Host: "server.example"})
	}()
	_ = server.SetDeadline(time.Now().Add(10 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	hello := make(cryptobyte.String, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, hello); err != nil {
		t.Fatal(err)
	}

	var session, compression, suites, extensions cryptobyte.String
	// Message type and length, version and random come first.
	if !hello.Skip(4+2+32) || !hello.ReadUint8LengthPrefixed(&session) || !hello.ReadUint16LengthPrefixed(&suites) ||
		!hello.ReadUint8LengthPrefixed(&compression) || !hello.ReadUint16LengthPrefixed(&extensions) {
		t.Fatal("malformed ClientHello")
	}
	listed := map[uint16]bool{}
	for !extensions.Empty() {
		var id uint16
		var data, schemes cryptobyte.String
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&data) {
			t.Fatal("malformed extension")
		}
		if id != signatureAlgorithms && id != signatureAlgorithmsCert {
			continue
		}
		if !data.ReadUint16LengthPrefixed(&schemes) {
			t.Fatal("malformed signature algorithms")
		}
		for !schemes.Empty() {
			var scheme uint16
			if !schemes.ReadUint16(&scheme) {
				t.Fatal("malformed signature algorithms")
			}
			switch tls.SignatureScheme(scheme) {
			case tls.MLDSA44, tls.MLDSA65, tls.MLDSA87:
				listed[id] = true
			}
		}
	}
	if !listed[signatureAlgorithms] || listed[signatureAlgorithmsCert] {
		t.Fatalf("ML-DSA in signature_algorithms = %v, in signature_algorithms_cert = %v; want true, false",
			listed[signatureAlgorithms], listed[signatureAlgorithmsCert])
	}
}
