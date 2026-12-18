package api

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lux.network/zap"
)

type mldsaBundle struct {
	caFile        string
	serverCert    string
	serverKey     string
	clientCert    string
	clientKey     string
	untrustedCert string
	untrustedKey  string
	caPool        *x509.CertPool
	clientTLSCert tls.Certificate
	untrustedTLS  tls.Certificate
}

func generateMLDSA65Bundle(t *testing.T) *mldsaBundle {
	t.Helper()
	dir := t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Hanzo Test Pure-PQ ML-DSA-65 CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}

	issueLeaf := func(name string, serial int64, issuerCert *x509.Certificate, issuerKey *mldsa.PrivateKey) (string, string, tls.Certificate) {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey(%s): %v", name, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			DNSNames:              []string{"localhost", "hanzo-pq-zap.internal"},
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, key.Public(), issuerKey)
		if err != nil {
			t.Fatalf("CreateCertificate(%s): %v", name, err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey(%s): %v", name, err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

		cf := filepath.Join(dir, name+".crt")
		kf := filepath.Join(dir, name+".key")
		if err := os.WriteFile(cf, certPEM, 0o600); err != nil {
			t.Fatalf("write %s.crt: %v", name, err)
		}
		if err := os.WriteFile(kf, keyPEM, 0o600); err != nil {
			t.Fatalf("write %s.key: %v", name, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("X509KeyPair(%s): %v", name, err)
		}
		return cf, kf, pair
	}

	serverCert, serverKey, _ := issueLeaf("server", 2, caCert, caKey)
	clientCert, clientKey, clientPair := issueLeaf("client", 3, caCert, caKey)

	rogueCAKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(rogueCA): %v", err)
	}
	rogueCADER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, rogueCAKey.Public(), rogueCAKey)
	if err != nil {
		t.Fatalf("CreateCertificate(rogueCA): %v", err)
	}
	rogueCACert, err := x509.ParseCertificate(rogueCADER)
	if err != nil {
		t.Fatalf("ParseCertificate(rogueCA): %v", err)
	}
	untrustedCert, untrustedKey, untrustedPair := issueLeaf("untrusted", 4, rogueCACert, rogueCAKey)

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("AppendCertsFromPEM failed")
	}

	return &mldsaBundle{
		caFile:        caFile,
		serverCert:    serverCert,
		serverKey:     serverKey,
		clientCert:    clientCert,
		clientKey:     clientKey,
		untrustedCert: untrustedCert,
		untrustedKey:  untrustedKey,
		caPool:        pool,
		clientTLSCert: clientPair,
		untrustedTLS:  untrustedPair,
	}
}

func assertPQHandshakeBehavior(t *testing.T, addr string, b *mldsaBundle) {
	t.Helper()

	for _, tc := range []struct {
		name  string
		curve tls.CurveID
	}{
		{name: "MLKEM1024", curve: tls.MLKEM1024},
		{name: "X25519MLKEM768", curve: tls.X25519MLKEM768},
	} {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			cfg := &tls.Config{
				Certificates:     []tls.Certificate{b.clientTLSCert},
				RootCAs:          b.caPool,
				ServerName:       "localhost",
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tc.curve},
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
			if err != nil {
				t.Fatalf("PQ-mTLS dial (%s) failed: %v", tc.name, err)
			}
			defer conn.Close()
			st := conn.ConnectionState()
			if st.Version != tls.VersionTLS13 {
				t.Errorf("TLS version = 0x%04x, want TLS 1.3", st.Version)
			}
			if st.CurveID != tc.curve {
				t.Errorf("CurveID = %v, want %v", st.CurveID, tc.curve)
			}
			if len(st.PeerCertificates) == 0 {
				t.Fatal("no server peer certificate")
			}
			if _, ok := st.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); !ok {
				t.Errorf("server public key type = %T, want *mldsa.PublicKey (ML-DSA-65)", st.PeerCertificates[0].PublicKey)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		curve tls.CurveID
	}{
		{name: "P256", curve: tls.CurveP256},
		{name: "X25519", curve: tls.X25519},
	} {
		t.Run("reject_classical_"+tc.name, func(t *testing.T) {
			cfg := &tls.Config{
				Certificates:     []tls.Certificate{b.clientTLSCert},
				RootCAs:          b.caPool,
				ServerName:       "localhost",
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tc.curve},
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
			if err == nil {
				conn.Close()
				t.Fatalf("classical curve %s unexpectedly succeeded; must be rejected", tc.name)
			}
		})
	}

	t.Run("reject_tls12", func(t *testing.T) {
		cfg := &tls.Config{
			Certificates: []tls.Certificate{b.clientTLSCert},
			RootCAs:      b.caPool,
			ServerName:   "localhost",
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
		if err == nil {
			conn.Close()
			t.Fatal("TLS 1.2 unexpectedly succeeded; must be rejected")
		}
	})

	t.Run("reject_no_client_cert", func(t *testing.T) {
		cfg := &tls.Config{
			RootCAs:          b.caPool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
		if err != nil {
			return // rejected during handshake
		}
		defer conn.Close()
		// TLS 1.3 post-handshake client-cert alert arrives on first Read.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, rerr := conn.Read(buf); rerr == nil {
			t.Fatal("client without certificate was not rejected")
		}
	})

	t.Run("reject_untrusted_client_ca", func(t *testing.T) {
		cfg := &tls.Config{
			Certificates:     []tls.Certificate{b.untrustedTLS},
			RootCAs:          b.caPool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
		if err != nil {
			return // rejected during handshake
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, rerr := conn.Read(buf); rerr == nil {
			t.Fatal("client with untrusted CA certificate was not rejected")
		}
	})
}

func TestKMSZAP_PQmTLS(t *testing.T) {
	b := generateMLDSA65Bundle(t)
	t.Setenv(envZAPTLSCert, b.serverCert)
	t.Setenv(envZAPTLSKey, b.serverKey)
	t.Setenv(envZAPTLSCA, b.caFile)

	addr := pickPort(t)
	srv, err := StartKMSZAP(&stubBackend{}, "test-kms-pq", addr)
	if err != nil {
		t.Fatalf("StartKMSZAP with PQ mTLS: %v", err)
	}
	defer srv.Stop()
	time.Sleep(50 * time.Millisecond)

	assertPQHandshakeBehavior(t, addr, b)

	// Full ZAP RPC round-trip over PQ mTLS (MLKEM1024 + ML-DSA-65).
	client := zap.NewNode(zap.NodeConfig{
		NodeID:      "test-kms-pq-client",
		ServiceType: "_mpc-kms._tcp",
		NoDiscovery: true,
		TLS: &tls.Config{
			Certificates:     []tls.Certificate{b.clientTLSCert},
			RootCAs:          b.caPool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		},
	})
	defer client.Stop()
	peerID, err := client.ConnectDirectID(addr)
	if err != nil {
		t.Fatalf("ConnectDirectID over PQ mTLS: %v", err)
	}
	respOp, body := callOp(t, client, peerID, OpKMSStatus, nil)
	if respOp != OpKMSStatus {
		t.Fatalf("respOp = 0x%04x, want 0x%04x", respOp, OpKMSStatus)
	}
	var st kmsZapStatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !st.Ready || st.NodeID != "test-node" {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestAPI_ZAP_PQmTLS(t *testing.T) {
	b := generateMLDSA65Bundle(t)
	t.Setenv(envZAPTLSCert, b.serverCert)
	t.Setenv(envZAPTLSKey, b.serverKey)
	t.Setenv(envZAPTLSCA, b.caFile)

	addr := pickPort(t)
	s := NewServer(nil, &stubBackend{}, "test-secret")
	if err := s.StartZAP(addr); err != nil {
		t.Fatalf("StartZAP with PQ mTLS: %v", err)
	}
	defer s.StopZAP()
	time.Sleep(50 * time.Millisecond)

	assertPQHandshakeBehavior(t, addr, b)

	// Full ZAP OpMPCStatus RPC round-trip over PQ mTLS (MLKEM1024 + ML-DSA-65).
	client := zap.NewNode(zap.NodeConfig{
		NodeID:      "test-api-pq-client",
		ServiceType: "_mpc._tcp",
		NoDiscovery: true,
		TLS: &tls.Config{
			Certificates:     []tls.Certificate{b.clientTLSCert},
			RootCAs:          b.caPool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		},
	})
	defer client.Stop()
	peerID, err := client.ConnectDirectID(addr)
	if err != nil {
		t.Fatalf("ConnectDirectID over PQ mTLS: %v", err)
	}
	// Set ZAP message type = OpMPCStatus in the upper byte of header flags (msg.Flags() >> 8).
	bldr := zap.NewBuilder(zap.HeaderSize + clientObjectSize)
	ob := bldr.StartObject(clientObjectSize)
	ob.SetUint8(clientFieldStatus, 0)
	ob.FinishAsRoot()
	msg, err := zap.Parse(bldr.FinishWithFlags(OpMPCStatus << 8))
	if err != nil {
		t.Fatalf("parse status req: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.Call(ctx, peerID, msg)
	if err != nil {
		t.Fatalf("OpMPCStatus over PQ mTLS: %v", err)
	}
	if resp.Root().Uint8(clientFieldStatus) != 0 {
		t.Fatalf("OpMPCStatus error status: %s", string(resp.Root().Bytes(clientFieldPayload)))
	}
	var st ClusterStatus
	if err := json.Unmarshal(resp.Root().Bytes(clientFieldPayload), &st); err != nil {
		t.Fatalf("unmarshal ClusterStatus: %v", err)
	}
	if !st.Ready || st.NodeID != "test-node" {
		t.Fatalf("unexpected ClusterStatus: %+v", st)
	}
}

func TestZAP_PQmTLS_PartialEnvFailsClosed(t *testing.T) {
	b := generateMLDSA65Bundle(t)

	// Cert + key without CA must fail closed (never downgrade to one-way TLS).
	t.Setenv(envZAPTLSCert, b.serverCert)
	t.Setenv(envZAPTLSKey, b.serverKey)
	t.Setenv(envZAPTLSCA, "")

	if _, err := StartKMSZAP(&stubBackend{}, "fail-closed-kms", pickPort(t)); err == nil {
		t.Fatal("StartKMSZAP succeeded with partial TLS env (missing CA); must fail closed")
	}
	s := NewServer(nil, &stubBackend{}, "test-secret")
	if err := s.StartZAP(pickPort(t)); err == nil {
		s.StopZAP()
		t.Fatal("StartZAP succeeded with partial TLS env (missing CA); must fail closed")
	}
}
