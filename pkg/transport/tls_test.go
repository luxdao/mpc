package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestPQTLSHandshake(t *testing.T) {
	// Generate two Ed25519 keypairs (server + client)
	_, serverPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub := serverPriv.Public().(ed25519.PublicKey)

	_, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	clientPub := clientPriv.Public().(ed25519.PublicKey)

	// Start TLS server
	serverTLS, err := NewServerTLSConfig("server", serverPriv, serverPub)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	addr := listener.Addr().String()
	done := make(chan string, 1)

	// Server goroutine
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- fmt.Sprintf("accept error: %v", err)
			return
		}
		defer conn.Close()

		tlsConn := conn.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil {
			done <- fmt.Sprintf("server handshake error: %v", err)
			return
		}

		state := tlsConn.ConnectionState()
		done <- state.NegotiatedProtocol

		// Echo one message
		buf := make([]byte, 128)
		n, _ := conn.Read(buf)
		conn.Write(buf[:n])
	}()

	// Client connects with PQ TLS
	clientTLS, err := NewClientTLSConfig("client", clientPriv, clientPub)
	if err != nil {
		t.Fatal(err)
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, clientTLS)
	if err != nil {
		t.Fatalf("client dial failed: %v", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()

	// Verify TLS 1.3
	if state.Version != tls.VersionTLS13 {
		t.Errorf("expected TLS 1.3, got 0x%04x", state.Version)
	}

	// Log the negotiated curve (should be X25519MLKEM768 or similar)
	t.Logf("TLS version: 0x%04x", state.Version)
	t.Logf("Cipher suite: %s", tls.CipherSuiteName(state.CipherSuite))
	t.Logf("Curve ID: %s", state.CurveID.String())
	t.Logf("Server name: %s", state.ServerName)

	// Check PQ key exchange was negotiated (pure MLKEM1024 or X25519MLKEM768 hybrid; zero classical fallback)
	if state.CurveID != tls.MLKEM1024 && state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("expected post-quantum curve (MLKEM1024 or X25519MLKEM768), got %s (%d)", state.CurveID.String(), state.CurveID)
	} else {
		t.Logf("Post-quantum key exchange confirmed: %s", state.CurveID.String())
	}

	// Verify data flows
	msg := []byte("hello PQ MPC")
	conn.Write(msg)
	resp := make([]byte, 128)
	n, err := conn.Read(resp)
	if err != nil && err != io.EOF {
		t.Fatalf("read error: %v", err)
	}
	if string(resp[:n]) != string(msg) {
		t.Errorf("echo mismatch: got %q, want %q", resp[:n], msg)
	}

	<-done
}

func TestPQTLSRejectsClassicalCurves(t *testing.T) {
	_, serverPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub := serverPriv.Public().(ed25519.PublicKey)

	serverTLS, err := NewServerTLSConfig("server", serverPriv, serverPub)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	for _, tc := range []struct {
		name  string
		curve tls.CurveID
	}{
		{"P256", tls.CurveP256},
		{"X25519", tls.X25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{tc.curve},
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), cfg)
			if err == nil {
				conn.Close()
				t.Fatalf("classical curve %s unexpectedly succeeded", tc.name)
			}
		})
	}
}
