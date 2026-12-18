package api

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
)

const (
	envZAPTLSCert = "HANZO_ZAP_TLS_CERT"
	envZAPTLSKey  = "HANZO_ZAP_TLS_KEY"
	envZAPTLSCA   = "HANZO_ZAP_TLS_CA"
)

// zapPQCurves enforces post-quantum TLS 1.3 key exchange with zero classical
// P-256 / X25519 fallback: pure ML-KEM-1024 is preferred, with X25519MLKEM768
// hybrid accepted for Go 1.26 / OpenSSL 3.5 PQ clients.
var zapPQCurves = []tls.CurveID{
	tls.MLKEM1024,
	tls.X25519MLKEM768,
}

// loadZAPServerTLSFromEnv constructs a Pure-PQ mTLS 1.3 server *tls.Config
// from HANZO_ZAP_TLS_CERT, HANZO_ZAP_TLS_KEY, and HANZO_ZAP_TLS_CA.
//
// Returns (nil, nil) only when all three env vars are unset (preserving
// plaintext compatibility for local/unit tests). Partial configuration fails
// closed so a ZAP listener never silently downgrades to one-way TLS or
// plaintext.
func loadZAPServerTLSFromEnv() (*tls.Config, error) {
	certFile := strings.TrimSpace(os.Getenv(envZAPTLSCert))
	keyFile := strings.TrimSpace(os.Getenv(envZAPTLSKey))
	caFile := strings.TrimSpace(os.Getenv(envZAPTLSCA))

	if certFile == "" && keyFile == "" && caFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, fmt.Errorf(
			"zap pq-mtls: partial TLS config (%s=%t %s=%t %s=%t): all three env vars are required",
			envZAPTLSCert, certFile != "",
			envZAPTLSKey, keyFile != "",
			envZAPTLSCA, caFile != "",
		)
	}
	return LoadZAPServerTLS(certFile, keyFile, caFile)
}

// LoadZAPServerTLS loads a TLS 1.3 mTLS server configuration pinned to
// post-quantum key exchange curves (MLKEM1024, X25519MLKEM768) and
// RequireAndVerifyClientCert against caFile (ML-DSA-65 CA).
func LoadZAPServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("zap pq-mtls: load keypair (%s, %s): %w", certFile, keyFile, err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("zap pq-mtls: read CA %s: %w", caFile, err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("zap pq-mtls: no certificates parsed from CA %s", caFile)
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              caPool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       append([]tls.CurveID(nil), zapPQCurves...),
	}, nil
}
