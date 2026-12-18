// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

package mpc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/nats-io/nats.go"

	pulsar "lux.network/pulsar/pkg/pulsar"

	"lux.network/mpc/pkg/keyinfo"
	"lux.network/mpc/pkg/kvstore"
	"lux.network/mpc/pkg/messaging"
	"lux.network/mpc/pkg/types"
)

// ============================================================================
// In-process 3-node test harness with real ZapDB + Ed25519 wire auth
// ============================================================================

type pqTestPubSub struct {
	mu   sync.RWMutex
	subs map[string][]func(*nats.Msg)
}

func newPQTestPubSub() *pqTestPubSub {
	return &pqTestPubSub{subs: make(map[string][]func(*nats.Msg))}
}

func (ps *pqTestPubSub) Publish(topic string, data []byte) error {
	ps.mu.RLock()
	handlers := append(([]func(*nats.Msg))(nil), ps.subs[topic]...)
	ps.mu.RUnlock()
	for _, h := range handlers {
		msg := &nats.Msg{Subject: topic, Data: append([]byte(nil), data...)}
		go h(msg)
	}
	return nil
}

func (ps *pqTestPubSub) PublishWithReply(topic, reply string, data []byte, headers map[string]string) error {
	return ps.Publish(topic, data)
}

func (ps *pqTestPubSub) Subscribe(topic string, handler func(*nats.Msg)) (messaging.Subscription, error) {
	ps.mu.Lock()
	ps.subs[topic] = append(ps.subs[topic], handler)
	ps.mu.Unlock()
	return &pqTestSub{}, nil
}

type pqTestSub struct{}

func (s *pqTestSub) Unsubscribe() error { return nil }

type pqTestQueue struct {
	mu       sync.Mutex
	messages map[string][][]byte
}

func newPQTestQueue() *pqTestQueue {
	return &pqTestQueue{messages: make(map[string][][]byte)}
}

func (q *pqTestQueue) Enqueue(topic string, message []byte, _ *messaging.EnqueueOptions) error {
	q.mu.Lock()
	q.messages[topic] = append(q.messages[topic], append([]byte(nil), message...))
	q.mu.Unlock()
	return nil
}

func (q *pqTestQueue) Dequeue(string, func([]byte) error) error { return nil }
func (q *pqTestQueue) Close()                                   {}

type pqTestIdentity struct {
	nodeID string
	priv   ed25519.PrivateKey
	pubs   map[string]ed25519.PublicKey
}

func (id *pqTestIdentity) GetPublicKey(nodeID string) ([]byte, error) {
	pk, ok := id.pubs[nodeID]
	if !ok {
		return nil, fmt.Errorf("unknown node %s", nodeID)
	}
	return pk, nil
}
func (id *pqTestIdentity) VerifyInitiatorMessage(types.InitiatorMessage) error { return nil }
func (id *pqTestIdentity) SignWireMessage(msg *types.Message)                  { msg.Sign(id.priv) }
func (id *pqTestIdentity) VerifyWireMessage(msg *types.Message) error {
	nodeID := msg.SenderNodeID
	if nodeID == "" {
		nodeID = msg.SenderID
	}
	pk, ok := id.pubs[nodeID]
	if !ok {
		return fmt.Errorf("unknown sender %s", nodeID)
	}
	return msg.Verify(pk)
}

type pqTestRegistry struct {
	nodeID string
	allIDs []string
}

func (r *pqTestRegistry) Ready() error                        { return nil }
func (r *pqTestRegistry) ArePeersReady() bool                 { return true }
func (r *pqTestRegistry) HasSigningQuorum(threshold int) bool { return len(r.allIDs) >= threshold }
func (r *pqTestRegistry) WatchPeersReady()                    {}
func (r *pqTestRegistry) Resign() error                       { return nil }
func (r *pqTestRegistry) GetReadyPeersCount() int64           { return int64(len(r.allIDs)) }
func (r *pqTestRegistry) GetReadyPeersIncludeSelf() []string  { return append([]string(nil), r.allIDs...) }
func (r *pqTestRegistry) GetTotalPeersCount() int64           { return int64(len(r.allIDs)) }

type pqTestKeyInfoStore struct {
	mu    sync.RWMutex
	items map[string]*keyinfo.KeyInfo
}

func newPQTestKeyInfoStore() *pqTestKeyInfoStore {
	return &pqTestKeyInfoStore{items: make(map[string]*keyinfo.KeyInfo)}
}

func (s *pqTestKeyInfoStore) Save(key string, info *keyinfo.KeyInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *info
	s.items[key] = &cp
	return nil
}

func (s *pqTestKeyInfoStore) Get(key string) (*keyinfo.KeyInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.items[key]
	if !ok {
		return nil, fmt.Errorf("keyinfo %s not found", key)
	}
	cp := *v
	return &cp, nil
}

type pqCluster struct {
	nodeIDs  []string
	nodes    []*Node
	kvStores []*kvstore.Store
	pubSub   *pqTestPubSub
	queues   []*pqTestQueue
}

func newPQTestCluster(t *testing.T, n int) *pqCluster {
	t.Helper()
	nodeIDs := make([]string, n)
	privs := make([]ed25519.PrivateKey, n)
	pubs := make(map[string]ed25519.PublicKey, n)
	for i := 0; i < n; i++ {
		nodeIDs[i] = fmt.Sprintf("mpc-node-%d", i)
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519 keygen: %v", err)
		}
		privs[i] = priv
		pubs[nodeIDs[i]] = pub
	}

	ps := newPQTestPubSub()
	c := &pqCluster{
		nodeIDs:  nodeIDs,
		nodes:    make([]*Node, n),
		kvStores: make([]*kvstore.Store, n),
		pubSub:   ps,
		queues:   make([]*pqTestQueue, n),
	}

	for i := 0; i < n; i++ {
		dir := t.TempDir()
		kv, err := kvstore.New(kvstore.Config{
			NodeID:    nodeIDs[i],
			Key:       []byte("test-zapdb-encryption-password-32b"),
			BackupKey: []byte("test-zapdb-encryption-password-32b"),
			Path:      filepath.Join(dir, "db"),
			Dir:       filepath.Join(dir, "backups"),
		})
		if err != nil {
			t.Fatalf("kvstore.New(%s): %v", nodeIDs[i], err)
		}
		t.Cleanup(func() { _ = kv.Close() })

		peers := make([]string, 0, n-1)
		for _, id := range nodeIDs {
			if id != nodeIDs[i] {
				peers = append(peers, id)
			}
		}
		reg := &pqTestRegistry{nodeID: nodeIDs[i], allIDs: nodeIDs}
		ki := newPQTestKeyInfoStore()
		idStore := &pqTestIdentity{nodeID: nodeIDs[i], priv: privs[i], pubs: pubs}

		c.kvStores[i] = kv
		c.queues[i] = newPQTestQueue()
		c.nodes[i] = NewNode(nodeIDs[i], peers, ps, kv, ki, reg, idStore)
	}
	return c
}

// runSessions runs a group of PQ sessions concurrently using subscribe-before-init.
func runSessions[S Session](t *testing.T, sessions []S, timeout time.Duration) []string {
	t.Helper()
	// 1. Subscribe EVERY node before ANY node calls Init() (zero first-round race).
	for _, s := range sessions {
		s.ListenToIncomingMessageAsync()
	}

	results := make([]string, len(sessions))
	errCh := make(chan error, len(sessions))
	var wg sync.WaitGroup
	for i, s := range sessions {
		i, s := i, s
		wg.Add(1)
		go func() {
			defer wg.Done()
			go s.ProcessOutboundMessage()
			s.Init()
			done := make(chan string, 1)
			go func() { done <- s.WaitForFinish() }()
			select {
			case res := <-done:
				if res == "" {
					select {
					case err := <-s.ErrChan():
						errCh <- fmt.Errorf("party %d: %w", i, err)
					default:
						errCh <- fmt.Errorf("party %d returned empty result", i)
					}
					return
				}
				results[i] = res
			case err := <-s.ErrChan():
				errCh <- fmt.Errorf("party %d err: %w", i, err)
			case <-time.After(timeout):
				errCh <- fmt.Errorf("party %d timed out after %v", i, timeout)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	return results
}

// ============================================================================
// 1. Corona (Module-LWE) 3-Node 2-of-3 Integration Test + ZapDB Persistence
// ============================================================================

func TestCorona_3Node2of3_DKGSignVerifyAndZapDB(t *testing.T) {
	cluster := newPQTestCluster(t, 3)
	const (
		orgID    = "org-lux-pq"
		walletID = "wallet-corona-2of3"
		degree   = 1 // degree = t - 1 => threshold t = 2 of 3
	)

	// --- DKG across all 3 nodes ---
	dkgStart := time.Now()
	dkgSessions := make([]CoronaKeygenSession, 3)
	for i := 0; i < 3; i++ {
		sess, err := cluster.nodes[i].CreateCoronaKeyGenSession(walletID, degree, cluster.queues[i], orgID)
		if err != nil {
			t.Fatalf("CreateCoronaKeyGenSession[%d]: %v", i, err)
		}
		dkgSessions[i] = sess
	}
	pubHexes := runSessions(t, dkgSessions, 30*time.Second)
	dkgDur := time.Since(dkgStart)

	// All 3 nodes must converge on byte-identical canonical CORG GroupKey.
	for i := 1; i < 3; i++ {
		if pubHexes[i] != pubHexes[0] {
			t.Fatalf("node %d GroupKey disagrees with node 0", i)
		}
	}
	gkBytes, err := hex.DecodeString(pubHexes[0])
	if err != nil {
		t.Fatalf("decode CORG GroupKey: %v", err)
	}
	if len(gkBytes) < 4 || string(gkBytes[:4]) != "CORG" {
		t.Fatalf("expected CORG wire magic, got %q", string(gkBytes[:min(4, len(gkBytes))]))
	}

	// Verify shares persisted in ZapDB on all 3 nodes and are distinct per party.
	var storedBlobs [][]byte
	for i := 0; i < 3; i++ {
		raw, err := GetKeyShareWithFallback(cluster.kvStores[i], orgID, CoronaShareKey(walletID))
		if err != nil {
			t.Fatalf("node %d ZapDB missing Corona share: %v", i, err)
		}
		storedBlobs = append(storedBlobs, raw)
		// Ensure ZERO classical ECDSA/Ed25519 shares were created.
		if _, err := GetKeyShareWithFallback(cluster.kvStores[i], orgID, walletID); err == nil {
			t.Fatalf("node %d unexpectedly persisted classical secp256k1 share", i)
		}
		if _, err := GetKeyShareWithFallback(cluster.kvStores[i], orgID, Ed25519ShareKey(walletID)); err == nil {
			t.Fatalf("node %d unexpectedly persisted classical Ed25519 share", i)
		}
	}
	if bytes.Equal(storedBlobs[0], storedBlobs[1]) {
		t.Fatal("nodes 0 and 1 stored identical Corona share blobs")
	}

	// --- Sign with 2-of-3 contiguous subset {0, 1} ---
	msg1 := []byte("lux-hanzo-zoo-pq-bridge-transfer-001")
	signStart := time.Now()
	subset01 := []string{cluster.nodeIDs[0], cluster.nodeIDs[1]}
	signSessions01 := make([]CoronaSignSession, 2)
	for idx, nodeIdx := range []int{0, 1} {
		sess, err := cluster.nodes[nodeIdx].CreateCoronaSignSession("corona-sign-01", walletID, msg1, subset01, cluster.queues[nodeIdx], false, orgID)
		if err != nil {
			t.Fatalf("CreateCoronaSignSession[%d]: %v", nodeIdx, err)
		}
		signSessions01[idx] = sess
	}
	sigHexes01 := runSessions(t, signSessions01, 30*time.Second)
	signDur := time.Since(signStart)

	sigBytes01, err := hex.DecodeString(sigHexes01[0])
	if err != nil {
		t.Fatalf("decode CORS signature: %v", err)
	}
	if len(sigBytes01) < 4 || string(sigBytes01[:4]) != "CORS" {
		t.Fatalf("expected CORS wire magic, got %q", string(sigBytes01[:min(4, len(sigBytes01))]))
	}
	verifyStart := time.Now()
	if !VerifyCoronaSignature(gkBytes, msg1, sigBytes01) {
		t.Fatal("Corona VerifyBytes rejected valid 2-of-3 {0,1} signature")
	}
	verifyDur := time.Since(verifyStart)

	// --- Sign with non-contiguous 2-of-3 subset {0, 2} (node 1 offline!) ---
	msg2 := []byte("lux-hanzo-zoo-pq-bridge-transfer-002-node1-offline")
	subset02 := []string{cluster.nodeIDs[0], cluster.nodeIDs[2]}
	signSessions02 := make([]CoronaSignSession, 2)
	for idx, nodeIdx := range []int{0, 2} {
		sess, err := cluster.nodes[nodeIdx].CreateCoronaSignSession("corona-sign-02", walletID, msg2, subset02, cluster.queues[nodeIdx], false, orgID)
		if err != nil {
			t.Fatalf("CreateCoronaSignSession[%d]: %v", nodeIdx, err)
		}
		signSessions02[idx] = sess
	}
	sigHexes02 := runSessions(t, signSessions02, 30*time.Second)
	sigBytes02, err := hex.DecodeString(sigHexes02[0])
	if err != nil {
		t.Fatalf("decode {0,2} CORS signature: %v", err)
	}
	if !VerifyCoronaSignature(gkBytes, msg2, sigBytes02) {
		t.Fatal("Corona VerifyBytes rejected valid 2-of-3 {0,2} signature")
	}

	// --- Tampered-signature & wrong-message rejection ---
	if VerifyCoronaSignature(gkBytes, []byte("wrong-message"), sigBytes01) {
		t.Fatal("Corona VerifyBytes accepted wrong message")
	}
	tampered := append([]byte(nil), sigBytes01...)
	tampered[len(tampered)-1] ^= 0xFF
	if VerifyCoronaSignature(gkBytes, msg1, tampered) {
		t.Fatal("Corona VerifyBytes accepted tampered signature")
	}

	t.Logf("Corona 2-of-3 (CORG=%dB CORS=%dB): DKG=%v Sign=%v Verify=%v PQAddr=%s",
		len(gkBytes), len(sigBytes01), dkgDur, signDur, verifyDur, CoronaPQAddress(gkBytes))
}

// ============================================================================
// 2. Pulsar-65 (LP-4015 Threshold FIPS 204 ML-DSA-65) 3-Node 2-of-3 Test
// ============================================================================

func TestPulsar65_3Node2of3_DKGSignVerifyAndFIPS204(t *testing.T) {
	cluster := newPQTestCluster(t, 3)
	const (
		orgID    = "org-lux-pq"
		walletID = "wallet-pulsar65-2of3"
		degree   = 1 // t = 2 of 3
	)

	dkgStart := time.Now()
	dkgSessions := make([]PQKeygenSession, 3)
	for i := 0; i < 3; i++ {
		sess, err := cluster.nodes[i].CreatePulsarKeyGenSession(walletID, degree, cluster.queues[i], orgID)
		if err != nil {
			t.Fatalf("CreatePulsarKeyGenSession[%d]: %v", i, err)
		}
		dkgSessions[i] = sess
	}
	pubHexes := runSessions(t, dkgSessions, 30*time.Second)
	dkgDur := time.Since(dkgStart)

	for i := 1; i < 3; i++ {
		if pubHexes[i] != pubHexes[0] {
			t.Fatalf("Pulsar node %d PULG GroupKey disagrees with node 0", i)
		}
	}
	gkBytes, err := hex.DecodeString(pubHexes[0])
	if err != nil {
		t.Fatalf("decode PULG GroupKey: %v", err)
	}
	if len(gkBytes) < 4 || string(gkBytes[:4]) != "PULG" {
		t.Fatalf("expected PULG wire magic, got %q", string(gkBytes[:min(4, len(gkBytes))]))
	}

	// Verify ZapDB persistence on all 3 nodes.
	for i := 0; i < 3; i++ {
		if _, err := GetKeyShareWithFallback(cluster.kvStores[i], orgID, PulsarShareKey(walletID)); err != nil {
			t.Fatalf("node %d ZapDB missing Pulsar share: %v", i, err)
		}
	}

	// Sign with 2-of-3 subset {0, 2} (node 1 offline).
	msg := []byte("lp-4015-pulsar65-threshold-mldsa65-bridge-settlement")
	signStart := time.Now()
	subset := []string{cluster.nodeIDs[0], cluster.nodeIDs[2]}
	signSessions := make([]PQSignSession, 2)
	for idx, nodeIdx := range []int{0, 2} {
		sess, err := cluster.nodes[nodeIdx].CreatePulsarSignSession("pulsar-sign-01", walletID, msg, subset, cluster.queues[nodeIdx], orgID)
		if err != nil {
			t.Fatalf("CreatePulsarSignSession[%d]: %v", nodeIdx, err)
		}
		signSessions[idx] = sess
	}
	sigHexes := runSessions(t, signSessions, 120*time.Second)
	signDur := time.Since(signStart)

	sigBytes, err := hex.DecodeString(sigHexes[0])
	if err != nil {
		t.Fatalf("decode PULS signature: %v", err)
	}
	if len(sigBytes) < 4 || string(sigBytes[:4]) != "PULS" {
		t.Fatalf("expected PULS wire magic, got %q", string(sigBytes[:min(4, len(sigBytes))]))
	}

	verifyStart := time.Now()
	if !VerifyPulsarSignature(gkBytes, msg, sigBytes) {
		t.Fatal("Pulsar VerifyBytes rejected valid 2-of-3 signature")
	}
	verifyDur := time.Since(verifyStart)

	// Cross-verify against unmodified cloudflare/circl FIPS 204 ML-DSA-65!
	var gpk pulsar.PublicKey
	if err := gpk.UnmarshalBinary(gkBytes); err != nil {
		t.Fatalf("unmarshal PULG: %v", err)
	}
	var sig pulsar.Signature
	if err := sig.UnmarshalBinary(sigBytes); err != nil {
		t.Fatalf("unmarshal PULS: %v", err)
	}
	var circlPK mldsa65.PublicKey
	if err := circlPK.UnmarshalBinary(gpk.Bytes); err != nil {
		t.Fatalf("circl mldsa65.PublicKey.UnmarshalBinary: %v", err)
	}
	if !mldsa65.Verify(&circlPK, msg, nil, sig.Bytes) {
		t.Fatal("unmodified cloudflare/circl FIPS 204 mldsa65.Verify rejected Pulsar-65 threshold signature")
	}

	// Tampered-signature & wrong-message rejection.
	if VerifyPulsarSignature(gkBytes, []byte("wrong-message"), sigBytes) {
		t.Fatal("Pulsar VerifyBytes accepted wrong message")
	}
	tampered := append([]byte(nil), sigBytes...)
	tampered[len(tampered)-1] ^= 0xFF
	if VerifyPulsarSignature(gkBytes, msg, tampered) {
		t.Fatal("Pulsar VerifyBytes accepted tampered signature")
	}

	t.Logf("Pulsar-65 2-of-3 (PULG=%dB PULS=%dB, circl FIPS 204 verified): DKG=%v Sign=%v Verify=%v PQAddr=%s",
		len(gkBytes), len(sigBytes), dkgDur, signDur, verifyDur, PQAddress("pulsar", gkBytes))
}

// ============================================================================
// 3. Magnetar (FIPS 205 SLH-DSA SHAKE-192s) 3-Node 2-of-3 Test
// ============================================================================

func TestMagnetar_3Node2of3_KeygenSignVerifyAndZapDB(t *testing.T) {
	cluster := newPQTestCluster(t, 3)
	const (
		orgID    = "org-lux-pq"
		walletID = "wallet-magnetar-2of3"
		degree   = 1 // t = 2 of 3
	)

	kgStart := time.Now()
	kgSessions := make([]PQKeygenSession, 3)
	for i := 0; i < 3; i++ {
		sess, err := cluster.nodes[i].CreateMagnetarKeyGenSession(walletID, degree, cluster.queues[i], orgID)
		if err != nil {
			t.Fatalf("CreateMagnetarKeyGenSession[%d]: %v", i, err)
		}
		kgSessions[i] = sess
	}
	pubHexes := runSessions(t, kgSessions, 30*time.Second)
	kgDur := time.Since(kgStart)

	for i := 1; i < 3; i++ {
		if pubHexes[i] != pubHexes[0] {
			t.Fatalf("Magnetar node %d MAGG GroupKey disagrees with node 0", i)
		}
	}
	gkBytes, err := hex.DecodeString(pubHexes[0])
	if err != nil {
		t.Fatalf("decode MAGG GroupKey: %v", err)
	}
	if len(gkBytes) < 4 || string(gkBytes[:4]) != "MAGG" {
		t.Fatalf("expected MAGG wire magic, got %q", string(gkBytes[:min(4, len(gkBytes))]))
	}

	for i := 0; i < 3; i++ {
		if _, err := GetKeyShareWithFallback(cluster.kvStores[i], orgID, MagnetarShareKey(walletID)); err != nil {
			t.Fatalf("node %d ZapDB missing Magnetar key: %v", i, err)
		}
	}

	// Quorum-gated sign with subset {1, 2}.
	msg := []byte("fips-205-magnetar-slhdsa-bridge-attestation")
	signStart := time.Now()
	subset := []string{cluster.nodeIDs[1], cluster.nodeIDs[2]}
	signSessions := make([]PQSignSession, 2)
	for idx, nodeIdx := range []int{1, 2} {
		sess, err := cluster.nodes[nodeIdx].CreateMagnetarSignSession("magnetar-sign-01", walletID, msg, subset, cluster.queues[nodeIdx], orgID)
		if err != nil {
			t.Fatalf("CreateMagnetarSignSession[%d]: %v", nodeIdx, err)
		}
		signSessions[idx] = sess
	}
	sigHexes := runSessions(t, signSessions, 120*time.Second)
	signDur := time.Since(signStart)

	sigBytes, err := hex.DecodeString(sigHexes[0])
	if err != nil {
		t.Fatalf("decode MAGS signature: %v", err)
	}
	if len(sigBytes) < 4 || string(sigBytes[:4]) != "MAGS" {
		t.Fatalf("expected MAGS wire magic, got %q", string(sigBytes[:min(4, len(sigBytes))]))
	}

	verifyStart := time.Now()
	if !VerifyMagnetarSignature(gkBytes, msg, sigBytes) {
		t.Fatal("Magnetar VerifyBytes rejected valid signature")
	}
	verifyDur := time.Since(verifyStart)

	// Tampered-signature & wrong-message rejection.
	if VerifyMagnetarSignature(gkBytes, []byte("wrong-message"), sigBytes) {
		t.Fatal("Magnetar VerifyBytes accepted wrong message")
	}
	tampered := append([]byte(nil), sigBytes...)
	tampered[len(tampered)-1] ^= 0xFF
	if VerifyMagnetarSignature(gkBytes, msg, tampered) {
		t.Fatal("Magnetar VerifyBytes accepted tampered signature")
	}

	t.Logf("Magnetar SLH-DSA 2-of-3 (MAGG=%dB MAGS=%dB): Keygen=%v Sign=%v Verify=%v PQAddr=%s",
		len(gkBytes), len(sigBytes), kgDur, signDur, verifyDur, PQAddress("magnetar", gkBytes))
}
