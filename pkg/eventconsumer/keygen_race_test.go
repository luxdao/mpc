package eventconsumer

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/stretchr/testify/require"

	"github.com/luxfi/mpc/pkg/event"
	"github.com/luxfi/mpc/pkg/keyinfo"
	"github.com/luxfi/mpc/pkg/messaging"
	"github.com/luxfi/mpc/pkg/mpc"
	"github.com/luxfi/mpc/pkg/types"
)

func TestResolveKeygenCurves(t *testing.T) {
	cases := []struct {
		name      string
		curve     string
		curves    []string
		wantSecp  bool
		wantEd    bool
		wantError bool
	}{
		{name: "default_dual", wantSecp: true, wantEd: true},
		{name: "secp256k1_only", curve: "secp256k1", wantSecp: true, wantEd: false},
		{name: "ecdsa_alias", curve: "ECDSA", wantSecp: true, wantEd: false},
		{name: "ed25519_only", curve: "ed25519", wantSecp: false, wantEd: true},
		{name: "frost_alias", curve: "frost", wantSecp: false, wantEd: true},
		{name: "curves_list_secp", curves: []string{"secp256k1"}, wantSecp: true, wantEd: false},
		{name: "curves_list_both", curves: []string{"secp256k1", "ed25519"}, wantSecp: true, wantEd: true},
		{name: "all_keyword", curve: "all", wantSecp: true, wantEd: true},
		{name: "unsupported", curve: "p256", wantError: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secp, ed, err := ResolveKeygenCurves(tc.curve, tc.curves)
			if tc.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantSecp, secp)
			require.Equal(t, tc.wantEd, ed)
		})
	}
}

// --- In-memory test doubles for 3-node pubsub keygen regression tests ---

type memPubSub struct {
	mu   sync.RWMutex
	subs map[string]map[int]func(*nats.Msg)
	next int
}

func newMemPubSub() *memPubSub {
	return &memPubSub{subs: make(map[string]map[int]func(*nats.Msg))}
}

func (m *memPubSub) Publish(topic string, data []byte) error {
	m.mu.RLock()
	handlers := make([]func(*nats.Msg), 0, len(m.subs[topic]))
	for _, h := range m.subs[topic] {
		handlers = append(handlers, h)
	}
	m.mu.RUnlock()

	cp := append([]byte(nil), data...)
	for _, h := range handlers {
		msg := &nats.Msg{Subject: topic, Data: cp}
		go h(msg)
	}
	return nil
}

func (m *memPubSub) PublishWithReply(topic, reply string, data []byte, headers map[string]string) error {
	return m.Publish(topic, data)
}

type memSub struct {
	unsub func()
}

func (s *memSub) Unsubscribe() error {
	s.unsub()
	return nil
}

func (m *memPubSub) Subscribe(topic string, handler func(*nats.Msg)) (messaging.Subscription, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	id := m.next
	if m.subs[topic] == nil {
		m.subs[topic] = make(map[int]func(*nats.Msg))
	}
	m.subs[topic][id] = handler
	return &memSub{unsub: func() {
		m.mu.Lock()
		delete(m.subs[topic], id)
		m.mu.Unlock()
	}}, nil
}

type memKV struct {
	mu   sync.RWMutex
	data map[string][]byte
}

func newMemKV() *memKV { return &memKV{data: make(map[string][]byte)} }
func (k *memKV) Put(key string, val []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.data[key] = append([]byte(nil), val...)
	return nil
}
func (k *memKV) Get(key string) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.data[key], nil
}
func (k *memKV) Delete(key string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.data, key)
	return nil
}
func (k *memKV) Close() error  { return nil }
func (k *memKV) Backup() error { return nil }

type memKeyInfo struct {
	mu   sync.RWMutex
	data map[string]*keyinfo.KeyInfo
}

func newMemKeyInfo() *memKeyInfo { return &memKeyInfo{data: make(map[string]*keyinfo.KeyInfo)} }
func (s *memKeyInfo) Get(walletID string) (*keyinfo.KeyInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	info, ok := s.data[walletID]
	if !ok {
		return nil, fmt.Errorf("not found")
	}
	return info, nil
}
func (s *memKeyInfo) Save(walletID string, info *keyinfo.KeyInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[walletID] = info
	return nil
}

type memPeerRegistry struct {
	all []string
}

func (r *memPeerRegistry) Ready() error                      { return nil }
func (r *memPeerRegistry) ArePeersReady() bool               { return true }
func (r *memPeerRegistry) HasSigningQuorum(threshold int) bool { return len(r.all) >= threshold }
func (r *memPeerRegistry) WatchPeersReady()                  {}
func (r *memPeerRegistry) Resign() error                     { return nil }
func (r *memPeerRegistry) GetReadyPeersCount() int64         { return int64(len(r.all)) }
func (r *memPeerRegistry) GetReadyPeersIncludeSelf() []string { return r.all }
func (r *memPeerRegistry) GetTotalPeersCount() int64         { return int64(len(r.all)) }

type noopIdentityStore struct{}

func (noopIdentityStore) GetPublicKey(string) ([]byte, error)       { return nil, nil }
func (noopIdentityStore) VerifyInitiatorMessage(types.InitiatorMessage) error { return nil }
func (noopIdentityStore) SignWireMessage(*types.Message)            {}
func (noopIdentityStore) VerifyWireMessage(*types.Message) error    { return nil }

type captureQueue struct {
	mu     sync.Mutex
	events []*event.KeygenResultEvent
	ch     chan *event.KeygenResultEvent
}

func newCaptureQueue() *captureQueue {
	return &captureQueue{ch: make(chan *event.KeygenResultEvent, 10)}
}

func (q *captureQueue) Enqueue(_ string, message []byte, _ *messaging.EnqueueOptions) error {
	var ev event.KeygenResultEvent
	if err := json.Unmarshal(message, &ev); err != nil {
		return err
	}
	q.mu.Lock()
	q.events = append(q.events, &ev)
	q.mu.Unlock()
	select {
	case q.ch <- &ev:
	default:
	}
	return nil
}
func (q *captureQueue) Dequeue(string, func([]byte) error) error { return nil }
func (q *captureQueue) Close()                                   {}

// TestReadyBarrierWaitsForStaggeredPeer verifies fast peers wait for a slow
// peer instead of broadcasting Round 1 before it subscribes.
func TestReadyBarrierWaitsForStaggeredPeer(t *testing.T) {
	ps := newMemPubSub()
	peers := []string{"mpc-node-0", "mpc-node-1", "mpc-node-2"}
	barriers := make([]*readyBarrier, len(peers))
	for i, id := range peers {
		barriers[i] = startReadyBarrier(ps, "ed25519", "w-barrier", id, len(peers))
		defer barriers[i].Close()
	}

	var wg sync.WaitGroup
	doneAt := make([]time.Time, len(peers))
	start := time.Now()

	for i := range peers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx == 0 {
				time.Sleep(250 * time.Millisecond)
			}
			barriers[idx].Wait(context.Background(), 2*time.Second)
			doneAt[idx] = time.Now()
		}(i)
	}
	wg.Wait()

	for i, ts := range doneAt {
		elapsed := ts.Sub(start)
		require.GreaterOrEqual(t, elapsed, 220*time.Millisecond, "peer %d exited barrier before slow peer arrived", i)
		require.Less(t, elapsed, 1500*time.Millisecond, "peer %d timed out instead of resolving on peer-0 ready", i)
	}
}

// TestFrostEd25519KeygenSurvivesSlowPeerStartup is the regression test for the
// production FROST Ed25519 keygen race on van/evo/dgx: node-0 lags behind
// node-1 and node-2 by 700ms (exceeding the old 500ms blind sleep) yet still
// completes Ed25519-only keygen cleanly without dropping Round 1/2 messages,
// skipping CGGMP21, and saving keyinfo so the wallet is signable.
func TestFrostEd25519KeygenSurvivesSlowPeerStartup(t *testing.T) {
	ps := newMemPubSub()
	peerIDs := []string{"mpc-node-0", "mpc-node-1", "mpc-node-2"}
	reg := &memPeerRegistry{all: peerIDs}

	type testNode struct {
		ec      *eventConsumer
		kv      *memKV
		keyInfo *memKeyInfo
		queue   *captureQueue
	}

	nodes := make([]*testNode, len(peerIDs))
	for i, id := range peerIDs {
		others := make([]string, 0, len(peerIDs)-1)
		for _, p := range peerIDs {
			if p != id {
				others = append(others, p)
			}
		}
		kv := newMemKV()
		ki := newMemKeyInfo()
		q := newCaptureQueue()
		node := mpc.NewNode(id, others, ps, kv, ki, reg, noopIdentityStore{})
		ec := &eventConsumer{
			node:               node,
			pubsub:             ps,
			mpcThreshold:       1, // polynomial degree 1 => 2-of-3
			genKeyResultQueue:  q,
			identityStore:      noopIdentityStore{},
			keyinfoStore:       ki,
			activeSessions:     make(map[string]time.Time),
			maxConcurrentKeygen: 2,
		}
		nodes[i] = &testNode{ec: ec, kv: kv, keyInfo: ki, queue: q}
	}

	walletID := "wallet-frost-race-regression"
	msgBytes, err := json.Marshal(types.GenerateKeyMessage{
		OrgID:    "bridge",
		WalletID: walletID,
		Curve:    "ed25519",
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	start := time.Now()
	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, tn *testNode) {
			defer wg.Done()
			if idx == 0 {
				// Simulate van under CPU load arriving >500ms after peers.
				time.Sleep(700 * time.Millisecond)
			}
			tn.ec.handleKeyGenEvent(&nats.Msg{Subject: MPCGenerateEvent, Data: msgBytes})
		}(i, n)
	}
	wg.Wait()
	elapsed := time.Since(start)
	require.Less(t, elapsed, 10*time.Second, "FROST Ed25519 keygen took too long: %v", elapsed)

	var firstPub []byte
	for i, n := range nodes {
		select {
		case ev := <-n.queue.ch:
			require.Equal(t, event.ResultTypeSuccess, ev.ResultType, "node %d error: %s", i, ev.ErrorReason)
			require.Empty(t, ev.ECDSAPubKey, "node %d should have skipped CGGMP21 when curve=ed25519", i)
			require.Len(t, ev.EDDSAPubKey, 32, "node %d must produce 32-byte Ed25519 pubkey", i)
			if firstPub == nil {
				firstPub = ev.EDDSAPubKey
			} else {
				require.Equal(t, firstPub, ev.EDDSAPubKey, "node %d pubkey mismatch", i)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("node %d did not publish keygen result", i)
		}

		// Verify keyinfo was saved even though CGGMP21 was skipped.
		ki, err := n.keyInfo.Get(walletID)
		require.NoError(t, err, "node %d missing keyinfo for Ed25519-only wallet", i)
		require.Equal(t, 1, ki.Threshold)
		require.Len(t, ki.ParticipantPeerIDs, 3)

		// Verify Ed25519 share exists and CGGMP21 share was NOT written.
		edShare, _ := n.kv.Get(mpc.OrgScopedKey("bridge", mpc.Ed25519ShareKey(walletID)))
		require.NotEmpty(t, edShare, "node %d missing Ed25519 share", i)
		secpShare, _ := n.kv.Get(mpc.OrgScopedKey("bridge", walletID))
		require.Empty(t, secpShare, "node %d should not have written CGGMP21 share", i)
	}
}
