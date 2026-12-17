package eventconsumer

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/luxfi/mpc/pkg/logger"
	"github.com/luxfi/mpc/pkg/messaging"
)

const (
	// keygenReadyBarrierTimeout bounds how long a node waits for all keygen
	// participants to announce subscription readiness before emitting Round 1.
	// When all peers run this code, the barrier resolves in tens of milliseconds.
	// During mixed-version rollouts against peers that do not announce readiness,
	// it falls back cleanly after this duration.
	keygenReadyBarrierTimeout = 3 * time.Second
	keygenReadyAnnouncePeriod = 50 * time.Millisecond
)

// ResolveKeygenCurves maps the optional curve / curves request fields into
// which keygen legs should execute.
//
// When neither curve nor curves is specified, both secp256k1 and ed25519 run
// (preserving legacy default behavior). When one or more curves are explicitly
// requested, only those legs run.
func ResolveKeygenCurves(curve string, curves []string) (wantSecp256k1, wantEd25519 bool, err error) {
	var raw []string
	if c := strings.TrimSpace(curve); c != "" {
		raw = append(raw, c)
	}
	for _, c := range curves {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			raw = append(raw, trimmed)
		}
	}
	if len(raw) == 0 {
		return true, true, nil
	}

	for _, c := range raw {
		switch strings.ToLower(c) {
		case "secp256k1", "ecdsa", "cggmp21":
			wantSecp256k1 = true
		case "ed25519", "eddsa", "frost":
			wantEd25519 = true
		case "all", "both":
			wantSecp256k1 = true
			wantEd25519 = true
		default:
			return false, false, fmt.Errorf("unsupported keygen curve %q", c)
		}
	}
	return wantSecp256k1, wantEd25519, nil
}

// readyBarrier coordinates peer readiness before Round 1 broadcast so fast
// peers wait until slower peers have subscribed and initialized their handler.
type readyBarrier struct {
	pubsub   messaging.PubSub
	topic    string
	selfID   string
	expected int

	mu    sync.Mutex
	seen  map[string]struct{}
	allCh chan struct{}
	once  sync.Once
	sub   messaging.Subscription
}

func startReadyBarrier(pubsub messaging.PubSub, leg, walletID, selfID string, expected int) *readyBarrier {
	b := &readyBarrier{
		pubsub:   pubsub,
		topic:    fmt.Sprintf("keygen:ready:%s:%s", leg, walletID),
		selfID:   selfID,
		expected: expected,
		seen:     make(map[string]struct{}),
		allCh:    make(chan struct{}),
	}
	if pubsub == nil || expected <= 1 {
		b.once.Do(func() { close(b.allCh) })
		return b
	}

	b.record(selfID)

	sub, err := pubsub.Subscribe(b.topic, func(m *nats.Msg) {
		id := strings.TrimSpace(string(m.Data))
		if id != "" {
			b.record(id)
		}
	})
	if err != nil {
		logger.Warn("Failed to subscribe to keygen ready barrier topic", "topic", b.topic, "error", err.Error())
		return b
	}
	b.sub = sub
	return b
}

func (b *readyBarrier) record(id string) {
	b.mu.Lock()
	b.seen[id] = struct{}{}
	ready := len(b.seen) >= b.expected
	b.mu.Unlock()
	if ready {
		b.once.Do(func() { close(b.allCh) })
	}
}

// Wait announces this node's readiness periodically until all expected peers
// have announced readiness, the barrier timeout elapses, or ctx is canceled.
func (b *readyBarrier) Wait(ctx context.Context, timeout time.Duration) {
	if b == nil || b.pubsub == nil || b.expected <= 1 {
		return
	}
	if timeout <= 0 {
		timeout = keygenReadyBarrierTimeout
	}

	payload := []byte(b.selfID)
	_ = b.pubsub.Publish(b.topic, payload)

	select {
	case <-b.allCh:
		return
	default:
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(keygenReadyAnnouncePeriod)
	defer ticker.Stop()

	for {
		select {
		case <-b.allCh:
			// Final broadcast so a peer that just crossed the threshold also sees us.
			_ = b.pubsub.Publish(b.topic, payload)
			return
		case <-ticker.C:
			_ = b.pubsub.Publish(b.topic, payload)
		case <-timer.C:
			b.mu.Lock()
			seenCount := len(b.seen)
			b.mu.Unlock()
			logger.Warn("Keygen ready barrier timed out; proceeding",
				"topic", b.topic,
				"seen", seenCount,
				"expected", b.expected,
			)
			return
		case <-ctx.Done():
			return
		}
	}
}

func (b *readyBarrier) Close() {
	if b != nil && b.sub != nil {
		_ = b.sub.Unsubscribe()
		b.sub = nil
	}
}
