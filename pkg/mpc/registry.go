package mpc

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/consul/api"
	"github.com/samber/lo"

	"lux.network/mpc/pkg/infra"
	"lux.network/mpc/pkg/logger"
)

const (
	ReadinessCheckPeriod = 1 * time.Second
)

type PeerRegistry interface {
	Ready() error
	// ArePeersReady returns true only when ALL expected peers are ready.
	// Required for keygen (fresh wallets need every peer's contribution).
	ArePeersReady() bool
	// HasSigningQuorum returns true when ready peers (including self) are
	// sufficient to form a t-of-n signing quorum.
	//
	// `threshold` uses the operator-facing "signers required" semantics
	// (matches LiquidMPC CRD `threshold` field and mpcd --threshold CLI
	// flag). For a 2-of-3 ensemble threshold=2; for 3-of-5 threshold=3.
	// Quorum holds when readyCount >= threshold.
	//
	// NOTE: the CGGMP21 signing APIs still compare against keyInfo.Threshold+1
	// internally — that's the polynomial degree, off by one from the
	// operator threshold by protocol library convention. See
	// pkg/transport/registry.go for the full rationale.
	HasSigningQuorum(threshold int) bool
	WatchPeersReady()
	// Resign is called by the node when it is going to shutdown
	Resign() error
	GetReadyPeersCount() int64
	GetReadyPeersIncludeSelf() []string // get ready peers include self
	GetTotalPeersCount() int64
}

type registry struct {
	nodeID      string
	peerNodeIDs []string
	readyMap    map[string]bool
	readyCount  int64
	mu          sync.RWMutex
	ready       bool // ready is true when all peers are ready

	consulKV infra.ConsulKV
}

func NewRegistry(
	nodeID string,
	peerNodeIDs []string,
	consulKV infra.ConsulKV,
) *registry {
	return &registry{
		consulKV:    consulKV,
		nodeID:      nodeID,
		peerNodeIDs: getPeerIDsExceptSelf(nodeID, peerNodeIDs),
		readyMap:    make(map[string]bool),
		readyCount:  1, // self
	}
}

func getPeerIDsExceptSelf(nodeID string, peerNodeIDs []string) []string {
	peerIDs := make([]string, 0, len(peerNodeIDs))
	for _, peerID := range peerNodeIDs {
		if peerID != nodeID {
			peerIDs = append(peerIDs, peerID)
		}
	}
	return peerIDs
}

func (r *registry) readyKey(nodeID string) string {
	return fmt.Sprintf("ready/%s", nodeID)
}

func (r *registry) registerReadyPairs(peerIDs []string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, peerID := range peerIDs {
		ready, exist := r.readyMap[peerID]
		if !exist {
			atomic.AddInt64(&r.readyCount, 1)
			logger.Info("Register", "peerID", peerID)
		} else if !ready {
			atomic.AddInt64(&r.readyCount, 1)
			logger.Info("Reconnecting...", "peerID", peerID)
		}

		r.readyMap[peerID] = true
	}

	if len(peerIDs) == len(r.peerNodeIDs) && !r.ready {
		r.ready = true
		logger.Info("ALL PEERS ARE READY! Starting to accept MPC requests")
	}
}

// Ready is called by the node when it complete generate preparams and starting to accept
// incoming requests
func (r *registry) Ready() error {
	k := r.readyKey(r.nodeID)

	kv := &api.KVPair{
		Key:   k,
		Value: []byte("true"),
	}

	_, err := r.consulKV.Put(kv, nil)
	if err != nil {
		return fmt.Errorf("Put ready key failed: %w", err)
	}

	return nil
}

func (r *registry) WatchPeersReady() {
	ticker := time.NewTicker(ReadinessCheckPeriod)
	go r.logReadyStatus()
	// first tick is executed immediately
	for ; true; <-ticker.C {
		pairs, _, err := r.consulKV.List("ready/", nil)
		if err != nil {
			logger.Error("List ready keys failed", err)
			continue
		}

		newReadyPeerIDs := r.getReadyPeersFromKVStore(pairs)
		if len(newReadyPeerIDs) != len(r.peerNodeIDs) {
			r.mu.Lock()
			r.ready = false

			var readyPeerIDs []string
			for peerID, isReady := range r.readyMap {
				if isReady {
					readyPeerIDs = append(readyPeerIDs, peerID)
				}
			}

			disconnecteds, _ := lo.Difference(readyPeerIDs, newReadyPeerIDs)
			if len(disconnecteds) > 0 {
				for _, peerID := range disconnecteds {
					logger.Warn("Peer disconnected!", "peerID", peerID)
					r.readyMap[peerID] = false
					atomic.AddInt64(&r.readyCount, -1)
				}
			}
			r.mu.Unlock()
		}
		r.registerReadyPairs(newReadyPeerIDs)
	}
}

func (r *registry) logReadyStatus() {
	for {
		time.Sleep(5 * time.Second)
		if !r.ArePeersReady() {
			logger.Info("Peers are not ready yet", "ready", r.GetReadyPeersCount(), "expected", len(r.peerNodeIDs)+1)
		}
	}
}

func (r *registry) GetReadyPeersCount() int64 {
	return atomic.LoadInt64(&r.readyCount)
}

func (r *registry) GetReadyPeersIncludeSelf() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var peerIDs []string
	for peerID, isReady := range r.readyMap {
		if isReady {
			peerIDs = append(peerIDs, peerID)
		}
	}

	peerIDs = append(peerIDs, r.nodeID) // append self
	return peerIDs
}

func (r *registry) getReadyPeersFromKVStore(kvPairs api.KVPairs) []string {
	var peers []string
	for _, k := range kvPairs {
		var peerNodeID string
		_, err := fmt.Sscanf(k.Key, "ready/%s", &peerNodeID)
		if err != nil {
			logger.Error("Parse ready key failed", err)
		}
		if peerNodeID == r.nodeID {
			continue
		}

		peers = append(peers, peerNodeID)
	}

	return peers
}

func (r *registry) ArePeersReady() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.ready
}

// HasSigningQuorum: see PeerRegistry interface comment and pkg/transport
// for full semantics. Consul-backed registry behaves identically to the
// consensus-backed one for this check.
func (r *registry) HasSigningQuorum(threshold int) bool {
	if threshold <= 0 {
		return atomic.LoadInt64(&r.readyCount) >= 1
	}
	return atomic.LoadInt64(&r.readyCount) >= int64(threshold)
}

func (r *registry) GetTotalPeersCount() int64 {
	var self int64 = 1
	return int64(len(r.peerNodeIDs)) + self
}

func (r *registry) Resign() error {
	k := r.readyKey(r.nodeID)

	_, err := r.consulKV.Delete(k, nil)
	if err != nil {
		return fmt.Errorf("Delete ready key failed: %w", err)
	}

	return nil
}
