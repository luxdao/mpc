// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

// Package mpc — Pulsar-65 (LP-4015 threshold FIPS 204 ML-DSA-65) and Magnetar
// (FIPS 205 SLH-DSA SHAKE-192s) post-quantum keygen and signing sessions with
// ZapDB persistence and commit-reveal P2P coordination.
package mpc

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/fxamacker/cbor/v2"
	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
	"golang.org/x/crypto/sha3"

	magnetar "lux.network/magnetar/ref/go/pkg/magnetar"
	pulsar "lux.network/pulsar/pkg/pulsar"
	"lux.network/threshold/pkg/party"

	"lux.network/mpc/pkg/encoding"
	"lux.network/mpc/pkg/event"
	"lux.network/mpc/pkg/identity"
	"lux.network/mpc/pkg/keyinfo"
	"lux.network/mpc/pkg/kvstore"
	"lux.network/mpc/pkg/messaging"
	"lux.network/mpc/pkg/types"
	"lux.network/mpc/pkg/utils"
)

const (
	pulsarShareFormatVer       = 1
	magnetarShareFormatVer     = 1
	pulsarHyperballMaxRounds   = 64
	pulsarCommitDomainTag      = "LUX/MPC/PULSAR/COMMIT/v1"
	magnetarCommitDomainTag    = "LUX/MPC/MAGNETAR/COMMIT/v1"
	magnetarSeedDomainTag      = "LUX/MPC/MAGNETAR/KEYSEED/v1"
	pqAddrDomainTag            = "LUX/MPC/PQ/ADDR/v1"
)

// PulsarShareKey returns the ZapDB kvstore key for a wallet's Pulsar-65 key material.
func PulsarShareKey(walletID string) string {
	return fmt.Sprintf("pulsar:%s", walletID)
}

// MagnetarShareKey returns the ZapDB kvstore key for a wallet's Magnetar SLH-DSA key material.
func MagnetarShareKey(walletID string) string {
	return fmt.Sprintf("magnetar:%s", walletID)
}

// PQAddress derives a deterministic 20-byte 0x-prefixed custody address from
// any canonical PQ public key blob (CORG, PULG, or MAGG).
func PQAddress(scheme string, pubKeyBytes []byte) string {
	if len(pubKeyBytes) == 0 {
		return ""
	}
	if scheme == "corona" {
		return CoronaPQAddress(pubKeyBytes)
	}
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(pqAddrDomainTag))
	h.Write([]byte(scheme))
	h.Write([]byte{0})
	h.Write(pubKeyBytes)
	sum := h.Sum(nil)
	return "0x" + hex.EncodeToString(sum[12:])
}

// VerifyPulsarSignature verifies a canonical PULS signature against a canonical
// PULG Pulsar-65 (FIPS 204 ML-DSA-65) group public key.
func VerifyPulsarSignature(pubKeyBytes, message, sigBytes []byte) bool {
	if len(pubKeyBytes) == 0 || len(sigBytes) == 0 {
		return false
	}
	return pulsar.VerifyBytes(pubKeyBytes, message, sigBytes)
}

// VerifyMagnetarSignature verifies a canonical MAGS signature against a
// canonical MAGG Magnetar (FIPS 205 SLH-DSA) public key.
func VerifyMagnetarSignature(pubKeyBytes, message, sigBytes []byte) bool {
	if len(pubKeyBytes) == 0 || len(sigBytes) == 0 {
		return false
	}
	return magnetar.VerifyBytes(pubKeyBytes, message, sigBytes)
}

// PQKeygenSession is the common session interface for Pulsar and Magnetar DKG.
type PQKeygenSession interface {
	Session
	GetPublicKey() []byte
}

// PQSignSession is the common session interface for Pulsar and Magnetar signing.
type PQSignSession interface {
	Session
	GetSignature() []byte
}

var (
	_ PQKeygenSession = (*pulsarKeygenSession)(nil)
	_ PQSignSession   = (*pulsarSigningSession)(nil)
	_ PQKeygenSession = (*magnetarKeygenSession)(nil)
	_ PQSignSession   = (*magnetarSigningSession)(nil)
)

// ============================================================================
// ZapDB Persistence Types
// ============================================================================

// PulsarStoredShare persists a Pulsar-65 Mithril RSS threshold key in ZapDB.
type PulsarStoredShare struct {
	Version       uint16   `cbor:"v"`
	WalletID      string   `cbor:"wallet_id"`
	Mode          uint8    `cbor:"mode"`
	Threshold     int      `cbor:"threshold"` // t (required signers, >= 2)
	Total         int      `cbor:"total"`     // n
	Index         int      `cbor:"index"`
	PartyIDs      []string `cbor:"party_ids"`
	GroupKeyBytes []byte   `cbor:"group_key"`   // canonical PULG wire bytes
	PartySeeds    [][]byte `cbor:"party_seeds"` // n x 32-byte committed party seeds
}

func (s *PulsarStoredShare) Zeroize() {
	if s == nil {
		return
	}
	for _, seed := range s.PartySeeds {
		for i := range seed {
			seed[i] = 0
		}
	}
}

// MagnetarStoredKey persists a Magnetar FIPS 205 SLH-DSA keypair in ZapDB.
type MagnetarStoredKey struct {
	Version       uint16   `cbor:"v"`
	WalletID      string   `cbor:"wallet_id"`
	Mode          uint8    `cbor:"mode"`
	Threshold     int      `cbor:"threshold"`
	Total         int      `cbor:"total"`
	Index         int      `cbor:"index"`
	PartyIDs      []string `cbor:"party_ids"`
	GroupKeyBytes []byte   `cbor:"group_key"` // canonical MAGG wire bytes
	PrivBytes     []byte   `cbor:"priv_bytes"`
	PrivSeed      []byte   `cbor:"priv_seed"`
	PubBytes      []byte   `cbor:"pub_bytes"`
}

func (k *MagnetarStoredKey) Zeroize() {
	if k == nil {
		return
	}
	for i := range k.PrivBytes {
		k.PrivBytes[i] = 0
	}
	for i := range k.PrivSeed {
		k.PrivSeed[i] = 0
	}
}

// ============================================================================
// Shared Commit-Reveal & Quorum Wire Envelopes
// ============================================================================

type pqCommitRevealWire struct {
	Phase      uint8  `cbor:"p"` // 1=commit, 2=reveal
	PartyIndex int    `cbor:"i"`
	Payload    []byte `cbor:"d"` // 32-byte commit digest or 32-byte seed
}

type pqQuorumSignWire struct {
	Phase      uint8  `cbor:"p"` // 1=ready/ack, 2=signature broadcast
	PartyIndex int    `cbor:"i"`
	MsgDigest  []byte `cbor:"h"` // SHA3-256(message)
	Signature  []byte `cbor:"s,omitempty"`
}

func pqCommitDigest(domainTag, walletID string, partyIndex int, seed []byte) []byte {
	h := sha3.New256()
	h.Write([]byte(domainTag))
	h.Write([]byte{0})
	h.Write([]byte(walletID))
	h.Write([]byte{byte(partyIndex >> 24), byte(partyIndex >> 16), byte(partyIndex >> 8), byte(partyIndex)})
	h.Write(seed)
	return h.Sum(nil)
}

// ============================================================================
// Pulsar-65 Keygen Session (Dealerless Mithril RSS, FIPS 204 ML-DSA-65)
// ============================================================================

type pulsarKeygenSession struct {
	session

	ordered  []party.ID
	byNode   map[string]int
	position int
	total    int
	mySeed   []byte

	mu         sync.Mutex
	commits    map[int][]byte
	reveals    map[int][]byte
	revealSent bool
	pubKey     []byte
	done       bool
}

func newPulsarKeygenSession(
	walletID string,
	pubSub messaging.PubSub,
	selfPartyID party.ID,
	partyIDs []party.ID,
	threshold int, // required signers (t >= 2, t <= n)
	kv kvstore.KVStore,
	keyinfoStore keyinfo.Store,
	resultQueue messaging.MessageQueue,
	identityStore identity.Store,
	orgID string,
) (*pulsarKeygenSession, error) {
	ordered, positions := coronaPositions(partyIDs)
	pos, ok := positions[selfPartyID]
	if !ok {
		return nil, fmt.Errorf("mpc/pulsar: node %s not in committee for %s", selfPartyID, walletID)
	}
	total := len(ordered)
	if total < 2 || threshold < 2 || threshold > total {
		return nil, fmt.Errorf("mpc/pulsar: invalid Mithril committee shape t=%d n=%d (require 2 <= t <= n)", threshold, total)
	}

	return &pulsarKeygenSession{
		session: session{
			walletID:           walletID,
			orgID:              orgID,
			pubSub:             pubSub,
			selfPartyID:        selfPartyID,
			partyIDs:           ordered,
			subscriberList:     []messaging.Subscription{},
			rounds:             2,
			outCh:              make(chan msg, 8),
			errCh:              make(chan error, 10),
			finishCh:           make(chan bool, 1),
			externalFinishChan: make(chan string, 1),
			threshold:          threshold,
			kvstore:            kv,
			keyinfoStore:       keyinfoStore,
			resultQueue:        resultQueue,
			logger:             zerolog.New(utils.ZerologConsoleWriter()).With().Timestamp().Logger(),
			processing:         newDedupMap(),
			topicComposer: &TopicComposer{
				ComposeBroadcastTopic: func() string {
					return fmt.Sprintf("keygen:broadcast:pulsar:%s", walletID)
				},
				ComposeDirectTopic: func(nodeID string) string {
					return fmt.Sprintf("keygen:direct:pulsar:%s:%s", nodeID, walletID)
				},
			},
			identityStore: identityStore,
		},
		ordered:  ordered,
		byNode:   coronaPositionsByNode(ordered),
		position: pos,
		total:    total,
		commits:  make(map[int][]byte, total),
		reveals:  make(map[int][]byte, total),
	}, nil
}

func (s *pulsarKeygenSession) ListenToIncomingMessageAsync() {
	topic := s.topicComposer.ComposeBroadcastTopic()
	sub, err := s.pubSub.Subscribe(topic, func(m *nats.Msg) {
		s.onInbound(m.Data)
	})
	if err != nil {
		s.fail(fmt.Errorf("pulsar/keygen: subscribe: %w", err))
		return
	}
	s.subscriberList = append(s.subscriberList, sub)
}

func (s *pulsarKeygenSession) Init() {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		s.fail(fmt.Errorf("pulsar/keygen: seed entropy: %w", err))
		return
	}
	commit := pqCommitDigest(pulsarCommitDomainTag, s.walletID, s.position, seed)

	s.mu.Lock()
	s.mySeed = seed
	s.commits[s.position] = commit
	s.reveals[s.position] = seed
	s.mu.Unlock()

	data, err := cbor.Marshal(pqCommitRevealWire{Phase: 1, PartyIndex: s.position, Payload: commit})
	if err != nil {
		s.fail(err)
		return
	}
	s.outCh <- msg{FromPartyID: s.selfPartyID, IsBroadcast: true, Data: data}
	s.tryAdvance()
}

func (s *pulsarKeygenSession) ProcessOutboundMessage() {
	for {
		select {
		case m := <-s.outCh:
			s.sendMsg(&types.Message{SessionID: s.walletID, SenderID: string(m.FromPartyID), IsBroadcast: true, Body: m.Data})
		case <-s.finishCh:
			s.cleanup()
			return
		}
	}
}

func (s *pulsarKeygenSession) WaitForFinish() string { return <-s.externalFinishChan }
func (s *pulsarKeygenSession) ErrChan() <-chan error { return s.errCh }
func (s *pulsarKeygenSession) GetPublicKey() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.pubKey...)
}

func (s *pulsarKeygenSession) onInbound(raw []byte) {
	var wire types.Message
	if err := encoding.JsonBytesToStruct(raw, &wire); err != nil {
		return
	}
	if s.identityStore != nil {
		if err := s.identityStore.VerifyWireMessage(&wire); err != nil {
			return
		}
	}
	senderNode := wire.SenderNodeID
	if senderNode == "" {
		senderNode = extractNodeID(wire.SenderID)
	}
	if senderNode == extractNodeID(string(s.selfPartyID)) {
		return
	}
	senderIdx, ok := s.byNode[senderNode]
	if !ok {
		return
	}
	var env pqCommitRevealWire
	if err := cbor.Unmarshal(wire.Body, &env); err != nil || env.PartyIndex != senderIdx || len(env.Payload) != 32 {
		return
	}

	s.mu.Lock()
	if !s.done {
		if env.Phase == 1 {
			s.commits[senderIdx] = env.Payload
		} else if env.Phase == 2 {
			s.reveals[senderIdx] = env.Payload
		}
	}
	s.mu.Unlock()
	s.tryAdvance()
}

func (s *pulsarKeygenSession) tryAdvance() {
	s.mu.Lock()
	if s.done {
		s.mu.Unlock()
		return
	}
	sendReveal := !s.revealSent && len(s.commits) == s.total && len(s.mySeed) == 32
	var mySeed []byte
	if sendReveal {
		s.revealSent = true
		mySeed = append([]byte(nil), s.mySeed...)
	}
	s.mu.Unlock()

	if sendReveal {
		data, err := cbor.Marshal(pqCommitRevealWire{Phase: 2, PartyIndex: s.position, Payload: mySeed})
		if err != nil {
			s.fail(err)
			return
		}
		s.outCh <- msg{FromPartyID: s.selfPartyID, IsBroadcast: true, Data: data}
	}

	s.mu.Lock()
	if s.done || !s.revealSent || len(s.reveals) < s.total || len(s.commits) < s.total {
		s.mu.Unlock()
		return
	}
	s.done = true
	commitsCopy := make(map[int][]byte, s.total)
	revealsCopy := make(map[int][]byte, s.total)
	for i := 0; i < s.total; i++ {
		commitsCopy[i] = s.commits[i]
		revealsCopy[i] = s.reveals[i]
	}
	s.mu.Unlock()

	release := acquireCoronaWorker()
	defer release()

	partySeeds := make([][]byte, s.total)
	for i := 0; i < s.total; i++ {
		want := pqCommitDigest(pulsarCommitDomainTag, s.walletID, i, revealsCopy[i])
		if subtle.ConstantTimeCompare(commitsCopy[i], want) != 1 {
			s.fail(fmt.Errorf("pulsar/keygen: commit mismatch from party %d", i))
			return
		}
		partySeeds[i] = append([]byte(nil), revealsCopy[i]...)
	}

	mk, err := pulsar.MithrilRSSKeygen(pulsar.ModeP65, s.threshold, s.total, partySeeds)
	if err != nil {
		s.fail(fmt.Errorf("pulsar/keygen: MithrilRSSKeygen(t=%d,n=%d): %w", s.threshold, s.total, err))
		return
	}
	gpk := &pulsar.PublicKey{Mode: mk.Mode, Bytes: mk.Pub()}
	gkBytes, err := gpk.MarshalBinary()
	if err != nil {
		s.fail(fmt.Errorf("pulsar/keygen: MarshalBinary: %w", err))
		return
	}

	partyIDStrings := make([]string, len(s.ordered))
	for i, id := range s.ordered {
		partyIDStrings[i] = extractNodeID(string(id))
	}
	stored := &PulsarStoredShare{
		Version:       pulsarShareFormatVer,
		WalletID:      s.walletID,
		Mode:          uint8(mk.Mode),
		Threshold:     s.threshold,
		Total:         s.total,
		Index:         s.position,
		PartyIDs:      partyIDStrings,
		GroupKeyBytes: gkBytes,
		PartySeeds:    partySeeds,
	}
	defer stored.Zeroize()

	var saveErr error
	withSecretErasure(func() {
		blob, err := cbor.Marshal(stored)
		if err != nil {
			saveErr = err
			return
		}
		defer func() {
			for i := range blob {
				blob[i] = 0
			}
		}()
		shareKey := OrgScopedKey(s.orgID, PulsarShareKey(s.walletID))
		if err := s.kvstore.Put(shareKey, blob); err != nil {
			saveErr = fmt.Errorf("pulsar/keygen: persist share in ZapDB: %w", err)
		}
	})
	if saveErr != nil {
		s.fail(saveErr)
		return
	}

	if s.keyinfoStore != nil {
		deg := s.threshold - 1
		if deg < 0 {
			deg = 0
		}
		_ = s.keyinfoStore.Save(s.walletID, &keyinfo.KeyInfo{
			ParticipantPeerIDs: partyIDStrings,
			Threshold:          deg,
			Version:            0,
		})
	}

	s.mu.Lock()
	s.pubKey = append([]byte(nil), gkBytes...)
	s.mu.Unlock()
	s.complete(hex.EncodeToString(gkBytes))
}

func (s *pulsarKeygenSession) complete(v string) {
	select {
	case s.externalFinishChan <- v:
	default:
	}
	select {
	case s.finishCh <- true:
	default:
	}
}

func (s *pulsarKeygenSession) fail(err error) {
	select {
	case s.errCh <- err:
	default:
	}
	s.complete("")
}

func (s *pulsarKeygenSession) cleanup() {
	for _, sub := range s.subscriberList {
		if sub != nil {
			_ = sub.Unsubscribe()
		}
	}
	if s.processing != nil {
		s.processing.stop()
	}
	for i := range s.mySeed {
		s.mySeed[i] = 0
	}
}

// ============================================================================
// Pulsar-65 Signing Session (No-Reconstruct Mithril Hyperball ML-DSA-65)
// ============================================================================

type pulsarSigningSession struct {
	session

	stored        *PulsarStoredShare
	message       []byte
	msgDigest     []byte
	signerIndices []int
	byNode        map[string]int
	coordinator   int

	mu        sync.Mutex
	acks      map[int]bool
	signed    bool
	signature []byte
	done      bool
}

func newPulsarSigningSession(
	sessionID string,
	walletID string,
	message []byte,
	pubSub messaging.PubSub,
	selfPartyID party.ID,
	signerIDs []party.ID,
	kv kvstore.KVStore,
	keyinfoStore keyinfo.Store,
	resultQueue messaging.MessageQueue,
	identityStore identity.Store,
	orgID string,
) (*pulsarSigningSession, error) {
	var stored PulsarStoredShare
	var loadErr error
	withSecretErasure(func() {
		raw, err := GetKeyShareWithFallback(kv, orgID, PulsarShareKey(walletID))
		if err != nil {
			loadErr = fmt.Errorf("pulsar/sign: load share from ZapDB: %w", err)
			return
		}
		defer func() {
			for i := range raw {
				raw[i] = 0
			}
		}()
		if err := cbor.Unmarshal(raw, &stored); err != nil {
			loadErr = fmt.Errorf("pulsar/sign: unmarshal share: %w", err)
			return
		}
		if stored.Version != pulsarShareFormatVer || len(stored.GroupKeyBytes) == 0 || len(stored.PartySeeds) != stored.Total {
			loadErr = errors.New("pulsar/sign: corrupt stored share")
		}
	})
	if loadErr != nil {
		return nil, loadErr
	}

	byNode := make(map[string]int, len(stored.PartyIDs))
	for i, id := range stored.PartyIDs {
		byNode[id] = i
	}
	signerIndices := make([]int, 0, len(signerIDs))
	seen := make(map[int]bool, len(signerIDs))
	for _, pid := range signerIDs {
		idx, ok := byNode[extractNodeID(string(pid))]
		if !ok {
			stored.Zeroize()
			return nil, fmt.Errorf("pulsar/sign: signer %s not in committee for %s", pid, walletID)
		}
		if !seen[idx] {
			seen[idx] = true
			signerIndices = append(signerIndices, idx)
		}
	}
	sort.Ints(signerIndices)
	if len(signerIndices) < stored.Threshold {
		stored.Zeroize()
		return nil, fmt.Errorf("pulsar/sign: need at least %d signers, got %d", stored.Threshold, len(signerIndices))
	}

	digest := sha3.Sum256(message)
	return &pulsarSigningSession{
		session: session{
			walletID:           walletID,
			sessionID:          sessionID,
			orgID:              orgID,
			pubSub:             pubSub,
			selfPartyID:        selfPartyID,
			partyIDs:           signerIDs,
			subscriberList:     []messaging.Subscription{},
			rounds:             2,
			outCh:              make(chan msg, 8),
			errCh:              make(chan error, 10),
			finishCh:           make(chan bool, 1),
			externalFinishChan: make(chan string, 1),
			threshold:          stored.Threshold,
			kvstore:            kv,
			keyinfoStore:       keyinfoStore,
			resultQueue:        resultQueue,
			logger:             zerolog.New(utils.ZerologConsoleWriter()).With().Timestamp().Logger(),
			processing:         newDedupMap(),
			topicComposer: &TopicComposer{
				ComposeBroadcastTopic: func() string {
					return fmt.Sprintf("sign:broadcast:pulsar:%s", sessionID)
				},
				ComposeDirectTopic: func(nodeID string) string {
					return fmt.Sprintf("sign:direct:pulsar:%s:%s", nodeID, sessionID)
				},
			},
			identityStore: identityStore,
		},
		stored:        &stored,
		message:       append([]byte(nil), message...),
		msgDigest:     digest[:],
		signerIndices: signerIndices,
		byNode:        byNode,
		coordinator:   signerIndices[0],
		acks:          make(map[int]bool, len(signerIndices)),
	}, nil
}

func (s *pulsarSigningSession) ListenToIncomingMessageAsync() {
	sub, err := s.pubSub.Subscribe(s.topicComposer.ComposeBroadcastTopic(), func(m *nats.Msg) {
		s.onInbound(m.Data)
	})
	if err != nil {
		s.fail(fmt.Errorf("pulsar/sign: subscribe: %w", err))
		return
	}
	s.subscriberList = append(s.subscriberList, sub)
}

func (s *pulsarSigningSession) Init() {
	s.mu.Lock()
	s.acks[s.stored.Index] = true
	s.mu.Unlock()

	data, err := cbor.Marshal(pqQuorumSignWire{
		Phase:      1,
		PartyIndex: s.stored.Index,
		MsgDigest:  s.msgDigest,
	})
	if err != nil {
		s.fail(err)
		return
	}
	s.outCh <- msg{FromPartyID: s.selfPartyID, IsBroadcast: true, Data: data}
	s.trySign()
}

func (s *pulsarSigningSession) ProcessOutboundMessage() {
	for {
		select {
		case m := <-s.outCh:
			s.sendMsg(&types.Message{SessionID: s.walletID, SenderID: string(m.FromPartyID), IsBroadcast: true, Body: m.Data})
		case <-s.finishCh:
			s.cleanup()
			return
		}
	}
}

func (s *pulsarSigningSession) WaitForFinish() string { return <-s.externalFinishChan }
func (s *pulsarSigningSession) ErrChan() <-chan error { return s.errCh }
func (s *pulsarSigningSession) GetSignature() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.signature...)
}

func (s *pulsarSigningSession) onInbound(raw []byte) {
	var wire types.Message
	if err := encoding.JsonBytesToStruct(raw, &wire); err != nil {
		return
	}
	if s.identityStore != nil {
		if err := s.identityStore.VerifyWireMessage(&wire); err != nil {
			return
		}
	}
	senderNode := wire.SenderNodeID
	if senderNode == "" {
		senderNode = extractNodeID(wire.SenderID)
	}
	if senderNode == extractNodeID(string(s.selfPartyID)) {
		return
	}
	senderIdx, ok := s.byNode[senderNode]
	if !ok {
		return
	}
	var env pqQuorumSignWire
	if err := cbor.Unmarshal(wire.Body, &env); err != nil || env.PartyIndex != senderIdx {
		return
	}
	if subtle.ConstantTimeCompare(env.MsgDigest, s.msgDigest) != 1 {
		return
	}

	switch env.Phase {
	case 1:
		s.mu.Lock()
		if !s.done {
			s.acks[senderIdx] = true
		}
		s.mu.Unlock()
		s.trySign()
	case 2:
		if !VerifyPulsarSignature(s.stored.GroupKeyBytes, s.message, env.Signature) {
			s.fail(errors.New("pulsar/sign: received invalid PULS signature from peer"))
			return
		}
		s.finishWithSignature(env.Signature, false)
	}
}

func (s *pulsarSigningSession) trySign() {
	s.mu.Lock()
	if s.done || s.signed || len(s.acks) < s.stored.Threshold || s.stored.Index != s.coordinator {
		s.mu.Unlock()
		return
	}
	active := make([]int, 0, s.stored.Threshold)
	for idx := range s.acks {
		active = append(active, idx)
	}
	sort.Ints(active)
	if len(active) > s.stored.Threshold {
		active = active[:s.stored.Threshold]
	}
	s.signed = true
	s.mu.Unlock()

	release := acquireCoronaWorker()
	defer release()

	mk, err := pulsar.MithrilRSSKeygen(pulsar.Mode(s.stored.Mode), s.stored.Threshold, s.stored.Total, s.stored.PartySeeds)
	if err != nil {
		s.fail(fmt.Errorf("pulsar/sign: restore MithrilKey: %w", err))
		return
	}
	sig, _, err := mk.SignHyperball(active, s.message, nil, rand.Reader, pulsarHyperballMaxRounds)
	if err != nil {
		s.fail(fmt.Errorf("pulsar/sign: SignHyperball: %w", err))
		return
	}
	sigBytes, err := sig.MarshalBinary()
	if err != nil {
		s.fail(fmt.Errorf("pulsar/sign: MarshalBinary: %w", err))
		return
	}
	if !VerifyPulsarSignature(s.stored.GroupKeyBytes, s.message, sigBytes) {
		s.fail(errors.New("pulsar/sign: produced signature failed FIPS 204 ML-DSA-65 self-verify"))
		return
	}

	// Broadcast the verified PULS signature to peers so all quorum nodes verify and finish.
	data, err := cbor.Marshal(pqQuorumSignWire{
		Phase:      2,
		PartyIndex: s.stored.Index,
		MsgDigest:  s.msgDigest,
		Signature:  sigBytes,
	})
	if err == nil {
		s.outCh <- msg{FromPartyID: s.selfPartyID, IsBroadcast: true, Data: data}
	}

	s.finishWithSignature(sigBytes, true)
}

func (s *pulsarSigningSession) finishWithSignature(sigBytes []byte, emitResult bool) {
	s.mu.Lock()
	if s.done {
		s.mu.Unlock()
		return
	}
	s.done = true
	s.signature = append([]byte(nil), sigBytes...)
	s.mu.Unlock()

	if emitResult && s.resultQueue != nil {
		resEvent := event.SigningResultEvent{
			ResultType:          event.ResultTypeSuccess,
			NetworkInternalCode: string(types.NetworkPulsar),
			WalletID:            s.walletID,
			TxID:                s.sessionID,
			Signature:           sigBytes,
		}
		if payload, err := json.Marshal(resEvent); err == nil {
			topic := fmt.Sprintf("%s.%s", event.SigningResultTopicBase, s.walletID)
			_ = s.resultQueue.Enqueue(topic, payload, &messaging.EnqueueOptions{IdempotententKey: s.sessionID})
		}
	}

	s.complete(hex.EncodeToString(sigBytes))
}

func (s *pulsarSigningSession) complete(v string) {
	select {
	case s.externalFinishChan <- v:
	default:
	}
	select {
	case s.finishCh <- true:
	default:
	}
}

func (s *pulsarSigningSession) fail(err error) {
	select {
	case s.errCh <- err:
	default:
	}
	s.complete("")
}

func (s *pulsarSigningSession) cleanup() {
	for _, sub := range s.subscriberList {
		if sub != nil {
			_ = sub.Unsubscribe()
		}
	}
	if s.processing != nil {
		s.processing.stop()
	}
	if s.stored != nil {
		s.stored.Zeroize()
	}
}

// ============================================================================
// Magnetar Keygen Session (FIPS 205 SLH-DSA SHAKE-192s, Commit-Reveal)
// ============================================================================

type magnetarKeygenSession struct {
	session

	ordered  []party.ID
	byNode   map[string]int
	position int
	total    int
	mySeed   []byte

	mu         sync.Mutex
	commits    map[int][]byte
	reveals    map[int][]byte
	revealSent bool
	pubKey     []byte
	done       bool
}

func newMagnetarKeygenSession(
	walletID string,
	pubSub messaging.PubSub,
	selfPartyID party.ID,
	partyIDs []party.ID,
	threshold int,
	kv kvstore.KVStore,
	keyinfoStore keyinfo.Store,
	resultQueue messaging.MessageQueue,
	identityStore identity.Store,
	orgID string,
) (*magnetarKeygenSession, error) {
	ordered, positions := coronaPositions(partyIDs)
	pos, ok := positions[selfPartyID]
	if !ok {
		return nil, fmt.Errorf("mpc/magnetar: node %s not in committee for %s", selfPartyID, walletID)
	}
	total := len(ordered)
	if total < 1 || threshold < 1 || threshold > total {
		return nil, fmt.Errorf("mpc/magnetar: invalid committee shape t=%d n=%d", threshold, total)
	}

	return &magnetarKeygenSession{
		session: session{
			walletID:           walletID,
			orgID:              orgID,
			pubSub:             pubSub,
			selfPartyID:        selfPartyID,
			partyIDs:           ordered,
			subscriberList:     []messaging.Subscription{},
			rounds:             2,
			outCh:              make(chan msg, 8),
			errCh:              make(chan error, 10),
			finishCh:           make(chan bool, 1),
			externalFinishChan: make(chan string, 1),
			threshold:          threshold,
			kvstore:            kv,
			keyinfoStore:       keyinfoStore,
			resultQueue:        resultQueue,
			logger:             zerolog.New(utils.ZerologConsoleWriter()).With().Timestamp().Logger(),
			processing:         newDedupMap(),
			topicComposer: &TopicComposer{
				ComposeBroadcastTopic: func() string {
					return fmt.Sprintf("keygen:broadcast:magnetar:%s", walletID)
				},
				ComposeDirectTopic: func(nodeID string) string {
					return fmt.Sprintf("keygen:direct:magnetar:%s:%s", nodeID, walletID)
				},
			},
			identityStore: identityStore,
		},
		ordered:  ordered,
		byNode:   coronaPositionsByNode(ordered),
		position: pos,
		total:    total,
		commits:  make(map[int][]byte, total),
		reveals:  make(map[int][]byte, total),
	}, nil
}

func (s *magnetarKeygenSession) ListenToIncomingMessageAsync() {
	sub, err := s.pubSub.Subscribe(s.topicComposer.ComposeBroadcastTopic(), func(m *nats.Msg) {
		s.onInbound(m.Data)
	})
	if err != nil {
		s.fail(fmt.Errorf("magnetar/keygen: subscribe: %w", err))
		return
	}
	s.subscriberList = append(s.subscriberList, sub)
}

func (s *magnetarKeygenSession) Init() {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		s.fail(fmt.Errorf("magnetar/keygen: seed entropy: %w", err))
		return
	}
	commit := pqCommitDigest(magnetarCommitDomainTag, s.walletID, s.position, seed)

	s.mu.Lock()
	s.mySeed = seed
	s.commits[s.position] = commit
	s.reveals[s.position] = seed
	s.mu.Unlock()

	data, err := cbor.Marshal(pqCommitRevealWire{Phase: 1, PartyIndex: s.position, Payload: commit})
	if err != nil {
		s.fail(err)
		return
	}
	s.outCh <- msg{FromPartyID: s.selfPartyID, IsBroadcast: true, Data: data}
	s.tryAdvance()
}

func (s *magnetarKeygenSession) ProcessOutboundMessage() {
	for {
		select {
		case m := <-s.outCh:
			s.sendMsg(&types.Message{SessionID: s.walletID, SenderID: string(m.FromPartyID), IsBroadcast: true, Body: m.Data})
		case <-s.finishCh:
			s.cleanup()
			return
		}
	}
}

func (s *magnetarKeygenSession) WaitForFinish() string { return <-s.externalFinishChan }
func (s *magnetarKeygenSession) ErrChan() <-chan error { return s.errCh }
func (s *magnetarKeygenSession) GetPublicKey() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.pubKey...)
}

func (s *magnetarKeygenSession) onInbound(raw []byte) {
	var wire types.Message
	if err := encoding.JsonBytesToStruct(raw, &wire); err != nil {
		return
	}
	if s.identityStore != nil {
		if err := s.identityStore.VerifyWireMessage(&wire); err != nil {
			return
		}
	}
	senderNode := wire.SenderNodeID
	if senderNode == "" {
		senderNode = extractNodeID(wire.SenderID)
	}
	if senderNode == extractNodeID(string(s.selfPartyID)) {
		return
	}
	senderIdx, ok := s.byNode[senderNode]
	if !ok {
		return
	}
	var env pqCommitRevealWire
	if err := cbor.Unmarshal(wire.Body, &env); err != nil || env.PartyIndex != senderIdx || len(env.Payload) != 32 {
		return
	}

	s.mu.Lock()
	if !s.done {
		if env.Phase == 1 {
			s.commits[senderIdx] = env.Payload
		} else if env.Phase == 2 {
			s.reveals[senderIdx] = env.Payload
		}
	}
	s.mu.Unlock()
	s.tryAdvance()
}

func (s *magnetarKeygenSession) tryAdvance() {
	s.mu.Lock()
	if s.done {
		s.mu.Unlock()
		return
	}
	sendReveal := !s.revealSent && len(s.commits) == s.total && len(s.mySeed) == 32
	var mySeed []byte
	if sendReveal {
		s.revealSent = true
		mySeed = append([]byte(nil), s.mySeed...)
	}
	s.mu.Unlock()

	if sendReveal {
		data, err := cbor.Marshal(pqCommitRevealWire{Phase: 2, PartyIndex: s.position, Payload: mySeed})
		if err != nil {
			s.fail(err)
			return
		}
		s.outCh <- msg{FromPartyID: s.selfPartyID, IsBroadcast: true, Data: data}
	}

	s.mu.Lock()
	if s.done || !s.revealSent || len(s.reveals) < s.total || len(s.commits) < s.total {
		s.mu.Unlock()
		return
	}
	s.done = true
	commitsCopy := make(map[int][]byte, s.total)
	revealsCopy := make(map[int][]byte, s.total)
	for i := 0; i < s.total; i++ {
		commitsCopy[i] = s.commits[i]
		revealsCopy[i] = s.reveals[i]
	}
	s.mu.Unlock()

	release := acquireCoronaWorker()
	defer release()

	shake := sha3.NewShake256()
	_, _ = shake.Write([]byte(magnetarSeedDomainTag))
	_, _ = shake.Write([]byte{0})
	_, _ = shake.Write([]byte(s.walletID))
	for i := 0; i < s.total; i++ {
		want := pqCommitDigest(magnetarCommitDomainTag, s.walletID, i, revealsCopy[i])
		if subtle.ConstantTimeCompare(commitsCopy[i], want) != 1 {
			s.fail(fmt.Errorf("magnetar/keygen: commit mismatch from party %d", i))
			return
		}
		_, _ = shake.Write(revealsCopy[i])
	}

	params := magnetar.MustParamsFor(magnetar.ModeM192s)
	sk, pk, err := magnetar.PerValidatorKeypair(params, shake)
	if err != nil {
		s.fail(fmt.Errorf("magnetar/keygen: PerValidatorKeypair: %w", err))
		return
	}
	gkBytes, err := magnetar.MarshalGroupKey(pk)
	if err != nil {
		s.fail(fmt.Errorf("magnetar/keygen: MarshalGroupKey: %w", err))
		return
	}

	partyIDStrings := make([]string, len(s.ordered))
	for i, id := range s.ordered {
		partyIDStrings[i] = extractNodeID(string(id))
	}
	stored := &MagnetarStoredKey{
		Version:       magnetarShareFormatVer,
		WalletID:      s.walletID,
		Mode:          uint8(params.Mode),
		Threshold:     s.threshold,
		Total:         s.total,
		Index:         s.position,
		PartyIDs:      partyIDStrings,
		GroupKeyBytes: gkBytes,
		PrivBytes:     append([]byte(nil), sk.Bytes...),
		PrivSeed:      append([]byte(nil), sk.Seed...),
		PubBytes:      append([]byte(nil), pk.Bytes...),
	}
	defer stored.Zeroize()

	var saveErr error
	withSecretErasure(func() {
		blob, err := cbor.Marshal(stored)
		if err != nil {
			saveErr = err
			return
		}
		defer func() {
			for i := range blob {
				blob[i] = 0
			}
		}()
		shareKey := OrgScopedKey(s.orgID, MagnetarShareKey(s.walletID))
		if err := s.kvstore.Put(shareKey, blob); err != nil {
			saveErr = fmt.Errorf("magnetar/keygen: persist key in ZapDB: %w", err)
		}
	})
	if saveErr != nil {
		s.fail(saveErr)
		return
	}

	if s.keyinfoStore != nil {
		deg := s.threshold - 1
		if deg < 0 {
			deg = 0
		}
		_ = s.keyinfoStore.Save(s.walletID, &keyinfo.KeyInfo{
			ParticipantPeerIDs: partyIDStrings,
			Threshold:          deg,
			Version:            0,
		})
	}

	s.mu.Lock()
	s.pubKey = append([]byte(nil), gkBytes...)
	s.mu.Unlock()
	s.complete(hex.EncodeToString(gkBytes))
}

func (s *magnetarKeygenSession) complete(v string) {
	select {
	case s.externalFinishChan <- v:
	default:
	}
	select {
	case s.finishCh <- true:
	default:
	}
}

func (s *magnetarKeygenSession) fail(err error) {
	select {
	case s.errCh <- err:
	default:
	}
	s.complete("")
}

func (s *magnetarKeygenSession) cleanup() {
	for _, sub := range s.subscriberList {
		if sub != nil {
			_ = sub.Unsubscribe()
		}
	}
	if s.processing != nil {
		s.processing.stop()
	}
	for i := range s.mySeed {
		s.mySeed[i] = 0
	}
}

// ============================================================================
// Magnetar Signing Session (Quorum-Gated FIPS 205 SLH-DSA SHAKE-192s)
// ============================================================================

type magnetarSigningSession struct {
	session

	stored        *MagnetarStoredKey
	message       []byte
	msgDigest     []byte
	signerIndices []int
	byNode        map[string]int
	coordinator   int

	mu        sync.Mutex
	acks      map[int]bool
	signed    bool
	signature []byte
	done      bool
}

func newMagnetarSigningSession(
	sessionID string,
	walletID string,
	message []byte,
	pubSub messaging.PubSub,
	selfPartyID party.ID,
	signerIDs []party.ID,
	kv kvstore.KVStore,
	keyinfoStore keyinfo.Store,
	resultQueue messaging.MessageQueue,
	identityStore identity.Store,
	orgID string,
) (*magnetarSigningSession, error) {
	var stored MagnetarStoredKey
	var loadErr error
	withSecretErasure(func() {
		raw, err := GetKeyShareWithFallback(kv, orgID, MagnetarShareKey(walletID))
		if err != nil {
			loadErr = fmt.Errorf("magnetar/sign: load key from ZapDB: %w", err)
			return
		}
		defer func() {
			for i := range raw {
				raw[i] = 0
			}
		}()
		if err := cbor.Unmarshal(raw, &stored); err != nil {
			loadErr = fmt.Errorf("magnetar/sign: unmarshal key: %w", err)
			return
		}
		if stored.Version != magnetarShareFormatVer || len(stored.GroupKeyBytes) == 0 || len(stored.PrivBytes) == 0 {
			loadErr = errors.New("magnetar/sign: corrupt stored key")
		}
	})
	if loadErr != nil {
		return nil, loadErr
	}

	byNode := make(map[string]int, len(stored.PartyIDs))
	for i, id := range stored.PartyIDs {
		byNode[id] = i
	}
	signerIndices := make([]int, 0, len(signerIDs))
	seen := make(map[int]bool, len(signerIDs))
	for _, pid := range signerIDs {
		idx, ok := byNode[extractNodeID(string(pid))]
		if !ok {
			stored.Zeroize()
			return nil, fmt.Errorf("magnetar/sign: signer %s not in committee for %s", pid, walletID)
		}
		if !seen[idx] {
			seen[idx] = true
			signerIndices = append(signerIndices, idx)
		}
	}
	sort.Ints(signerIndices)
	if len(signerIndices) < stored.Threshold {
		stored.Zeroize()
		return nil, fmt.Errorf("magnetar/sign: need at least %d signers, got %d", stored.Threshold, len(signerIndices))
	}

	digest := sha3.Sum256(message)
	return &magnetarSigningSession{
		session: session{
			walletID:           walletID,
			sessionID:          sessionID,
			orgID:              orgID,
			pubSub:             pubSub,
			selfPartyID:        selfPartyID,
			partyIDs:           signerIDs,
			subscriberList:     []messaging.Subscription{},
			rounds:             2,
			outCh:              make(chan msg, 8),
			errCh:              make(chan error, 10),
			finishCh:           make(chan bool, 1),
			externalFinishChan: make(chan string, 1),
			threshold:          stored.Threshold,
			kvstore:            kv,
			keyinfoStore:       keyinfoStore,
			resultQueue:        resultQueue,
			logger:             zerolog.New(utils.ZerologConsoleWriter()).With().Timestamp().Logger(),
			processing:         newDedupMap(),
			topicComposer: &TopicComposer{
				ComposeBroadcastTopic: func() string {
					return fmt.Sprintf("sign:broadcast:magnetar:%s", sessionID)
				},
				ComposeDirectTopic: func(nodeID string) string {
					return fmt.Sprintf("sign:direct:magnetar:%s:%s", nodeID, sessionID)
				},
			},
			identityStore: identityStore,
		},
		stored:        &stored,
		message:       append([]byte(nil), message...),
		msgDigest:     digest[:],
		signerIndices: signerIndices,
		byNode:        byNode,
		coordinator:   signerIndices[0],
		acks:          make(map[int]bool, len(signerIndices)),
	}, nil
}

func (s *magnetarSigningSession) ListenToIncomingMessageAsync() {
	sub, err := s.pubSub.Subscribe(s.topicComposer.ComposeBroadcastTopic(), func(m *nats.Msg) {
		s.onInbound(m.Data)
	})
	if err != nil {
		s.fail(fmt.Errorf("magnetar/sign: subscribe: %w", err))
		return
	}
	s.subscriberList = append(s.subscriberList, sub)
}

func (s *magnetarSigningSession) Init() {
	s.mu.Lock()
	s.acks[s.stored.Index] = true
	s.mu.Unlock()

	data, err := cbor.Marshal(pqQuorumSignWire{
		Phase:      1,
		PartyIndex: s.stored.Index,
		MsgDigest:  s.msgDigest,
	})
	if err != nil {
		s.fail(err)
		return
	}
	s.outCh <- msg{FromPartyID: s.selfPartyID, IsBroadcast: true, Data: data}
	s.trySign()
}

func (s *magnetarSigningSession) ProcessOutboundMessage() {
	for {
		select {
		case m := <-s.outCh:
			s.sendMsg(&types.Message{SessionID: s.walletID, SenderID: string(m.FromPartyID), IsBroadcast: true, Body: m.Data})
		case <-s.finishCh:
			s.cleanup()
			return
		}
	}
}

func (s *magnetarSigningSession) WaitForFinish() string { return <-s.externalFinishChan }
func (s *magnetarSigningSession) ErrChan() <-chan error { return s.errCh }
func (s *magnetarSigningSession) GetSignature() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.signature...)
}

func (s *magnetarSigningSession) onInbound(raw []byte) {
	var wire types.Message
	if err := encoding.JsonBytesToStruct(raw, &wire); err != nil {
		return
	}
	if s.identityStore != nil {
		if err := s.identityStore.VerifyWireMessage(&wire); err != nil {
			return
		}
	}
	senderNode := wire.SenderNodeID
	if senderNode == "" {
		senderNode = extractNodeID(wire.SenderID)
	}
	if senderNode == extractNodeID(string(s.selfPartyID)) {
		return
	}
	senderIdx, ok := s.byNode[senderNode]
	if !ok {
		return
	}
	var env pqQuorumSignWire
	if err := cbor.Unmarshal(wire.Body, &env); err != nil || env.PartyIndex != senderIdx {
		return
	}
	if subtle.ConstantTimeCompare(env.MsgDigest, s.msgDigest) != 1 {
		return
	}

	switch env.Phase {
	case 1:
		s.mu.Lock()
		if !s.done {
			s.acks[senderIdx] = true
		}
		s.mu.Unlock()
		s.trySign()
	case 2:
		if !VerifyMagnetarSignature(s.stored.GroupKeyBytes, s.message, env.Signature) {
			s.fail(errors.New("magnetar/sign: received invalid MAGS signature from peer"))
			return
		}
		s.finishWithSignature(env.Signature, false)
	}
}

func (s *magnetarSigningSession) trySign() {
	s.mu.Lock()
	if s.done || s.signed || len(s.acks) < s.stored.Threshold || s.stored.Index != s.coordinator {
		s.mu.Unlock()
		return
	}
	s.signed = true
	s.mu.Unlock()

	release := acquireCoronaWorker()
	defer release()

	mode := magnetar.Mode(s.stored.Mode)
	sk := &magnetar.PrivateKey{
		Mode:  mode,
		Bytes: s.stored.PrivBytes,
		Seed:  s.stored.PrivSeed,
		Pub:   &magnetar.PublicKey{Mode: mode, Bytes: s.stored.PubBytes},
	}
	rawSig, err := magnetar.ValidatorSign(sk, nil, s.message)
	if err != nil {
		s.fail(fmt.Errorf("magnetar/sign: ValidatorSign: %w", err))
		return
	}
	sig := &magnetar.Signature{Mode: mode, Bytes: rawSig}
	wireBytes, err := sig.MarshalBinary()
	if err != nil {
		s.fail(fmt.Errorf("magnetar/sign: MarshalBinary: %w", err))
		return
	}
	if !VerifyMagnetarSignature(s.stored.GroupKeyBytes, s.message, wireBytes) {
		s.fail(errors.New("magnetar/sign: produced signature failed FIPS 205 SLH-DSA self-verify"))
		return
	}

	data, err := cbor.Marshal(pqQuorumSignWire{
		Phase:      2,
		PartyIndex: s.stored.Index,
		MsgDigest:  s.msgDigest,
		Signature:  wireBytes,
	})
	if err == nil {
		s.outCh <- msg{FromPartyID: s.selfPartyID, IsBroadcast: true, Data: data}
	}

	s.finishWithSignature(wireBytes, true)
}

func (s *magnetarSigningSession) finishWithSignature(sigBytes []byte, emitResult bool) {
	s.mu.Lock()
	if s.done {
		s.mu.Unlock()
		return
	}
	s.done = true
	s.signature = append([]byte(nil), sigBytes...)
	s.mu.Unlock()

	if emitResult && s.resultQueue != nil {
		resEvent := event.SigningResultEvent{
			ResultType:          event.ResultTypeSuccess,
			NetworkInternalCode: string(types.NetworkMagnetar),
			WalletID:            s.walletID,
			TxID:                s.sessionID,
			Signature:           sigBytes,
		}
		if payload, err := json.Marshal(resEvent); err == nil {
			topic := fmt.Sprintf("%s.%s", event.SigningResultTopicBase, s.walletID)
			_ = s.resultQueue.Enqueue(topic, payload, &messaging.EnqueueOptions{IdempotententKey: s.sessionID})
		}
	}

	s.complete(hex.EncodeToString(sigBytes))
}

func (s *magnetarSigningSession) complete(v string) {
	select {
	case s.externalFinishChan <- v:
	default:
	}
	select {
	case s.finishCh <- true:
	default:
	}
}

func (s *magnetarSigningSession) fail(err error) {
	select {
	case s.errCh <- err:
	default:
	}
	s.complete("")
}

func (s *magnetarSigningSession) cleanup() {
	for _, sub := range s.subscriberList {
		if sub != nil {
			_ = sub.Unsubscribe()
		}
	}
	if s.processing != nil {
		s.processing.stop()
	}
	if s.stored != nil {
		s.stored.Zeroize()
	}
}
