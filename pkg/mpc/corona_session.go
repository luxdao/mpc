// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

// Package mpc — Corona P2P keygen and 2-round threshold signing sessions.
//
// Follows subscribe-before-worker-init ordering: ListenToIncomingMessageAsync
// binds the broadcast and direct topics before Init produces and enqueues
// Round 1 messages, eliminating first-round message-drop races.
package mpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/fxamacker/cbor/v2"
	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"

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

// CoronaKeygenSession runs dealerless Corona Module-LWE DKG across all ready peers.
type CoronaKeygenSession interface {
	Session
	GetPublicKey() []byte
}

// CoronaSignSession runs 2-round Corona Module-LWE threshold signing across a
// t-of-n quorum.
type CoronaSignSession interface {
	Session
	GetSignature() []byte
}

var (
	_ CoronaKeygenSession = (*coronaKeygenSession)(nil)
	_ CoronaSignSession   = (*coronaSigningSession)(nil)
)

// ============================================================================
// Corona Keygen Session
// ============================================================================

type coronaKeygenSession struct {
	session

	dkg      *coronaDKGParty
	ordered  []party.ID
	byNode   map[string]int
	position int
	total    int

	mu         sync.Mutex
	broadcasts map[int]*coronaDKGBroadcast
	directs    map[int]*coronaDKGDirect
	pubKey     []byte
	done       bool
}

func newCoronaKeygenSession(
	walletID string,
	pubSub messaging.PubSub,
	selfPartyID party.ID,
	partyIDs []party.ID,
	threshold int, // required signers (t >= 1, t <= n)
	kv kvstore.KVStore,
	keyinfoStore keyinfo.Store,
	resultQueue messaging.MessageQueue,
	identityStore identity.Store,
	orgID string,
) (*coronaKeygenSession, error) {
	ordered, positions := coronaPositions(partyIDs)
	pos, ok := positions[selfPartyID]
	if !ok {
		return nil, fmt.Errorf("mpc/corona: this node %s is not in committee for %s", selfPartyID, walletID)
	}
	dkg, err := newCoronaDKGParty(walletID, pos, ordered, threshold)
	if err != nil {
		return nil, err
	}
	total := len(ordered)
	return &coronaKeygenSession{
		session: session{
			walletID:           walletID,
			orgID:              orgID,
			pubSub:             pubSub,
			selfPartyID:        selfPartyID,
			partyIDs:           ordered,
			subscriberList:     []messaging.Subscription{},
			rounds:             2,
			outCh:              make(chan msg, 2*total+4),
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
					return fmt.Sprintf("keygen:broadcast:corona:%s", walletID)
				},
				ComposeDirectTopic: func(nodeID string) string {
					return fmt.Sprintf("keygen:direct:corona:%s:%s", nodeID, walletID)
				},
			},
			identityStore: identityStore,
		},
		dkg:        dkg,
		ordered:    ordered,
		byNode:     coronaPositionsByNode(ordered),
		position:   pos,
		total:      total,
		broadcasts: make(map[int]*coronaDKGBroadcast, total),
		directs:    make(map[int]*coronaDKGDirect, total),
	}, nil
}

// ListenToIncomingMessageAsync subscribes to Corona DKG broadcast and direct
// topics. Callers MUST invoke this before Init().
func (s *coronaKeygenSession) ListenToIncomingMessageAsync() {
	broadcastTopic := s.topicComposer.ComposeBroadcastTopic()
	broadcastSub, err := s.pubSub.Subscribe(broadcastTopic, func(m *nats.Msg) {
		s.onInbound(m.Data, s.acceptBroadcast)
	})
	if err != nil {
		s.fail(fmt.Errorf("corona/keygen: subscribe broadcast: %w", err))
		return
	}
	s.subscriberList = append(s.subscriberList, broadcastSub)

	directTopic := s.topicComposer.ComposeDirectTopic(extractNodeID(string(s.selfPartyID)))
	directSub, err := s.pubSub.Subscribe(directTopic, func(m *nats.Msg) {
		s.onInbound(m.Data, s.acceptDirect)
	})
	if err != nil {
		s.fail(fmt.Errorf("corona/keygen: subscribe direct: %w", err))
		return
	}
	s.subscriberList = append(s.subscriberList, directSub)
}

// Init runs Round 1 locally, records self contributions, and queues outbound
// broadcast + per-peer direct messages.
func (s *coronaKeygenSession) Init() {
	bc, directs, err := s.dkg.Round1()
	if err != nil {
		s.fail(fmt.Errorf("corona/keygen: round1: %w", err))
		return
	}

	bcData, err := cbor.Marshal(bc)
	if err != nil {
		s.fail(fmt.Errorf("corona/keygen: marshal broadcast: %w", err))
		return
	}

	s.mu.Lock()
	s.broadcasts[s.position] = bc
	if selfDir, ok := directs[s.position]; ok {
		s.directs[s.position] = selfDir
	}
	s.mu.Unlock()

	s.outCh <- msg{
		FromPartyID: s.selfPartyID,
		IsBroadcast: true,
		Data:        bcData,
	}

	for j, dir := range directs {
		if j == s.position {
			continue
		}
		dirData, err := cbor.Marshal(dir)
		if err != nil {
			s.fail(fmt.Errorf("corona/keygen: marshal direct[%d]: %w", j, err))
			return
		}
		s.outCh <- msg{
			FromPartyID: s.selfPartyID,
			ToPartyIDs:  []party.ID{s.ordered[j]},
			IsBroadcast: false,
			Data:        dirData,
		}
	}

	s.tryFinalize()
}

func (s *coronaKeygenSession) ProcessOutboundMessage() {
	for {
		select {
		case m := <-s.outCh:
			var toIDs []string
			if !m.IsBroadcast {
				for _, id := range m.ToPartyIDs {
					toIDs = append(toIDs, extractNodeID(string(id)))
				}
			}
			s.sendMsg(&types.Message{
				SessionID:    s.walletID,
				SenderID:     string(m.FromPartyID),
				RecipientIDs: toIDs,
				IsBroadcast:  m.IsBroadcast,
				Body:         m.Data,
			})
		case <-s.finishCh:
			s.cleanup()
			return
		}
	}
}

func (s *coronaKeygenSession) WaitForFinish() string {
	return <-s.externalFinishChan
}

func (s *coronaKeygenSession) ErrChan() <-chan error {
	return s.errCh
}

func (s *coronaKeygenSession) GetPublicKey() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.pubKey...)
}

func (s *coronaKeygenSession) onInbound(raw []byte, accept func(senderPos int, payload []byte) error) {
	var wire types.Message
	if err := encoding.JsonBytesToStruct(raw, &wire); err != nil {
		s.logger.Warn().Err(err).Msg("corona/keygen: malformed wire envelope")
		return
	}
	if s.identityStore != nil {
		if err := s.identityStore.VerifyWireMessage(&wire); err != nil {
			s.logger.Warn().Err(err).Str("sender", wire.SenderNodeID).Msg("corona/keygen: rejected unauthenticated wire message")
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
	senderPos, ok := s.byNode[senderNode]
	if !ok {
		return
	}
	if err := accept(senderPos, wire.Body); err != nil {
		s.fail(err)
	}
}

func (s *coronaKeygenSession) acceptBroadcast(senderPos int, payload []byte) error {
	var bc coronaDKGBroadcast
	if err := cbor.Unmarshal(payload, &bc); err != nil {
		return fmt.Errorf("corona/keygen: unmarshal broadcast from %d: %w", senderPos, err)
	}
	if bc.From != senderPos {
		return fmt.Errorf("corona/keygen: broadcast sender mismatch (%d != %d)", bc.From, senderPos)
	}
	s.mu.Lock()
	if !s.done {
		s.broadcasts[senderPos] = &bc
	}
	s.mu.Unlock()
	s.tryFinalize()
	return nil
}

func (s *coronaKeygenSession) acceptDirect(senderPos int, payload []byte) error {
	var dir coronaDKGDirect
	if err := cbor.Unmarshal(payload, &dir); err != nil {
		return fmt.Errorf("corona/keygen: unmarshal direct from %d: %w", senderPos, err)
	}
	if dir.From != senderPos || dir.To != s.position {
		return fmt.Errorf("corona/keygen: direct share routing mismatch (from=%d/%d to=%d/%d)", dir.From, senderPos, dir.To, s.position)
	}
	s.mu.Lock()
	if !s.done {
		s.directs[senderPos] = &dir
	}
	s.mu.Unlock()
	s.tryFinalize()
	return nil
}

func (s *coronaKeygenSession) tryFinalize() {
	s.mu.Lock()
	if s.done || len(s.broadcasts) < s.total || len(s.directs) < s.total {
		s.mu.Unlock()
		return
	}
	s.done = true
	bcs := make(map[int]*coronaDKGBroadcast, len(s.broadcasts))
	for k, v := range s.broadcasts {
		bcs[k] = v
	}
	dirs := make(map[int]*coronaDKGDirect, len(s.directs))
	for k, v := range s.directs {
		dirs[k] = v
	}
	s.mu.Unlock()

	stored, gkBytes, err := s.dkg.Round2(bcs, dirs)
	if err != nil {
		s.fail(err)
		return
	}
	defer stored.Zeroize()

	var saveErr error
	withSecretErasure(func() {
		blob, err := MarshalCoronaShare(stored)
		if err != nil {
			saveErr = err
			return
		}
		defer func() {
			for i := range blob {
				blob[i] = 0
			}
		}()
		shareKey := OrgScopedKey(s.orgID, CoronaShareKey(s.walletID))
		if err := s.kvstore.Put(shareKey, blob); err != nil {
			saveErr = fmt.Errorf("corona/keygen: persist share in ZapDB: %w", err)
		}
	})
	if saveErr != nil {
		s.fail(saveErr)
		return
	}

	if s.keyinfoStore != nil {
		peerIDs := make([]string, len(s.ordered))
		for i, id := range s.ordered {
			peerIDs[i] = extractNodeID(string(id))
		}
		// keyinfo.KeyInfo.Threshold uses polynomial degree (t - 1) matching
		// CGGMP21/FROST convention so len(signers) >= Threshold+1 checks t.
		deg := s.threshold - 1
		if deg < 0 {
			deg = 0
		}
		if err := s.keyinfoStore.Save(s.walletID, &keyinfo.KeyInfo{
			ParticipantPeerIDs: peerIDs,
			Threshold:          deg,
			Version:            0,
		}); err != nil {
			s.logger.Warn().Err(err).Str("walletID", s.walletID).Msg("corona/keygen: save keyinfo warning")
		}
	}

	s.mu.Lock()
	s.pubKey = append([]byte(nil), gkBytes...)
	s.mu.Unlock()

	s.complete(hex.EncodeToString(gkBytes))
}

func (s *coronaKeygenSession) complete(pubKeyHex string) {
	select {
	case s.externalFinishChan <- pubKeyHex:
	default:
	}
	select {
	case s.finishCh <- true:
	default:
	}
}

func (s *coronaKeygenSession) fail(err error) {
	select {
	case s.errCh <- err:
	default:
	}
	s.complete("")
}

func (s *coronaKeygenSession) cleanup() {
	for _, sub := range s.subscriberList {
		if sub != nil {
			_ = sub.Unsubscribe()
		}
	}
	if s.processing != nil {
		s.processing.stop()
	}
}

// ============================================================================
// Corona Two-Round Threshold Signing Session
// ============================================================================

type coronaSignEnvelope struct {
	Round  uint8  `cbor:"r"`
	Body   []byte `cbor:"b"`
}

type coronaSigningSession struct {
	session

	signer        *coronaSignParty
	stored        *CoronaStoredShare
	signerIndices []int
	byNode        map[string]int
	useBroadcast  bool

	mu        sync.Mutex
	r1Msgs    map[int]*coronaSignRound1Wire
	r2Msgs    map[int]*coronaSignRound2Wire
	r2Sent    bool
	signature []byte
	done      bool
}

func newCoronaSigningSession(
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
	useBroadcast bool,
	orgID string,
) (*coronaSigningSession, error) {
	var stored *CoronaStoredShare
	var loadErr error
	withSecretErasure(func() {
		raw, err := GetKeyShareWithFallback(kv, orgID, CoronaShareKey(walletID))
		if err != nil {
			loadErr = fmt.Errorf("corona/sign: load share from ZapDB: %w", err)
			return
		}
		defer func() {
			for i := range raw {
				raw[i] = 0
			}
		}()
		stored, err = UnmarshalCoronaShare(raw)
		if err != nil {
			loadErr = err
		}
	})
	if loadErr != nil {
		return nil, loadErr
	}

	// Map each committee node ID to its persisted Corona index (0..n-1).
	indexByNode := make(map[string]int, len(stored.PartyIDs))
	for i, nodeID := range stored.PartyIDs {
		indexByNode[nodeID] = i
	}

	// Resolve active signer indices from signerIDs.
	signerIndices := make([]int, 0, len(signerIDs))
	seen := make(map[int]bool, len(signerIDs))
	for _, pid := range signerIDs {
		nodeID := extractNodeID(string(pid))
		idx, ok := indexByNode[nodeID]
		if !ok {
			stored.Zeroize()
			return nil, fmt.Errorf("corona/sign: signer %s not in committee for wallet %s", nodeID, walletID)
		}
		if !seen[idx] {
			seen[idx] = true
			signerIndices = append(signerIndices, idx)
		}
	}

	signer, err := newCoronaSignParty(stored, sessionID, signerIndices, message)
	if err != nil {
		stored.Zeroize()
		return nil, err
	}

	return &coronaSigningSession{
		session: session{
			walletID:           walletID,
			sessionID:          sessionID,
			orgID:              orgID,
			pubSub:             pubSub,
			selfPartyID:        selfPartyID,
			partyIDs:           signerIDs,
			subscriberList:     []messaging.Subscription{},
			rounds:             2,
			outCh:              make(chan msg, 16),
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
					return fmt.Sprintf("sign:broadcast:corona:%s", sessionID)
				},
				ComposeDirectTopic: func(nodeID string) string {
					return fmt.Sprintf("sign:direct:corona:%s:%s", nodeID, sessionID)
				},
			},
			identityStore: identityStore,
		},
		signer:        signer,
		stored:        stored,
		signerIndices: signer.signerIndices,
		byNode:        indexByNode,
		useBroadcast:  useBroadcast,
		r1Msgs:        make(map[int]*coronaSignRound1Wire, len(signer.signerIndices)),
		r2Msgs:        make(map[int]*coronaSignRound2Wire, len(signer.signerIndices)),
	}, nil
}

// ListenToIncomingMessageAsync subscribes before Init() so no Round 1 message
// from a faster peer can be missed.
func (s *coronaSigningSession) ListenToIncomingMessageAsync() {
	broadcastTopic := s.topicComposer.ComposeBroadcastTopic()
	sub, err := s.pubSub.Subscribe(broadcastTopic, func(m *nats.Msg) {
		s.onInbound(m.Data)
	})
	if err != nil {
		s.fail(fmt.Errorf("corona/sign: subscribe broadcast: %w", err))
		return
	}
	s.subscriberList = append(s.subscriberList, sub)
}

func (s *coronaSigningSession) Init() {
	r1, err := s.signer.Round1()
	if err != nil {
		s.fail(fmt.Errorf("corona/sign: round1: %w", err))
		return
	}

	s.mu.Lock()
	s.r1Msgs[s.stored.Index] = r1
	s.mu.Unlock()

	body, err := cbor.Marshal(r1)
	if err != nil {
		s.fail(fmt.Errorf("corona/sign: marshal r1: %w", err))
		return
	}
	env, err := cbor.Marshal(coronaSignEnvelope{Round: 1, Body: body})
	if err != nil {
		s.fail(fmt.Errorf("corona/sign: marshal r1 env: %w", err))
		return
	}
	s.outCh <- msg{
		FromPartyID: s.selfPartyID,
		IsBroadcast: true,
		Data:        env,
	}

	s.tryAdvance()
}

func (s *coronaSigningSession) ProcessOutboundMessage() {
	for {
		select {
		case m := <-s.outCh:
			s.sendMsg(&types.Message{
				SessionID:   s.sessionID,
				SenderID:    string(m.FromPartyID),
				IsBroadcast: true,
				Body:        m.Data,
			})
		case <-s.finishCh:
			s.cleanup()
			return
		}
	}
}

func (s *coronaSigningSession) WaitForFinish() string {
	return <-s.externalFinishChan
}

func (s *coronaSigningSession) ErrChan() <-chan error {
	return s.errCh
}

func (s *coronaSigningSession) GetSignature() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.signature...)
}

func (s *coronaSigningSession) onInbound(raw []byte) {
	var wire types.Message
	if err := encoding.JsonBytesToStruct(raw, &wire); err != nil {
		return
	}
	if s.identityStore != nil {
		if err := s.identityStore.VerifyWireMessage(&wire); err != nil {
			s.logger.Warn().Err(err).Str("sender", wire.SenderNodeID).Msg("corona/sign: rejected unauthenticated wire message")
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

	var env coronaSignEnvelope
	if err := cbor.Unmarshal(wire.Body, &env); err != nil {
		return
	}

	switch env.Round {
	case 1:
		var r1 coronaSignRound1Wire
		if err := cbor.Unmarshal(env.Body, &r1); err != nil {
			s.fail(fmt.Errorf("corona/sign: unmarshal r1 from %d: %w", senderIdx, err))
			return
		}
		if r1.PartyIndex != senderIdx {
			s.fail(fmt.Errorf("corona/sign: r1 sender mismatch (%d != %d)", r1.PartyIndex, senderIdx))
			return
		}
		s.mu.Lock()
		if !s.done {
			s.r1Msgs[senderIdx] = &r1
		}
		s.mu.Unlock()
		s.tryAdvance()

	case 2:
		var r2 coronaSignRound2Wire
		if err := cbor.Unmarshal(env.Body, &r2); err != nil {
			s.fail(fmt.Errorf("corona/sign: unmarshal r2 from %d: %w", senderIdx, err))
			return
		}
		if r2.PartyIndex != senderIdx {
			s.fail(fmt.Errorf("corona/sign: r2 sender mismatch (%d != %d)", r2.PartyIndex, senderIdx))
			return
		}
		s.mu.Lock()
		if !s.done {
			s.r2Msgs[senderIdx] = &r2
		}
		s.mu.Unlock()
		s.tryAdvance()
	}
}

func (s *coronaSigningSession) tryAdvance() {
	// Step 1: Check if all Round 1 messages have arrived and we haven't emitted Round 2 yet.
	s.mu.Lock()
	if s.done {
		s.mu.Unlock()
		return
	}
	needR2 := !s.r2Sent && len(s.r1Msgs) >= len(s.signerIndices)
	var r1Copy map[int]*coronaSignRound1Wire
	if needR2 {
		// Ensure every expected signer index is present.
		allPresent := true
		for _, idx := range s.signerIndices {
			if _, ok := s.r1Msgs[idx]; !ok {
				allPresent = false
				break
			}
		}
		if allPresent {
			s.r2Sent = true
			r1Copy = make(map[int]*coronaSignRound1Wire, len(s.signerIndices))
			for _, idx := range s.signerIndices {
				r1Copy[idx] = s.r1Msgs[idx]
			}
		} else {
			needR2 = false
		}
	}
	s.mu.Unlock()

	if needR2 {
		r2, err := s.signer.Round2(r1Copy)
		if err != nil {
			s.fail(err)
			return
		}
		s.mu.Lock()
		s.r2Msgs[s.stored.Index] = r2
		s.mu.Unlock()

		body, err := cbor.Marshal(r2)
		if err != nil {
			s.fail(fmt.Errorf("corona/sign: marshal r2: %w", err))
			return
		}
		env, err := cbor.Marshal(coronaSignEnvelope{Round: 2, Body: body})
		if err != nil {
			s.fail(fmt.Errorf("corona/sign: marshal r2 env: %w", err))
			return
		}
		s.outCh <- msg{
			FromPartyID: s.selfPartyID,
			IsBroadcast: true,
			Data:        env,
		}
	}

	// Step 2: Check if all Round 2 messages have arrived AND we finished our own Round 2.
	s.mu.Lock()
	if s.done || !s.r2Sent || len(s.r2Msgs) < len(s.signerIndices) {
		s.mu.Unlock()
		return
	}
	for _, idx := range s.signerIndices {
		if _, ok := s.r2Msgs[idx]; !ok {
			s.mu.Unlock()
			return
		}
	}
	s.done = true
	r2Copy := make(map[int]*coronaSignRound2Wire, len(s.signerIndices))
	for _, idx := range s.signerIndices {
		r2Copy[idx] = s.r2Msgs[idx]
	}
	s.mu.Unlock()

	sigBytes, err := s.signer.Finalize(r2Copy)
	if err != nil {
		s.fail(err)
		return
	}

	s.mu.Lock()
	s.signature = append([]byte(nil), sigBytes...)
	s.mu.Unlock()

	// Publish signing result event to the wallet's signing result topic.
	if s.resultQueue != nil {
		resEvent := event.SigningResultEvent{
			ResultType:          event.ResultTypeSuccess,
			NetworkInternalCode: string(types.NetworkCorona),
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

func (s *coronaSigningSession) complete(sigHex string) {
	select {
	case s.externalFinishChan <- sigHex:
	default:
	}
	select {
	case s.finishCh <- true:
	default:
	}
}

func (s *coronaSigningSession) fail(err error) {
	select {
	case s.errCh <- err:
	default:
	}
	s.complete("")
}

func (s *coronaSigningSession) cleanup() {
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
