// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

// Node entry points for native post-quantum threshold ceremonies:
//   - Corona (Module-LWE threshold signatures, Corona-SHA3)
//   - Pulsar-65 (LP-4015 threshold FIPS 204 ML-DSA-65 via Mithril RSS)
//   - Magnetar (FIPS 205 SLH-DSA SHAKE-192s)
package mpc

import (
	"fmt"

	"lux.network/mpc/pkg/messaging"
)

// requiredSignersFromDegree converts the daemon's polynomial-degree threshold
// (mpc_threshold = signersRequired - 1) to the 1-indexed signer quorum count t.
func requiredSignersFromDegree(degree, total int) int {
	t := degree + 1
	if t < 1 {
		t = 1
	}
	if t > total {
		t = total
	}
	return t
}

// CreateCoronaKeyGenSession starts a dealerless Corona Module-LWE DKG session
// across all ready peers. threshold is the polynomial degree (signersRequired - 1),
// matching CreateKeyGenSession / CreateEdDSAKeyGenSession.
func (p *Node) CreateCoronaKeyGenSession(
	walletID string,
	threshold int,
	resultQueue messaging.MessageQueue,
	orgID string,
) (CoronaKeygenSession, error) {
	if !p.peerRegistry.ArePeersReady() {
		return nil, fmt.Errorf(
			"peers are not ready yet. ready: %d, expected: %d",
			p.peerRegistry.GetReadyPeersCount(),
			len(p.peerIDs)+1,
		)
	}

	readyPeerIDs := p.peerRegistry.GetReadyPeersIncludeSelf()
	selfPartyID, allPartyIDs := p.generatePartyIDs(PurposeKeygen, readyPeerIDs, 0)
	reqSigners := requiredSignersFromDegree(threshold, len(allPartyIDs))

	return newCoronaKeygenSession(
		walletID,
		p.pubSub,
		selfPartyID,
		allPartyIDs,
		reqSigners,
		p.kvstore,
		p.keyinfoStore,
		resultQueue,
		p.identityStore,
		orgID,
	)
}

// CreateCoronaSignSession starts a 2-round Corona Module-LWE threshold signing
// session across signerPeerIDs (any t-of-n subset).
func (p *Node) CreateCoronaSignSession(
	sessionID string,
	walletID string,
	message []byte,
	signerPeerIDs []string,
	resultQueue messaging.MessageQueue,
	useBroadcast bool,
	orgID string,
) (CoronaSignSession, error) {
	keyInfo, err := p.keyinfoStore.Get(walletID)
	if err != nil {
		return nil, fmt.Errorf("failed to get key info: %w", err)
	}
	if len(signerPeerIDs) < keyInfo.Threshold+1 {
		return nil, ErrNotEnoughParticipants
	}
	if !contains(signerPeerIDs, p.nodeID) {
		return nil, ErrNotInParticipantList
	}

	selfPartyID, signerPartyIDs := p.generatePartyIDs(PurposeKeygen, signerPeerIDs, 0)
	return newCoronaSigningSession(
		sessionID,
		walletID,
		message,
		p.pubSub,
		selfPartyID,
		signerPartyIDs,
		p.kvstore,
		p.keyinfoStore,
		resultQueue,
		p.identityStore,
		useBroadcast,
		orgID,
	)
}

// CreatePulsarKeyGenSession starts a dealerless Pulsar-65 (LP-4015 threshold
// FIPS 204 ML-DSA-65) keygen session across all ready peers.
func (p *Node) CreatePulsarKeyGenSession(
	walletID string,
	threshold int,
	resultQueue messaging.MessageQueue,
	orgID string,
) (PQKeygenSession, error) {
	if !p.peerRegistry.ArePeersReady() {
		return nil, fmt.Errorf(
			"peers are not ready yet. ready: %d, expected: %d",
			p.peerRegistry.GetReadyPeersCount(),
			len(p.peerIDs)+1,
		)
	}

	readyPeerIDs := p.peerRegistry.GetReadyPeersIncludeSelf()
	selfPartyID, allPartyIDs := p.generatePartyIDs(PurposeKeygen, readyPeerIDs, 0)
	reqSigners := requiredSignersFromDegree(threshold, len(allPartyIDs))
	if reqSigners < 2 {
		reqSigners = 2
	}

	return newPulsarKeygenSession(
		walletID,
		p.pubSub,
		selfPartyID,
		allPartyIDs,
		reqSigners,
		p.kvstore,
		p.keyinfoStore,
		resultQueue,
		p.identityStore,
		orgID,
	)
}

// CreatePulsarSignSession starts a no-reconstruct Pulsar-65 threshold FIPS 204
// ML-DSA-65 signing session across signerPeerIDs.
func (p *Node) CreatePulsarSignSession(
	sessionID string,
	walletID string,
	message []byte,
	signerPeerIDs []string,
	resultQueue messaging.MessageQueue,
	orgID string,
) (PQSignSession, error) {
	keyInfo, err := p.keyinfoStore.Get(walletID)
	if err != nil {
		return nil, fmt.Errorf("failed to get key info: %w", err)
	}
	if len(signerPeerIDs) < keyInfo.Threshold+1 {
		return nil, ErrNotEnoughParticipants
	}
	if !contains(signerPeerIDs, p.nodeID) {
		return nil, ErrNotInParticipantList
	}

	selfPartyID, signerPartyIDs := p.generatePartyIDs(PurposeKeygen, signerPeerIDs, 0)
	return newPulsarSigningSession(
		sessionID,
		walletID,
		message,
		p.pubSub,
		selfPartyID,
		signerPartyIDs,
		p.kvstore,
		p.keyinfoStore,
		resultQueue,
		p.identityStore,
		orgID,
	)
}

// CreateMagnetarKeyGenSession starts a Magnetar FIPS 205 SLH-DSA (SHAKE-192s)
// keygen session across all ready peers.
func (p *Node) CreateMagnetarKeyGenSession(
	walletID string,
	threshold int,
	resultQueue messaging.MessageQueue,
	orgID string,
) (PQKeygenSession, error) {
	if !p.peerRegistry.ArePeersReady() {
		return nil, fmt.Errorf(
			"peers are not ready yet. ready: %d, expected: %d",
			p.peerRegistry.GetReadyPeersCount(),
			len(p.peerIDs)+1,
		)
	}

	readyPeerIDs := p.peerRegistry.GetReadyPeersIncludeSelf()
	selfPartyID, allPartyIDs := p.generatePartyIDs(PurposeKeygen, readyPeerIDs, 0)
	reqSigners := requiredSignersFromDegree(threshold, len(allPartyIDs))

	return newMagnetarKeygenSession(
		walletID,
		p.pubSub,
		selfPartyID,
		allPartyIDs,
		reqSigners,
		p.kvstore,
		p.keyinfoStore,
		resultQueue,
		p.identityStore,
		orgID,
	)
}

// CreateMagnetarSignSession starts a quorum-gated Magnetar FIPS 205 SLH-DSA
// signing session across signerPeerIDs.
func (p *Node) CreateMagnetarSignSession(
	sessionID string,
	walletID string,
	message []byte,
	signerPeerIDs []string,
	resultQueue messaging.MessageQueue,
	orgID string,
) (PQSignSession, error) {
	keyInfo, err := p.keyinfoStore.Get(walletID)
	if err != nil {
		return nil, fmt.Errorf("failed to get key info: %w", err)
	}
	if len(signerPeerIDs) < keyInfo.Threshold+1 {
		return nil, ErrNotEnoughParticipants
	}
	if !contains(signerPeerIDs, p.nodeID) {
		return nil, ErrNotInParticipantList
	}

	selfPartyID, signerPartyIDs := p.generatePartyIDs(PurposeKeygen, signerPeerIDs, 0)
	return newMagnetarSigningSession(
		sessionID,
		walletID,
		message,
		p.pubSub,
		selfPartyID,
		signerPartyIDs,
		p.kvstore,
		p.keyinfoStore,
		resultQueue,
		p.identityStore,
		orgID,
	)
}
