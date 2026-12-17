// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

package eventconsumer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go"

	"lux.network/mpc/pkg/logger"
	"lux.network/mpc/pkg/mpc"
	"lux.network/mpc/pkg/types"
)

// handleSigningEventPQ handles signing events for native post-quantum schemes:
// Corona (Module-LWE), Pulsar-65 (threshold FIPS 204 ML-DSA-65), and Magnetar
// (FIPS 205 SLH-DSA). Uses subscribe-before-worker-init ordering.
func (ec *eventConsumer) handleSigningEventPQ(msg *types.SignTxMessage, natMsg *nats.Msg) {
	if ec.checkDuplicateSession(msg.OrgID, msg.WalletID, msg.TxID) {
		duplicateErr := fmt.Errorf("duplicate signing request detected for walletID=%s txID=%s", msg.WalletID, msg.TxID)
		ec.handleSigningSessionError(
			msg.WalletID,
			msg.TxID,
			msg.NetworkInternalCode,
			duplicateErr,
			"Duplicate session",
			natMsg,
		)
		return
	}

	keyInfo, err := ec.keyinfoStore.Get(msg.WalletID)
	if err != nil {
		ec.handleSigningSessionError(
			msg.WalletID,
			msg.TxID,
			msg.NetworkInternalCode,
			err,
			"Failed to get key info",
			natMsg,
		)
		return
	}

	var session mpc.PQSignSession
	switch msg.KeyType {
	case types.KeyTypeCorona:
		session, err = ec.node.CreateCoronaSignSession(
			msg.TxID,
			msg.WalletID,
			msg.Tx,
			keyInfo.ParticipantPeerIDs,
			ec.signingResultQueue,
			false,
			msg.OrgID,
		)
	case types.KeyTypePulsar:
		session, err = ec.node.CreatePulsarSignSession(
			msg.TxID,
			msg.WalletID,
			msg.Tx,
			keyInfo.ParticipantPeerIDs,
			ec.signingResultQueue,
			msg.OrgID,
		)
	case types.KeyTypeMagnetar:
		session, err = ec.node.CreateMagnetarSignSession(
			msg.TxID,
			msg.WalletID,
			msg.Tx,
			keyInfo.ParticipantPeerIDs,
			ec.signingResultQueue,
			msg.OrgID,
		)
	default:
		err = fmt.Errorf("unsupported PQ key type: %s", msg.KeyType)
	}
	if err != nil {
		if errors.Is(err, mpc.ErrNotInParticipantList) {
			logger.Info("Node is not in participant list for this PQ wallet, skipping signing",
				"walletID", msg.WalletID,
				"txID", msg.TxID,
				"keyType", msg.KeyType,
				"nodeID", ec.node.ID(),
			)
			return
		}
		logger.Error("Failed to create PQ signing session", err, "keyType", msg.KeyType)
		ec.handleSigningSessionError(
			msg.WalletID,
			msg.TxID,
			msg.NetworkInternalCode,
			err,
			"Failed to create PQ signing session",
			natMsg,
		)
		return
	}

	ec.addSession(msg.OrgID, msg.WalletID, msg.TxID)

	ctx, done := context.WithCancel(context.Background())

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case err := <-session.ErrChan():
				if err != nil {
					ec.handleSigningSessionError(
						msg.WalletID,
						msg.TxID,
						msg.NetworkInternalCode,
						err,
						"Failed to sign PQ tx",
						natMsg,
					)
					done()
					return
				}
			}
		}
	}()

	// Subscribe BEFORE Init() so no peer's Round 1 message arrives prior to subscription.
	session.ListenToIncomingMessageAsync()
	time.Sleep(DefaultSessionStartupDelay * time.Millisecond)

	session.Init()
	go session.ProcessOutboundMessage()

	go func() {
		logger.Info("Waiting for PQ signing session to finish",
			"scheme", msg.KeyType, "sessionID", msg.TxID, "walletID", msg.WalletID)
		result := session.WaitForFinish()
		done()
		ec.sendReplyToRemoveMsg(natMsg)
		logger.Info("PQ signing session completed",
			"scheme", msg.KeyType, "sessionID", msg.TxID, "hasSig", result != "")
	}()
}
