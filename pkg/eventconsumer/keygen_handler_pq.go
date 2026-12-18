// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

package eventconsumer

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"lux.network/mpc/pkg/mpc"
)

// PQKeyGenTimeOut bounds Corona, Pulsar-65, and Magnetar keygen ceremonies.
const PQKeyGenTimeOut = 60 * time.Second

// normalizePQProtocol maps wire curve/protocol aliases to the canonical PQ
// scheme name ("corona", "pulsar", or "magnetar"). Returns "" for classical
// or unspecified requests. X-Wing is explicitly excluded from strict PQ.
func normalizePQProtocol(curve, protocol string) string {
	for _, raw := range []string{protocol, curve} {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "corona":
			return "corona"
		case "pulsar", "pulsar-m-65", "pulsar-65", "ml-dsa-65", "mldsa":
			return "pulsar"
		case "magnetar", "slh-dsa", "slhdsa":
			return "magnetar"
		}
	}
	return ""
}

// runPQKeygen executes a native post-quantum keygen ceremony ("corona",
// "pulsar", or "magnetar") with ZERO classical EC keygen.
//
// Ordering invariant (subscribe-before-worker-init):
// ListenToIncomingMessageAsync() is invoked strictly before Init(), so the
// local node is already subscribed on broadcast/direct topics before any
// Round 1 peer message can arrive.
func (ec *eventConsumer) runPQKeygen(ctx context.Context, scheme, orgID, walletID string) ([]byte, error) {
	var (
		session mpc.PQKeygenSession
		err     error
	)
	switch scheme {
	case "corona":
		session, err = ec.node.CreateCoronaKeyGenSession(walletID, ec.mpcThreshold, ec.genKeyResultQueue, orgID)
	case "pulsar":
		session, err = ec.node.CreatePulsarKeyGenSession(walletID, ec.mpcThreshold, ec.genKeyResultQueue, orgID)
	case "magnetar":
		session, err = ec.node.CreateMagnetarKeyGenSession(walletID, ec.mpcThreshold, ec.genKeyResultQueue, orgID)
	default:
		return nil, fmt.Errorf("unsupported PQ keygen scheme %q", scheme)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create %s keygen session: %w", scheme, err)
	}

	monitorCtx, done := context.WithCancel(ctx)
	defer done()

	errorChan := make(chan error, 1)
	go func() {
		select {
		case <-monitorCtx.Done():
			return
		case err := <-session.ErrChan():
			if err != nil {
				select {
				case errorChan <- err:
				default:
				}
			}
		}
	}()

	// Subscribe BEFORE Init() and synchronize peers via readyBarrier so no
	// Round 1 message races ahead of subscription on slower nodes.
	barrier := startReadyBarrier(ec.pubsub, scheme, walletID, ec.node.ID(), ec.node.ExpectedParticipants())
	defer barrier.Close()

	session.ListenToIncomingMessageAsync()
	barrier.Wait(ctx, keygenReadyBarrierTimeout)

	session.Init()
	go session.ProcessOutboundMessage()

	completionChan := make(chan string, 1)
	go func() {
		completionChan <- session.WaitForFinish()
	}()

	select {
	case pubKeyHex := <-completionChan:
		if pubKeyHex == "" {
			select {
			case err := <-errorChan:
				return nil, fmt.Errorf("%s keygen error: %w", scheme, err)
			default:
			}
			return nil, fmt.Errorf("%s keygen produced no public key", scheme)
		}
		pubKey, err := hex.DecodeString(pubKeyHex)
		if err != nil {
			return nil, fmt.Errorf("%s keygen returned malformed public key: %w", scheme, err)
		}
		return pubKey, nil

	case err := <-errorChan:
		return nil, fmt.Errorf("%s keygen error: %w", scheme, err)

	case <-ctx.Done():
		return nil, fmt.Errorf("%s keygen timed out after %v", scheme, PQKeyGenTimeOut)
	}
}
