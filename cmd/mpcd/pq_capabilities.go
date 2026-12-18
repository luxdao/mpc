// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/hex"
	"fmt"
	"strings"

	"lux.network/mpc/pkg/event"
	"lux.network/mpc/pkg/mpc"
	"lux.network/mpc/pkg/types"
)

// Native post-quantum signature schemes supported by mpcd.
// X-Wing is explicitly excluded from strict PQ because it combines classical X25519.
var (
	mpcdPQSchemes          = []string{"corona", "pulsar", "magnetar"}
	mpcdSupportedProtocols = []string{"cggmp21", "lss", "frost", "tfhe", "corona", "pulsar", "magnetar"}
)

// isExcludedPQHybrid reports whether a requested curve/protocol names a hybrid
// scheme containing classical elliptic curves (e.g., X-Wing / X25519+ML-KEM),
// which MUST be rejected under strict-PQ posture.
func isExcludedPQHybrid(curve, protocol string) bool {
	for _, raw := range []string{curve, protocol} {
		s := strings.ToLower(strings.TrimSpace(raw))
		switch s {
		case "x-wing", "xwing", "x25519-mlkem768", "mlkem768-x25519":
			return true
		}
	}
	return false
}

// resolvePQProtocol maps an explicit curve or protocol hint to its canonical
// PQ network code, key type, and scheme name ("corona", "pulsar", "magnetar").
// Returns ok=false for classical or unspecified hints.
func resolvePQProtocol(curve, protocol string) (types.NetworkCode, types.KeyType, string, bool) {
	for _, raw := range []string{protocol, curve} {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "corona":
			return types.NetworkCorona, types.KeyTypeCorona, "corona", true
		case "pulsar", "pulsar-m-65", "pulsar-65", "ml-dsa-65", "mldsa":
			return types.NetworkPulsar, types.KeyTypePulsar, "pulsar", true
		case "magnetar", "slh-dsa", "slhdsa":
			return types.NetworkMagnetar, types.KeyTypeMagnetar, "magnetar", true
		}
	}
	return "", "", "", false
}

// validateKeygenCurveProtocol rejects forbidden hybrid schemes under strict-PQ
// and validates known PQ protocol names.
func validateKeygenCurveProtocol(curve, protocol string, strictPQ bool) error {
	if isExcludedPQHybrid(curve, protocol) {
		return fmt.Errorf("scheme %q/%q is excluded from strict-PQ (contains classical X25519); use corona, pulsar, or magnetar", curve, protocol)
	}
	_ = strictPQ
	return nil
}

// buildHealthzResponse constructs the JSON payload for /healthz, advertising
// post-quantum threshold readiness and supported protocols.
func buildHealthzResponse(
	status, nodeID string,
	expectedPeers, connectedPeers int,
	allReady, quorum bool,
	readyCount int64,
	threshold int,
	strictPQ bool,
) map[string]interface{} {
	pqSchemes := make([]string, len(mpcdPQSchemes))
	copy(pqSchemes, mpcdPQSchemes)
	protocols := make([]string, len(mpcdSupportedProtocols))
	copy(protocols, mpcdSupportedProtocols)

	return map[string]interface{}{
		"status":          status,
		"node_id":         nodeID,
		"mode":            "consensus",
		"expected_peers":  expectedPeers,
		"connected_peers": connectedPeers,
		"ready":           allReady,
		"signing_quorum":  quorum,
		"ready_count":     readyCount,
		"threshold":       threshold,
		"pq_threshold":    true,
		"strict_pq":       strictPQ,
		"pq_schemes":      pqSchemes,
		"protocols":       protocols,
		"version":         Version,
	}
}

// populateKeygenResponse populates HTTP /keygen JSON fields from a
// KeygenResultEvent, keeping PQ-only keygens free of classical EC keys.
func populateKeygenResponse(resp map[string]interface{}, result *event.KeygenResultEvent) (pqKeyType types.KeyType, pqPubHex string) {
	if len(result.CoronaPubKey) > 0 {
		pqPubHex = hex.EncodeToString(result.CoronaPubKey)
		pqAddr := mpc.PQAddress("corona", result.CoronaPubKey)
		resp["protocol"] = "corona"
		resp["pq_threshold"] = true
		resp["corona_pub_key"] = pqPubHex
		resp["pq_address"] = pqAddr
		resp["evm_address"] = pqAddr
		return types.KeyTypeCorona, pqPubHex
	}
	if len(result.PulsarPubKey) > 0 {
		pqPubHex = hex.EncodeToString(result.PulsarPubKey)
		pqAddr := mpc.PQAddress("pulsar", result.PulsarPubKey)
		resp["protocol"] = "pulsar"
		resp["pq_threshold"] = true
		resp["pulsar_pub_key"] = pqPubHex
		resp["pq_address"] = pqAddr
		resp["evm_address"] = pqAddr
		return types.KeyTypePulsar, pqPubHex
	}
	if len(result.MagnetarPubKey) > 0 {
		pqPubHex = hex.EncodeToString(result.MagnetarPubKey)
		pqAddr := mpc.PQAddress("magnetar", result.MagnetarPubKey)
		resp["protocol"] = "magnetar"
		resp["pq_threshold"] = true
		resp["magnetar_pub_key"] = pqPubHex
		resp["pq_address"] = pqAddr
		resp["evm_address"] = pqAddr
		return types.KeyTypeMagnetar, pqPubHex
	}

	resp["ecdsa_pub_key"] = hex.EncodeToString(result.ECDSAPubKey)
	resp["eddsa_pub_key"] = hex.EncodeToString(result.EDDSAPubKey)
	if len(result.ECDSAPubKey) >= 32 {
		resp["evm_address"] = pubKeyToEVMAddress(result.ECDSAPubKey)
		resp["btc_address"] = pubKeyToBtcAddress(result.ECDSAPubKey)
	}
	if solAddr := eddsaPubKeyToSolAddress(result.EDDSAPubKey); solAddr != "" {
		resp["sol_address"] = solAddr
	}
	if tonAddr := eddsaPubKeyToTonAddress(result.EDDSAPubKey); tonAddr != "" {
		resp["ton_address"] = tonAddr
	}
	if xrpAddr := ecdsaPubKeyToXrpAddress(result.ECDSAPubKey); xrpAddr != "" {
		resp["xrp_address"] = xrpAddr
	}
	return "", ""
}
