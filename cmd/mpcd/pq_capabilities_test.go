// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/hex"
	"slices"
	"testing"

	"lux.network/mpc/pkg/event"
	"lux.network/mpc/pkg/types"
)

func TestHealthzResponse_ReportsAllPQSchemesAndNoXWing(t *testing.T) {
	resp := buildHealthzResponse("healthy", "mpc-node-0", 2, 2, true, true, 3, 2, true)
	if resp["pq_threshold"] != true {
		t.Fatalf("pq_threshold = %v, want true", resp["pq_threshold"])
	}
	if resp["strict_pq"] != true {
		t.Fatalf("strict_pq = %v, want true", resp["strict_pq"])
	}

	pqSchemes, ok := resp["pq_schemes"].([]string)
	if !ok {
		t.Fatalf("pq_schemes has unexpected type %T", resp["pq_schemes"])
	}
	for _, want := range []string{"corona", "pulsar", "magnetar"} {
		if !slices.Contains(pqSchemes, want) {
			t.Errorf("pq_schemes %v missing %q", pqSchemes, want)
		}
	}

	protocols, ok := resp["protocols"].([]string)
	if !ok {
		t.Fatalf("protocols has unexpected type %T", resp["protocols"])
	}
	for _, want := range []string{"cggmp21", "lss", "frost", "tfhe", "corona", "pulsar", "magnetar"} {
		if !slices.Contains(protocols, want) {
			t.Errorf("protocols %v missing %q", protocols, want)
		}
	}
	for _, forbidden := range []string{"x-wing", "xwing", "x25519-mlkem768"} {
		if slices.Contains(protocols, forbidden) || slices.Contains(pqSchemes, forbidden) {
			t.Errorf("forbidden hybrid scheme %q exposed in healthz", forbidden)
		}
	}
}

func TestResolvePQProtocol_AndExcludeXWing(t *testing.T) {
	for _, bad := range []string{"x-wing", "X-Wing", "xwing", "x25519-mlkem768"} {
		if !isExcludedPQHybrid(bad, "") {
			t.Errorf("expected %q to be excluded under strict-PQ", bad)
		}
		if err := validateKeygenCurveProtocol(bad, "", true); err == nil {
			t.Errorf("validateKeygenCurveProtocol(%q) = nil, want error", bad)
		}
	}

	cases := []struct {
		curve, proto string
		wantNet      types.NetworkCode
		wantKT       types.KeyType
		wantScheme   string
	}{
		{"corona", "", types.NetworkCorona, types.KeyTypeCorona, "corona"},
		{"", "corona", types.NetworkCorona, types.KeyTypeCorona, "corona"},
		{"pulsar", "", types.NetworkPulsar, types.KeyTypePulsar, "pulsar"},
		{"", "pulsar-m-65", types.NetworkPulsar, types.KeyTypePulsar, "pulsar"},
		{"", "pulsar-65", types.NetworkPulsar, types.KeyTypePulsar, "pulsar"},
		{"magnetar", "", types.NetworkMagnetar, types.KeyTypeMagnetar, "magnetar"},
		{"", "magnetar", types.NetworkMagnetar, types.KeyTypeMagnetar, "magnetar"},
	}
	for _, tc := range cases {
		netCode, kt, scheme, ok := resolvePQProtocol(tc.curve, tc.proto)
		if !ok {
			t.Fatalf("resolvePQProtocol(%q,%q) = !ok, want ok", tc.curve, tc.proto)
		}
		if netCode != tc.wantNet || kt != tc.wantKT || scheme != tc.wantScheme {
			t.Errorf("resolvePQProtocol(%q,%q) = (%s,%s,%s), want (%s,%s,%s)",
				tc.curve, tc.proto, netCode, kt, scheme, tc.wantNet, tc.wantKT, tc.wantScheme)
		}
	}
}

func TestPopulateKeygenResponse_PQOnlyOmitsClassicalKeys(t *testing.T) {
	pub := []byte("PULG-synthetic-test-pubkey-bytes")
	resp := map[string]interface{}{}
	kt, pubHex := populateKeygenResponse(resp, &event.KeygenResultEvent{
		WalletID:     "w-pq-1",
		PulsarPubKey: pub,
		Protocol:     "pulsar",
		ResultType:   event.ResultTypeSuccess,
	})
	if kt != types.KeyTypePulsar {
		t.Fatalf("keyType = %q, want pulsar", kt)
	}
	if pubHex != hex.EncodeToString(pub) {
		t.Fatalf("pubHex mismatch")
	}
	if resp["protocol"] != "pulsar" || resp["pq_threshold"] != true {
		t.Fatalf("unexpected PQ metadata: %+v", resp)
	}
	if _, hasECDSA := resp["ecdsa_pub_key"]; hasECDSA {
		t.Errorf("PQ-only keygen response must not include ecdsa_pub_key")
	}
	if _, hasEdDSA := resp["eddsa_pub_key"]; hasEdDSA {
		t.Errorf("PQ-only keygen response must not include eddsa_pub_key")
	}
	if resp["pq_address"] == "" || resp["evm_address"] == "" {
		t.Errorf("expected pq_address and evm_address to be populated")
	}
}

func TestDecodeSignPayload_AllowsPQArbitraryLengths(t *testing.T) {
	for _, netCode := range []types.NetworkCode{types.NetworkCorona, types.NetworkPulsar, types.NetworkMagnetar} {
		msgHex := hex.EncodeToString([]byte("arbitrary-length-pq-bridge-message-payload"))
		got, err := decodeSignPayload(netCode, msgHex)
		if err != nil {
			t.Fatalf("decodeSignPayload(%s): %v", netCode, err)
		}
		if string(got) != "arbitrary-length-pq-bridge-message-payload" {
			t.Fatalf("payload mismatch for %s", netCode)
		}
	}
}
