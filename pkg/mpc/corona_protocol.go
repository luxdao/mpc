// Copyright (c) 2024-2026, Lux Industries Inc
// SPDX-License-Identifier: BSD-3-Clause

// Package mpc — Corona post-quantum threshold signature protocol engine.
//
// Implements dealerless t-of-n Feldman-VSS distributed key generation and
// two-round Module-LWE threshold signing compatible with github.com/luxfi/corona
// (Corona-SHA3, M=8, N=7, LogN=8, Q=0x1000000004A01, Dbar=48, Kappa=23, Xi=30,
// Nu=29). Public keys serialize in canonical CORG binary form and signatures in
// canonical CORS binary form, directly verifiable via corona/threshold.VerifyBytes.
package mpc

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sort"
	"sync"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/sha3"

	coronahash "lux.network/corona/hash"
	coronaprim "lux.network/corona/primitives"
	coronasign "lux.network/corona/sign"
	coronathreshold "lux.network/corona/threshold"
	coronautils "lux.network/corona/utils"
	"lux.network/lattice/v7/ring"
	"lux.network/lattice/v7/utils/sampling"
	"lux.network/lattice/v7/utils/structs"
	"lux.network/threshold/pkg/party"
)

const (
	coronaMatrixDomainTag   = "LUX/MPC/CORONA/CRS-A/v1"
	coronaMACKeyDomainTag   = "LUX/MPC/CORONA/MAC-KEY/v1"
	coronaAddrDomainTag     = "LUX/MPC/CORONA/ADDR/v1"
	coronaPRFKeyDomainTag   = "LUX/MPC/CORONA/PRF-KEY/v1"
	coronaMaxWorkerCap      = 4
	coronaShareFormatVer    = 1
)

var (
	coronaWorkerOnce sync.Once
	coronaWorkerSem  chan struct{}
)

// acquireCoronaWorker bounds concurrent heavy lattice NTT/Gaussian operations
// to min(GOMAXPROCS(0), coronaMaxWorkerCap) so bursty ceremonies cannot starve
// the Go scheduler or P2P transport heartbeats.
func acquireCoronaWorker() func() {
	coronaWorkerOnce.Do(func() {
		capN := runtime.GOMAXPROCS(0)
		if capN < 1 {
			capN = 1
		}
		if capN > coronaMaxWorkerCap {
			capN = coronaMaxWorkerCap
		}
		coronaWorkerSem = make(chan struct{}, capN)
	})
	coronaWorkerSem <- struct{}{}
	return func() { <-coronaWorkerSem }
}

// CoronaShareKey returns the ZapDB kvstore key for a wallet's Corona share.
func CoronaShareKey(walletID string) string {
	return fmt.Sprintf("corona:%s", walletID)
}

// coronaPositions returns the canonically sorted party IDs and their 0-based
// indices (identical on every node regardless of peer discovery order).
func coronaPositions(ids []party.ID) ([]party.ID, map[party.ID]int) {
	ordered := make([]party.ID, len(ids))
	copy(ordered, ids)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	at := make(map[party.ID]int, len(ordered))
	for i, id := range ordered {
		at[id] = i
	}
	return ordered, at
}

// coronaPositionsByNode maps raw node IDs to their 0-based Corona committee index.
func coronaPositionsByNode(ordered []party.ID) map[string]int {
	at := make(map[string]int, len(ordered))
	for i, id := range ordered {
		at[extractNodeID(string(id))] = i
	}
	return at
}

// DeriveCoronaMatrixA deterministically derives the shared public Module-LWE
// matrix A (M x N polynomials in NTT+Montgomery form) from the wallet ID and
// canonically sorted committee using Corona-SHA3.
func DeriveCoronaMatrixA(r *ring.Ring, walletID string, ordered []party.ID) (structs.Matrix[ring.Poly], error) {
	suite := coronahash.Default()
	var buf bytes.Buffer
	buf.WriteString(coronaMatrixDomainTag)
	buf.WriteByte(0)
	buf.WriteString(walletID)
	for _, id := range ordered {
		buf.WriteByte(0)
		buf.WriteString(string(id))
	}
	seed := suite.TranscriptHash(buf.Bytes())
	prng, err := sampling.NewKeyedPRNG(seed[:])
	if err != nil {
		return nil, fmt.Errorf("corona: CRS PRNG: %w", err)
	}
	uniformSampler := ring.NewUniformSampler(prng, r)
	return coronautils.SamplePolyMatrix(r, coronasign.M, coronasign.N, uniformSampler, true, true), nil
}

// CoronaPQAddress derives a deterministic 20-byte 0x-prefixed address from a
// canonical CORG Corona GroupKey blob for Lux / Hanzo / Zoo PQ custody.
func CoronaPQAddress(pubKeyBytes []byte) string {
	if len(pubKeyBytes) == 0 {
		return ""
	}
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(coronaAddrDomainTag))
	h.Write(pubKeyBytes)
	sum := h.Sum(nil)
	return "0x" + hex.EncodeToString(sum[12:])
}

// VerifyCoronaSignature verifies a canonical CORS signature against a canonical
// CORG Corona GroupKey over message using Corona-SHA3.
func VerifyCoronaSignature(pubKeyBytes, message, sigBytes []byte) bool {
	if len(pubKeyBytes) == 0 || len(sigBytes) == 0 {
		return false
	}
	return coronathreshold.VerifyBytes(pubKeyBytes, string(message), sigBytes)
}

// ============================================================================
// Persistent Key Share (ZapDB-backed CBOR format)
// ============================================================================

// CoronaStoredShare is one party's persistent threshold share persisted in
// ZapDB after Corona DKG completes. No single node ever holds the combined
// secret vector s.
type CoronaStoredShare struct {
	Version       uint16           `cbor:"v"`
	WalletID      string           `cbor:"wallet_id"`
	Index         int              `cbor:"index"`
	Total         int              `cbor:"total"`
	Threshold     int              `cbor:"threshold"` // minimum signers required (t)
	PartyIDs      []string         `cbor:"party_ids"` // canonical sorted node IDs
	GroupKeyBytes []byte           `cbor:"group_key"` // canonical CORG wire bytes
	SkShareBytes  []byte           `cbor:"sk_share"`  // Vector[ring.Poly] in NTT+MForm
	OutSeeds      map[int][]byte   `cbor:"out_seeds"` // seed_{me, j} for j in 0..n-1
	InSeeds       map[int][]byte   `cbor:"in_seeds"`  // seed_{j, me} for j in 0..n-1
	MACKeys       map[int][]byte   `cbor:"mac_keys"`  // symmetric 32-byte MAC key with peer j
}

// MarshalCoronaShare encodes a CoronaStoredShare to CBOR.
func MarshalCoronaShare(s *CoronaStoredShare) ([]byte, error) {
	if s == nil {
		return nil, errors.New("corona: nil share")
	}
	return cbor.Marshal(s)
}

// UnmarshalCoronaShare decodes and validates a CoronaStoredShare from CBOR.
func UnmarshalCoronaShare(data []byte) (*CoronaStoredShare, error) {
	var s CoronaStoredShare
	if err := cbor.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("corona: unmarshal share: %w", err)
	}
	if s.Version != coronaShareFormatVer {
		return nil, fmt.Errorf("corona: unsupported share version %d", s.Version)
	}
	if s.Total < 2 || s.Threshold < 1 || s.Threshold > s.Total {
		return nil, fmt.Errorf("corona: invalid share shape t=%d n=%d", s.Threshold, s.Total)
	}
	if s.Index < 0 || s.Index >= s.Total {
		return nil, fmt.Errorf("corona: invalid share index %d for n=%d", s.Index, s.Total)
	}
	if len(s.GroupKeyBytes) == 0 || len(s.SkShareBytes) == 0 {
		return nil, errors.New("corona: share missing group key or secret vector")
	}
	return &s, nil
}

// DecodeGroupKey reconstructs the Corona GroupKey and fresh ring Params.
func (s *CoronaStoredShare) DecodeGroupKey() (*coronathreshold.GroupKey, error) {
	var gk coronathreshold.GroupKey
	if err := gk.UnmarshalBinary(s.GroupKeyBytes); err != nil {
		return nil, fmt.Errorf("corona: decode group key: %w", err)
	}
	return &gk, nil
}

// DecodeSkShare reconstructs this party's NTT+MForm secret vector.
func (s *CoronaStoredShare) DecodeSkShare() (structs.Vector[ring.Poly], error) {
	var v structs.Vector[ring.Poly]
	if err := v.UnmarshalBinary(s.SkShareBytes); err != nil {
		return nil, fmt.Errorf("corona: decode secret share: %w", err)
	}
	if len(v) != coronasign.N {
		return nil, fmt.Errorf("corona: secret share length %d, want %d", len(v), coronasign.N)
	}
	return v, nil
}

// Zeroize overwrites sensitive byte slices in memory.
func (s *CoronaStoredShare) Zeroize() {
	if s == nil {
		return
	}
	for i := range s.SkShareBytes {
		s.SkShareBytes[i] = 0
	}
	for _, b := range s.OutSeeds {
		for i := range b {
			b[i] = 0
		}
	}
	for _, b := range s.InSeeds {
		for i := range b {
			b[i] = 0
		}
	}
	for _, b := range s.MACKeys {
		for i := range b {
			b[i] = 0
		}
	}
}

// ============================================================================
// Dealerless Feldman-VSS DKG over Module-LWE
// ============================================================================

// coronaDKGBroadcast is broadcast in DKG Round 1: Feldman commitments C_0..C_{t-1}.
type coronaDKGBroadcast struct {
	From    int      `cbor:"from"`
	Commits [][]byte `cbor:"commits"` // each element is structs.Vector[ring.Poly].MarshalBinary()
}

// coronaDKGDirect is unicast from party From to party To in DKG Round 1.
type coronaDKGDirect struct {
	From     int    `cbor:"from"`
	To       int    `cbor:"to"`
	Share    []byte `cbor:"share"`     // structs.Vector[ring.Poly].MarshalBinary() (standard coeff domain)
	Seed     []byte `cbor:"seed"`      // 32-byte PRF seed_{From, To}
	MACShare []byte `cbor:"mac_share"` // 32-byte pairwise MAC key contribution
}

type coronaDKGParty struct {
	params     *coronathreshold.Params
	walletID   string
	orderedIDs []party.ID
	index      int
	total      int
	threshold  int
	A          structs.Matrix[ring.Poly]

	// Local secret contributions generated during Round 1.
	myOutSeeds  map[int][]byte
	myMACShares map[int][]byte
}

func newCoronaDKGParty(walletID string, index int, ordered []party.ID, threshold int) (*coronaDKGParty, error) {
	total := len(ordered)
	if total < 2 {
		return nil, fmt.Errorf("corona/dkg: need at least 2 parties, got %d", total)
	}
	if threshold < 1 || threshold > total {
		return nil, fmt.Errorf("corona/dkg: invalid threshold %d for %d parties", threshold, total)
	}
	if index < 0 || index >= total {
		return nil, fmt.Errorf("corona/dkg: party index %d out of range [0,%d)", index, total)
	}
	params, err := coronathreshold.NewParams()
	if err != nil {
		return nil, fmt.Errorf("corona/dkg: ring params: %w", err)
	}
	A, err := DeriveCoronaMatrixA(params.R, walletID, ordered)
	if err != nil {
		return nil, err
	}
	return &coronaDKGParty{
		params:      params,
		walletID:    walletID,
		orderedIDs:  ordered,
		index:       index,
		total:       total,
		threshold:   threshold,
		A:           A,
		myOutSeeds:  make(map[int][]byte, total),
		myMACShares: make(map[int][]byte, total),
	}, nil
}

// Round1 generates this party's degree-(t-1) polynomial f_i(x), Feldman
// commitments C_k = A * c_k (NTT+MForm), Shamir evaluations f_i(j+1), and
// pairwise seed/MAC-key contributions.
func (d *coronaDKGParty) Round1() (*coronaDKGBroadcast, map[int]*coronaDKGDirect, error) {
	release := acquireCoronaWorker()
	defer release()

	r := d.params.R
	q := new(big.Int).SetUint64(coronasign.Q)

	// Sample c_0 from discrete Gaussian (small secret contribution) and
	// c_1..c_{t-1} uniformly mod Q (information-theoretic Shamir masking).
	gaussSeed := make([]byte, coronasign.KeySize)
	if _, err := rand.Read(gaussSeed); err != nil {
		return nil, nil, fmt.Errorf("corona/dkg: entropy: %w", err)
	}
	prng, err := sampling.NewKeyedPRNG(gaussSeed)
	if err != nil {
		return nil, nil, fmt.Errorf("corona/dkg: prng: %w", err)
	}
	gaussSampler := ring.NewGaussianSampler(prng, r, ring.DiscreteGaussian{
		Sigma: coronasign.SigmaE,
		Bound: coronasign.BoundE,
	}, false)

	unifSeed := make([]byte, coronasign.KeySize)
	if _, err := rand.Read(unifSeed); err != nil {
		return nil, nil, fmt.Errorf("corona/dkg: uniform entropy: %w", err)
	}
	unifPRNG, err := sampling.NewKeyedPRNG(unifSeed)
	if err != nil {
		return nil, nil, fmt.Errorf("corona/dkg: uniform prng: %w", err)
	}
	unifSampler := ring.NewUniformSampler(unifPRNG, r)

	coeffs := make([]structs.Vector[ring.Poly], d.threshold)
	coeffs[0] = coronautils.SamplePolyVector(r, coronasign.N, gaussSampler, false, false)
	for k := 1; k < d.threshold; k++ {
		coeffs[k] = coronautils.SamplePolyVector(r, coronasign.N, unifSampler, false, false)
	}

	// Commitments C_k = A * NTT_MForm(coeffs[k]) for k = 0..t-1.
	commitBytes := make([][]byte, d.threshold)
	for k := 0; k < d.threshold; k++ {
		coeffNTT := make(structs.Vector[ring.Poly], coronasign.N)
		for i := 0; i < coronasign.N; i++ {
			coeffNTT[i] = *coeffs[k][i].CopyNew()
			r.NTT(coeffNTT[i], coeffNTT[i])
			r.MForm(coeffNTT[i], coeffNTT[i])
		}
		commit := coronautils.InitializeVector(r, coronasign.M)
		coronautils.MatrixVectorMul(r, d.A, coeffNTT, commit)
		for i := range commit {
			r.Reduce(commit[i], commit[i])
		}
		b, err := commit.MarshalBinary()
		if err != nil {
			return nil, nil, fmt.Errorf("corona/dkg: marshal commit[%d]: %w", k, err)
		}
		commitBytes[k] = b
	}

	// Evaluate f_i(j+1) for every party j = 0..n-1 using Horner's method.
	directs := make(map[int]*coronaDKGDirect, d.total)
	for j := 0; j < d.total; j++ {
		x := big.NewInt(int64(j + 1))
		share := make(structs.Vector[ring.Poly], coronasign.N)
		for vecIdx := 0; vecIdx < coronasign.N; vecIdx++ {
			share[vecIdx] = r.NewPoly()
		}
		for k := d.threshold - 1; k >= 0; k-- {
			for vecIdx := 0; vecIdx < coronasign.N; vecIdx++ {
				if k < d.threshold-1 {
					coronaPolyMulScalar(r, share[vecIdx], x, q)
				}
				coronaPolyAddCoeffwise(r, share[vecIdx], coeffs[k][vecIdx], q)
			}
		}
		shareBytes, err := share.MarshalBinary()
		if err != nil {
			return nil, nil, fmt.Errorf("corona/dkg: marshal share for %d: %w", j, err)
		}

		seedIJ := make([]byte, coronasign.KeySize)
		macShareIJ := make([]byte, coronasign.KeySize)
		if _, err := rand.Read(seedIJ); err != nil {
			return nil, nil, fmt.Errorf("corona/dkg: seed entropy: %w", err)
		}
		if _, err := rand.Read(macShareIJ); err != nil {
			return nil, nil, fmt.Errorf("corona/dkg: mac entropy: %w", err)
		}
		d.myOutSeeds[j] = append([]byte(nil), seedIJ...)
		d.myMACShares[j] = append([]byte(nil), macShareIJ...)

		directs[j] = &coronaDKGDirect{
			From:     d.index,
			To:       j,
			Share:    shareBytes,
			Seed:     seedIJ,
			MACShare: macShareIJ,
		}
	}

	return &coronaDKGBroadcast{
		From:    d.index,
		Commits: commitBytes,
	}, directs, nil
}

// Round2 verifies every sender's share against their Feldman commitments and
// produces this party's CoronaStoredShare + canonical CORG GroupKey bytes.
func (d *coronaDKGParty) Round2(
	broadcasts map[int]*coronaDKGBroadcast,
	directs map[int]*coronaDKGDirect,
) (*CoronaStoredShare, []byte, error) {
	release := acquireCoronaWorker()
	defer release()

	r := d.params.R
	q := new(big.Int).SetUint64(coronasign.Q)
	x := big.NewInt(int64(d.index + 1))

	if len(broadcasts) != d.total || len(directs) != d.total {
		return nil, nil, fmt.Errorf("corona/dkg: incomplete round 1 (broadcasts=%d directs=%d want=%d)",
			len(broadcasts), len(directs), d.total)
	}

	// Accumulators for final secret share and public key.
	skShare := make(structs.Vector[ring.Poly], coronasign.N)
	for i := 0; i < coronasign.N; i++ {
		skShare[i] = r.NewPoly()
	}
	pubKeyNTT := coronautils.InitializeVector(r, coronasign.M)

	inSeeds := make(map[int][]byte, d.total)
	macKeys := make(map[int][]byte, d.total)
	suite := coronahash.Default()

	for sender := 0; sender < d.total; sender++ {
		bc, ok := broadcasts[sender]
		if !ok || bc == nil {
			return nil, nil, fmt.Errorf("corona/dkg: missing broadcast from party %d", sender)
		}
		dir, ok := directs[sender]
		if !ok || dir == nil {
			return nil, nil, fmt.Errorf("corona/dkg: missing direct share from party %d", sender)
		}
		if len(bc.Commits) != d.threshold {
			return nil, nil, fmt.Errorf("corona/dkg: party %d sent %d commits, want %d", sender, len(bc.Commits), d.threshold)
		}
		if len(dir.Seed) != coronasign.KeySize || len(dir.MACShare) != coronasign.KeySize {
			return nil, nil, fmt.Errorf("corona/dkg: party %d sent invalid seed/mac length", sender)
		}

		// Decode commitments.
		commits := make([]structs.Vector[ring.Poly], d.threshold)
		for k := 0; k < d.threshold; k++ {
			if err := commits[k].UnmarshalBinary(bc.Commits[k]); err != nil {
				return nil, nil, fmt.Errorf("corona/dkg: decode commit[%d] from %d: %w", k, sender, err)
			}
			if len(commits[k]) != coronasign.M {
				return nil, nil, fmt.Errorf("corona/dkg: party %d commit[%d] len %d, want %d", sender, k, len(commits[k]), coronasign.M)
			}
		}

		// Decode share_sender(me).
		var share structs.Vector[ring.Poly]
		if err := share.UnmarshalBinary(dir.Share); err != nil {
			return nil, nil, fmt.Errorf("corona/dkg: decode share from %d: %w", sender, err)
		}
		if len(share) != coronasign.N {
			return nil, nil, fmt.Errorf("corona/dkg: party %d share len %d, want %d", sender, len(share), coronasign.N)
		}

		// Feldman VSS check: A * NTT_MForm(share) == sum_k (me+1)^k * C_{sender, k}.
		shareNTT := make(structs.Vector[ring.Poly], coronasign.N)
		for i := 0; i < coronasign.N; i++ {
			shareNTT[i] = *share[i].CopyNew()
			r.NTT(shareNTT[i], shareNTT[i])
			r.MForm(shareNTT[i], shareNTT[i])
		}
		lhs := coronautils.InitializeVector(r, coronasign.M)
		coronautils.MatrixVectorMul(r, d.A, shareNTT, lhs)

		rhs := coronautils.InitializeVector(r, coronasign.M)
		for k := d.threshold - 1; k >= 0; k-- {
			if k < d.threshold-1 {
				for idx := 0; idx < coronasign.M; idx++ {
					coronaPolyMulScalar(r, rhs[idx], x, q)
				}
			}
			coronautils.VectorAdd(r, rhs, commits[k], rhs)
		}

		for idx := 0; idx < coronasign.M; idx++ {
			r.Reduce(lhs[idx], lhs[idx])
			r.Reduce(rhs[idx], rhs[idx])
			if !r.Equal(lhs[idx], rhs[idx]) {
				return nil, nil, fmt.Errorf("corona/dkg: Feldman VSS verification failed for party %d at poly %d", sender, idx)
			}
		}

		// Accumulate secret share and public key commitment C_{sender, 0}.
		for i := 0; i < coronasign.N; i++ {
			coronaPolyAddCoeffwise(r, skShare[i], share[i], q)
		}
		coronautils.VectorAdd(r, pubKeyNTT, commits[0], pubKeyNTT)

		inSeeds[sender] = append([]byte(nil), dir.Seed...)
		if sender != d.index {
			macKeys[sender] = deriveCoronaPairwiseMACKey(suite, d.walletID, d.index, sender, d.myMACShares[sender], dir.MACShare)
		}
	}

	// Convert aggregated secret share to NTT+MForm for signing.
	coronautils.ConvertVectorToNTT(r, skShare)
	skShareBytes, err := skShare.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("corona/dkg: marshal sk share: %w", err)
	}

	// Convert aggregated public key from NTT+MForm and round by Xi.
	coronautils.ConvertVectorFromNTT(r, pubKeyNTT)
	bTilde := coronautils.RoundVector(r, d.params.RXi, pubKeyNTT, coronasign.Xi)

	gk := &coronathreshold.GroupKey{
		A:      d.A,
		BTilde: bTilde,
		Params: d.params,
	}
	gkBytes, err := gk.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("corona/dkg: marshal group key: %w", err)
	}

	partyIDStrings := make([]string, len(d.orderedIDs))
	for i, id := range d.orderedIDs {
		partyIDStrings[i] = extractNodeID(string(id))
	}

	stored := &CoronaStoredShare{
		Version:       coronaShareFormatVer,
		WalletID:      d.walletID,
		Index:         d.index,
		Total:         d.total,
		Threshold:     d.threshold,
		PartyIDs:      partyIDStrings,
		GroupKeyBytes: gkBytes,
		SkShareBytes:  skShareBytes,
		OutSeeds:      d.myOutSeeds,
		InSeeds:       inSeeds,
		MACKeys:       macKeys,
	}
	return stored, gkBytes, nil
}

// deriveCoronaPairwiseMACKey deterministically combines both parties' random
// MAC-key contributions in canonical (minIdx, maxIdx) order so both parties
// derive the identical 32-byte symmetric MAC key.
func deriveCoronaPairwiseMACKey(
	suite coronahash.HashSuite,
	walletID string,
	myIdx, peerIdx int,
	myShare, peerShare []byte,
) []byte {
	var loIdx, hiIdx int
	var loShare, hiShare []byte
	if myIdx < peerIdx {
		loIdx, hiIdx = myIdx, peerIdx
		loShare, hiShare = myShare, peerShare
	} else {
		loIdx, hiIdx = peerIdx, myIdx
		loShare, hiShare = peerShare, myShare
	}
	var idxBuf [8]byte
	binary.BigEndian.PutUint32(idxBuf[0:4], uint32(loIdx))
	binary.BigEndian.PutUint32(idxBuf[4:8], uint32(hiIdx))
	sum := suite.TranscriptHash(
		[]byte(coronaMACKeyDomainTag),
		[]byte(walletID),
		idxBuf[:],
		loShare,
		hiShare,
	)
	out := make([]byte, coronasign.KeySize)
	copy(out, sum[:])
	return out
}

// ============================================================================
// Two-Round Threshold Signing (arbitrary t-of-n subset T)
// ============================================================================

type coronaSignRound1Wire struct {
	PartyIndex int            `cbor:"party_index"`
	DBytes     []byte         `cbor:"d"`
	MACs       map[int][]byte `cbor:"macs"`
}

type coronaSignRound2Wire struct {
	PartyIndex int    `cbor:"party_index"`
	ZBytes     []byte `cbor:"z"`
}

type coronaSignParty struct {
	share         *CoronaStoredShare
	groupKey      *coronathreshold.GroupKey
	skShare       structs.Vector[ring.Poly]
	lambda        ring.Poly
	sessionNum    int
	prfKey        []byte
	signerIndices []int // canonically sorted active signer indices
	message       string

	// Ephemeral per-session state (zeroized after Finalize).
	concatR structs.Matrix[ring.Poly]
	c       ring.Poly
	h       structs.Vector[ring.Poly]
}

func newCoronaSignParty(
	share *CoronaStoredShare,
	sessionID string,
	signerIndices []int,
	message []byte,
) (*coronaSignParty, error) {
	if share == nil {
		return nil, errors.New("corona/sign: nil share")
	}
	if len(signerIndices) < share.Threshold {
		return nil, fmt.Errorf("corona/sign: need at least %d signers, got %d", share.Threshold, len(signerIndices))
	}

	sorted := make([]int, len(signerIndices))
	copy(sorted, signerIndices)
	sort.Ints(sorted)
	myPosInSorted := -1
	for i, idx := range sorted {
		if i > 0 && sorted[i-1] == idx {
			return nil, fmt.Errorf("corona/sign: duplicate signer index %d", idx)
		}
		if idx < 0 || idx >= share.Total {
			return nil, fmt.Errorf("corona/sign: signer index %d out of range [0,%d)", idx, share.Total)
		}
		if idx == share.Index {
			myPosInSorted = i
		}
	}
	if myPosInSorted < 0 {
		return nil, fmt.Errorf("corona/sign: local party %d not in signer set %v", share.Index, sorted)
	}

	gk, err := share.DecodeGroupKey()
	if err != nil {
		return nil, err
	}
	skShare, err := share.DecodeSkShare()
	if err != nil {
		return nil, err
	}

	// Dynamic Lagrange coefficient for the active subset T so any t-of-n
	// quorum (including non-contiguous subsets like {0, 2}) signs cleanly.
	r := gk.Params.R
	q := new(big.Int).SetUint64(coronasign.Q)
	lambdas := coronaprim.ComputeLagrangeCoefficients(r, sorted, q)
	lambda := r.NewPoly()
	lambda.Copy(lambdas[myPosInSorted])
	r.NTT(lambda, lambda)
	r.MForm(lambda, lambda)

	// Derive deterministic session number and PRF key from (walletID, sessionID).
	suite := coronahash.Default()
	prfDigest := suite.TranscriptHash([]byte(coronaPRFKeyDomainTag), []byte(share.WalletID), []byte(sessionID))
	sidNum := int(binary.BigEndian.Uint32(prfDigest[:4]) & 0x7fffffff)
	if sidNum == 0 {
		sidNum = 1
	}

	return &coronaSignParty{
		share:         share,
		groupKey:      gk,
		skShare:       skShare,
		lambda:        lambda,
		sessionNum:    sidNum,
		prfKey:        prfDigest[:],
		signerIndices: sorted,
		message:       string(message),
	}, nil
}

// Round1 samples fresh hedged Gaussian commitments R, E, computes D = A*R + E,
// and computes pairwise MACs for every other active signer in T.
func (p *coronaSignParty) Round1() (*coronaSignRound1Wire, error) {
	release := acquireCoronaWorker()
	defer release()

	r := p.groupKey.Params.R
	suite := coronahash.Default()

	sessionID := coronaprim.DeriveSessionID(suite, p.sessionNum, p.signerIndices)
	var salt [coronaprim.SessionIDSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, fmt.Errorf("corona/sign: nonce salt entropy: %w", err)
	}
	var zero32 [coronaprim.SessionIDSize]byte
	if subtle.ConstantTimeCompare(salt[:], zero32[:]) == 1 || subtle.ConstantTimeCompare(sessionID[:], zero32[:]) == 1 {
		return nil, coronasign.ErrDegenerateSession
	}

	skHash := coronaprim.PRNGKeyForRound(suite, p.skShare, sessionID, salt)
	prng, err := sampling.NewKeyedPRNG(skHash)
	if err != nil {
		return nil, fmt.Errorf("corona/sign: round1 prng: %w", err)
	}

	starSampler := ring.NewGaussianSampler(prng, r, ring.DiscreteGaussian{
		Sigma: coronasign.SigmaStar,
		Bound: coronasign.BoundStar,
	}, false)
	rStar := coronautils.SamplePolyVector(r, coronasign.N, starSampler, true, true)
	eStar := coronautils.SamplePolyVector(r, coronasign.M, starSampler, true, true)

	eSampler := ring.NewGaussianSampler(prng, r, ring.DiscreteGaussian{
		Sigma: coronasign.SigmaE,
		Bound: coronasign.BoundE,
	}, false)
	rMat := coronautils.SamplePolyMatrix(r, coronasign.N, coronasign.Dbar, eSampler, true, true)
	eMat := coronautils.SamplePolyMatrix(r, coronasign.M, coronasign.Dbar, eSampler, true, true)

	concatR := coronautils.InitializeMatrix(r, coronasign.N, coronasign.Dbar+1)
	for i := range concatR {
		concatR[i] = append([]ring.Poly{rStar[i]}, rMat[i]...)
	}
	p.concatR = concatR

	concatE := coronautils.InitializeMatrix(r, coronasign.M, coronasign.Dbar+1)
	for i := range concatE {
		concatE[i] = append([]ring.Poly{eStar[i]}, eMat[i]...)
	}

	D := coronautils.InitializeMatrix(r, coronasign.M, coronasign.Dbar+1)
	coronautils.MatrixMatrixMul(r, p.groupKey.A, concatR, D)
	coronautils.MatrixAdd(r, concatE, D, D)

	macs := make(map[int][]byte, len(p.signerIndices))
	for _, j := range p.signerIndices {
		if j != p.share.Index {
			macs[j] = coronaprim.GenerateMAC(suite, D, p.share.MACKeys[j], p.share.Index, p.sessionNum, p.signerIndices, j, false)
		}
	}

	dBytes, err := D.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("corona/sign: marshal D: %w", err)
	}
	return &coronaSignRound1Wire{
		PartyIndex: p.share.Index,
		DBytes:     dBytes,
		MACs:       macs,
	}, nil
}

// Round2 verifies every peer's Round 1 MAC in constant time, verifies full-rank
// of the aggregated DSum, hashes the Round 1 transcript over sorted T, and
// produces this party's masked partial signature share z_i.
func (p *coronaSignParty) Round2(r1 map[int]*coronaSignRound1Wire) (*coronaSignRound2Wire, error) {
	release := acquireCoronaWorker()
	defer release()

	if len(r1) < len(p.signerIndices) {
		return nil, coronathreshold.ErrInsufficientData
	}

	r := p.groupKey.Params.R
	rNu := p.groupKey.Params.RNu
	suite := coronahash.Default()

	dMap := make(map[int]structs.Matrix[ring.Poly], len(p.signerIndices))
	for _, idx := range p.signerIndices {
		msg, ok := r1[idx]
		if !ok || msg == nil {
			return nil, fmt.Errorf("corona/sign: missing round 1 data from party %d", idx)
		}
		var mat structs.Matrix[ring.Poly]
		if err := mat.UnmarshalBinary(msg.DBytes); err != nil {
			return nil, fmt.Errorf("corona/sign: unmarshal D from party %d: %w", idx, err)
		}
		if len(mat) != coronasign.M || len(mat[0]) != coronasign.Dbar+1 {
			return nil, fmt.Errorf("corona/sign: invalid D dimensions from party %d", idx)
		}
		if idx != p.share.Index {
			gotMAC := msg.MACs[p.share.Index]
			expectedMAC := coronaprim.GenerateMAC(suite, mat, p.share.MACKeys[idx], p.share.Index, p.sessionNum, p.signerIndices, idx, true)
			if subtle.ConstantTimeCompare(gotMAC, expectedMAC) != 1 {
				return nil, fmt.Errorf("%w: from party %d", coronathreshold.ErrMACVerifyFailed, idx)
			}
		}
		dMap[idx] = mat
	}

	// Transcript hash iterates sorted signerIndices so arbitrary t-of-n subsets
	// (including non-contiguous subsets like {0, 2}) bind every active D_j.
	transcriptHash, err := coronaSubsetTranscriptHash(suite, p.groupKey.A, p.groupKey.BTilde, dMap, p.sessionNum, p.signerIndices)
	if err != nil {
		return nil, err
	}

	DSum := coronautils.InitializeMatrix(r, coronasign.M, coronasign.Dbar+1)
	for _, idx := range p.signerIndices {
		coronautils.MatrixAdd(r, dMap[idx], DSum, DSum)
	}
	if !coronasign.FullRankCheck(DSum, r) {
		return nil, coronathreshold.ErrFullRankFailed
	}

	onePoly := r.NewMonomialXi(0)
	r.NTT(onePoly, onePoly)
	r.MForm(onePoly, onePoly)

	u := structs.Vector[ring.Poly]{onePoly}
	if coronasign.Dbar > 0 {
		hU := coronaprim.GaussianHash(suite, r, transcriptHash, p.message, coronasign.SigmaU, coronasign.BoundU, coronasign.Dbar)
		u = append(u, hU...)
	}

	h := coronautils.InitializeVector(r, coronasign.M)
	coronautils.MatrixVectorMul(r, DSum, u, h)
	coronautils.ConvertVectorFromNTT(r, h)
	roundedH := coronautils.RoundVector(r, rNu, h, coronasign.Nu)
	p.h = roundedH

	c := coronaprim.LowNormHash(suite, r, p.groupKey.A, p.groupKey.BTilde, roundedH, p.message, coronasign.Kappa)
	p.c = c

	// Pairwise cancelling PRF masks: sum_{i in T}(maskPrime_i - mask_i) = 0.
	mask := coronautils.InitializeVector(r, coronasign.N)
	for _, j := range p.signerIndices {
		maskJ := coronaprim.PRF(suite, r, p.share.OutSeeds[j], p.prfKey, p.message, transcriptHash, coronasign.N)
		coronautils.VectorAdd(r, mask, maskJ, mask)
	}
	maskPrime := coronautils.InitializeVector(r, coronasign.N)
	for _, j := range p.signerIndices {
		maskJ := coronaprim.PRF(suite, r, p.share.InSeeds[j], p.prfKey, p.message, transcriptHash, coronasign.N)
		coronautils.VectorAdd(r, maskPrime, maskJ, maskPrime)
	}

	zI := coronautils.InitializeVector(r, coronasign.N)
	coronautils.MatrixVectorMul(r, p.concatR, u, zI)
	coronautils.VectorAdd(r, zI, maskPrime, zI)

	scLambda := coronautils.InitializeVector(r, coronasign.N)
	coronautils.VectorPolyMul(r, p.skShare, p.lambda, scLambda)
	coronautils.VectorPolyMul(r, scLambda, c, scLambda)
	coronautils.VectorAdd(r, zI, scLambda, zI)
	coronautils.VectorSub(r, zI, mask, zI)

	zBytes, err := zI.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("corona/sign: marshal z: %w", err)
	}
	return &coronaSignRound2Wire{
		PartyIndex: p.share.Index,
		ZBytes:     zBytes,
	}, nil
}

// Finalize aggregates Round 2 z shares into a canonical Corona signature,
// self-verifies it via corona/threshold.Verify, and returns canonical CORS bytes.
func (p *coronaSignParty) Finalize(r2 map[int]*coronaSignRound2Wire) ([]byte, error) {
	release := acquireCoronaWorker()
	defer release()

	if len(r2) < len(p.signerIndices) {
		return nil, coronathreshold.ErrInsufficientData
	}

	r := p.groupKey.Params.R
	rXi := p.groupKey.Params.RXi
	rNu := p.groupKey.Params.RNu

	zSum := coronautils.InitializeVector(r, coronasign.N)
	for _, idx := range p.signerIndices {
		msg, ok := r2[idx]
		if !ok || msg == nil {
			return nil, fmt.Errorf("corona/sign: missing round 2 data from party %d", idx)
		}
		var zJ structs.Vector[ring.Poly]
		if err := zJ.UnmarshalBinary(msg.ZBytes); err != nil {
			return nil, fmt.Errorf("corona/sign: unmarshal z from party %d: %w", idx, err)
		}
		if len(zJ) != coronasign.N {
			return nil, fmt.Errorf("corona/sign: invalid z length %d from party %d", len(zJ), idx)
		}
		coronautils.VectorAdd(r, zSum, zJ, zSum)
	}

	azBC := coronautils.InitializeVector(r, coronasign.M)
	coronautils.MatrixVectorMul(r, p.groupKey.A, zSum, azBC)

	b := coronautils.RestoreVector(r, rXi, p.groupKey.BTilde, coronasign.Xi)
	coronautils.ConvertVectorToNTT(r, b)
	bc := coronautils.InitializeVector(r, coronasign.M)
	coronautils.VectorPolyMul(r, b, p.c, bc)
	coronautils.VectorSub(r, azBC, bc, azBC)

	coronautils.ConvertVectorFromNTT(r, azBC)
	roundedAzBC := coronautils.RoundVector(r, rNu, azBC, coronasign.Nu)

	delta := coronautils.InitializeVector(rNu, coronasign.M)
	coronautils.VectorSub(rNu, p.h, roundedAzBC, delta)

	sig := &coronathreshold.Signature{
		C:     p.c,
		Z:     zSum,
		Delta: delta,
	}
	if !coronathreshold.Verify(p.groupKey, p.message, sig) {
		return nil, errors.New("corona/sign: aggregated signature failed self-verification")
	}

	sigBytes, err := sig.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("corona/sign: marshal signature: %w", err)
	}
	return sigBytes, nil
}

// coronaSubsetTranscriptHash computes the Round-1 transcript digest over
// (A, bTilde, sid, T, D[t_0], ..., D[t_{k-1}]) in sorted T order.
func coronaSubsetTranscriptHash(
	suite coronahash.HashSuite,
	A structs.Matrix[ring.Poly],
	b structs.Vector[ring.Poly],
	D map[int]structs.Matrix[ring.Poly],
	sid int,
	sortedT []int,
) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := A.WriteTo(&buf); err != nil {
		return nil, fmt.Errorf("corona/sign: write A: %w", err)
	}
	if _, err := b.WriteTo(&buf); err != nil {
		return nil, fmt.Errorf("corona/sign: write b: %w", err)
	}
	_ = binary.Write(&buf, binary.BigEndian, int64(sid))
	_ = binary.Write(&buf, binary.BigEndian, int32(len(sortedT)))
	for _, t := range sortedT {
		_ = binary.Write(&buf, binary.BigEndian, int32(t))
	}
	for _, idx := range sortedT {
		if _, err := D[idx].WriteTo(&buf); err != nil {
			return nil, fmt.Errorf("corona/sign: write D[%d]: %w", idx, err)
		}
	}
	out := suite.TranscriptHash(buf.Bytes())
	return out[:], nil
}

// ============================================================================
// Ring polynomial scalar/addition helpers (mod Q)
// ============================================================================

func coronaPolyMulScalar(r *ring.Ring, p ring.Poly, s, q *big.Int) {
	degree := r.N()
	if len(p.Coeffs) == 0 || p.Coeffs[0] == nil {
		return
	}
	var val big.Int
	for i := 0; i < degree; i++ {
		val.SetUint64(p.Coeffs[0][i])
		val.Mul(&val, s)
		val.Mod(&val, q)
		p.Coeffs[0][i] = val.Uint64()
	}
}

func coronaPolyAddCoeffwise(r *ring.Ring, a, b ring.Poly, q *big.Int) {
	degree := r.N()
	if len(a.Coeffs) == 0 {
		return
	}
	if a.Coeffs[0] == nil {
		a.Coeffs[0] = make([]uint64, degree)
	}
	if len(b.Coeffs) == 0 || b.Coeffs[0] == nil {
		return
	}
	qVal := q.Uint64()
	bCoeffs := b.Coeffs[0]
	aCoeffs := a.Coeffs[0]
	for i := 0; i < degree; i++ {
		sum := aCoeffs[i] + bCoeffs[i]
		if sum >= qVal {
			sum -= qVal
		}
		aCoeffs[i] = sum
	}
}
