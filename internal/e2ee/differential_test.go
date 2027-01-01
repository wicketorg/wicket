package e2ee

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const (
	differentialGoFixture = "testdata/differential_go.json"
	differentialTSFixture = "testdata/differential_ts.json"
	negativeVectorFixture = "testdata/negative_vectors.json"
)

var differentialSeeds = []struct {
	seed                 int64
	withOPK              bool
	withSimultaneousInit bool
}{
	{seed: 12345, withOPK: false, withSimultaneousInit: false},
	{seed: 12345, withOPK: true, withSimultaneousInit: false},
	{seed: 67890, withOPK: false, withSimultaneousInit: false},
	{seed: 67890, withOPK: true, withSimultaneousInit: false},
	{seed: 99999, withOPK: false, withSimultaneousInit: true},
}

func assertTranscriptScenarios(t *testing.T, idx int, tx *DifferentialTranscript) {
	t.Helper()

	// DM scenario coverage: reorder, dropped message, replay (expect_fail), sk-dist-v1.
	dmEncOrder := make(map[string]int)
	dmDecrypted := make(map[string]bool)
	var sawSKDist, sawDMReorder, sawDMReplay bool
	maxDMDecryptedOrder := -1
	for _, dm := range tx.DMSteps {
		switch dm.Op {
		case "encrypt":
			dmEncOrder[dm.ID] = len(dmEncOrder)
			if dm.CipherSuite == CipherSuiteSKDist && dm.ContentType == ContentTypeSKDist {
				raw, err := base64.StdEncoding.DecodeString(dm.BodyB64)
				if err != nil {
					t.Fatalf("transcript[%d] decode sk-dist body: %v", idx, err)
				}
				if _, err := UnmarshalSKDistBody(raw); err != nil {
					t.Fatalf("transcript[%d] invalid sk-dist body: %v", idx, err)
				}
				sawSKDist = true
			}
		case "decrypt":
			if ord, ok := dmEncOrder[dm.RefID]; ok {
				if ord < maxDMDecryptedOrder {
					sawDMReorder = true
				}
				if ord > maxDMDecryptedOrder {
					maxDMDecryptedOrder = ord
				}
			}
			dmDecrypted[dm.RefID] = true
		case "expect_fail":
			if dm.ExpectedError == "" {
				t.Fatalf("transcript[%d] dm %s missing expected_error", idx, dm.ID)
			}
			if dm.ExpectedError == "duplicate_or_stale_message" && dmDecrypted[dm.RefID] {
				sawDMReplay = true
			}
		}
	}
	var sawDMDrop bool
	for id := range dmEncOrder {
		if !dmDecrypted[id] {
			sawDMDrop = true
			break
		}
	}
	if !sawSKDist {
		t.Fatalf("transcript[%d] missing valid sk-dist-v1 DM step", idx)
	}
	if !sawDMReorder {
		t.Fatalf("transcript[%d] missing DM out-of-order decrypt scenario", idx)
	}
	if !sawDMDrop {
		t.Fatalf("transcript[%d] missing DM dropped-message scenario", idx)
	}
	if !sawDMReplay {
		t.Fatalf("transcript[%d] missing DM replay expect_fail scenario", idx)
	}

	// Group scenario coverage: reorder, drop, replay, Sender Key rotation, and each expect_* op.
	grpEncOrder := make(map[string]int)
	grpDecrypted := make(map[string]bool)
	maxGrpDecryptedByReceiver := make(map[string]int)
	var sawGrpReorder, sawGrpRotate, sawGrpReplay, sawGrpEvictFail, sawGrpNameFail, sawMetaDowngrade, sawMetaConflict bool
	for _, g := range tx.GroupSteps {
		switch g.Op {
		case "encrypt":
			grpEncOrder[g.ID] = len(grpEncOrder)
		case "decrypt":
			if ord, ok := grpEncOrder[g.RefID]; ok {
				if prev, exists := maxGrpDecryptedByReceiver[g.Receiver]; exists && ord < prev {
					sawGrpReorder = true
				}
				if prev, exists := maxGrpDecryptedByReceiver[g.Receiver]; !exists || ord > prev {
					maxGrpDecryptedByReceiver[g.Receiver] = ord
				}
			}
			grpDecrypted[g.RefID] = true
		case "rotate":
			sawGrpRotate = true
		case "expect_decrypt_fail":
			if g.ExpectedError == "" {
				t.Fatalf("transcript[%d] group %s missing expected_error", idx, g.ID)
			}
			switch g.ExpectedError {
			case "duplicate_or_stale_message":
				sawGrpReplay = true
			case "sender_key_mismatch":
				sawGrpEvictFail = true
			}
		case "expect_group_name_fail":
			if g.ExpectedError == "" {
				t.Fatalf("transcript[%d] group %s missing expected_error", idx, g.ID)
			}
			sawGrpNameFail = true
		case "expect_meta_key_fail":
			switch g.ExpectedError {
			case "stale_meta_key_version":
				sawMetaDowngrade = true
			case "meta_key_conflict":
				sawMetaConflict = true
			}
		}
	}
	var sawGrpDrop bool
	for id := range grpEncOrder {
		if !grpDecrypted[id] {
			sawGrpDrop = true
			break
		}
	}
	if !sawGrpReorder {
		t.Fatalf("transcript[%d] missing group out-of-order decrypt scenario", idx)
	}
	if !sawGrpDrop {
		t.Fatalf("transcript[%d] missing group dropped-message scenario", idx)
	}
	if !sawGrpRotate {
		t.Fatalf("transcript[%d] missing group Sender Key rotation scenario", idx)
	}
	if !sawGrpReplay {
		t.Fatalf("transcript[%d] missing group replay expect_decrypt_fail scenario", idx)
	}
	if !sawGrpEvictFail {
		t.Fatalf("transcript[%d] missing group post-eviction expect_decrypt_fail scenario", idx)
	}
	if !sawGrpNameFail {
		t.Fatalf("transcript[%d] missing group expect_group_name_fail scenario", idx)
	}
	if !sawMetaDowngrade || !sawMetaConflict {
		t.Fatalf("transcript[%d] missing group metadata key downgrade (%v) or conflict (%v) expect_meta_key_fail scenario", idx, sawMetaDowngrade, sawMetaConflict)
	}
}

func assertSuiteCoverage(t *testing.T, suite *DifferentialSuite) {
	t.Helper()
	if suite.Version != 2 {
		t.Fatalf("unexpected suite version %d", suite.Version)
	}
	if len(suite.Transcripts) < 5 {
		t.Fatalf("expected at least 5 transcripts, got %d", len(suite.Transcripts))
	}
	var sawNoOPK, sawOPK, sawSimultaneousInit bool
	for i := range suite.Transcripts {
		tx := &suite.Transcripts[i]
		if tx.OneTimePreKeyID == 0 {
			sawNoOPK = true
		} else {
			sawOPK = true
		}
		if tx.SimultaneousInit != nil {
			sawSimultaneousInit = true
		}
		if tx.AliceOwnerIdentityID == "" || tx.BobOwnerIdentityID == "" || tx.BobSPKSigHex == "" {
			t.Fatalf("transcript[%d] missing identity ID or signed prekey signature", i)
		}
		if tx.AliceBindingProtoHex == "" || tx.AliceBindingSigHex == "" || tx.BobBindingSigHex == "" ||
			tx.AliceServerPubKeyHex == "" || tx.BobServerPubKeyHex == "" {
			t.Fatalf("transcript[%d] missing server key or OwnerE2EEBinding proof", i)
		}
		if tx.OneTimePreKeyID != 0 && tx.BobOPKSigHex == "" {
			t.Fatalf("transcript[%d] missing bob_opk_sig_hex for OPK %d", i, tx.OneTimePreKeyID)
		}
		if tx.VaultCheck == nil || tx.RatchetStateCheck == nil || tx.NicknameCheck == nil ||
			tx.PRFWrapCheck == nil || tx.RecoveryKitCheck == nil || tx.GroupMetaBodyCheck == nil {
			t.Fatalf("transcript[%d] missing required local/key-hierarchy check", i)
		}
		if len(tx.PaddingChecks) == 0 || len(tx.TieBreakChecks) == 0 {
			t.Fatalf("transcript[%d] missing padding or tie-break checks", i)
		}
		assertTranscriptScenarios(t, i, tx)
		if err := VerifyDifferentialTranscript(tx); err != nil {
			t.Fatalf("transcript[%d] (opk=%d) VerifyDifferentialTranscript: %v", i, tx.OneTimePreKeyID, err)
		}
	}
	if !sawNoOPK || !sawOPK {
		t.Fatalf("expected both withOPK=false and withOPK=true transcripts (sawNoOPK=%v sawOPK=%v)", sawNoOPK, sawOPK)
	}
	if !sawSimultaneousInit {
		t.Fatalf("expected at least one simultaneous_init transcript in suite")
	}
}

func assertTranscriptDeterministicMatch(t *testing.T, idx int, got, fresh *DifferentialTranscript) {
	t.Helper()
	if got.AliceMasterKey != fresh.AliceMasterKey ||
		got.BobMasterKey != fresh.BobMasterKey ||
		got.AliceOwnerIdentityID != fresh.AliceOwnerIdentityID ||
		got.BobOwnerIdentityID != fresh.BobOwnerIdentityID ||
		got.AliceServerPubKeyHex != fresh.AliceServerPubKeyHex ||
		got.BobServerPubKeyHex != fresh.BobServerPubKeyHex ||
		got.BobSPKSigHex != fresh.BobSPKSigHex ||
		got.OneTimePreKeyID != fresh.OneTimePreKeyID ||
		got.BobOPKSigHex != fresh.BobOPKSigHex ||
		got.RecoveryKitCheck.Text != fresh.RecoveryKitCheck.Text ||
		got.RecoveryKitCheck.URI != fresh.RecoveryKitCheck.URI ||
		got.PRFWrapCheck.WrappedHex != fresh.PRFWrapCheck.WrappedHex ||
		got.VaultCheck.CipherHex != fresh.VaultCheck.CipherHex ||
		got.RatchetStateCheck.CipherHex != fresh.RatchetStateCheck.CipherHex ||
		got.NicknameCheck.BlobHex != fresh.NicknameCheck.BlobHex ||
		got.GroupMetaBodyCheck.BodyHex != fresh.GroupMetaBodyCheck.BodyHex {
		t.Fatalf("%s transcript[%d] is out of sync with GenerateDifferentialTranscript; rerun with WICKET_UPDATE_DIFF_FIXTURES=1", differentialGoFixture, idx)
	}
	if (got.SimultaneousInit == nil) != (fresh.SimultaneousInit == nil) {
		t.Fatalf("%s transcript[%d] simultaneous_init presence out of sync", differentialGoFixture, idx)
	}
	if got.SimultaneousInit != nil {
		if got.SimultaneousInit.Winner != fresh.SimultaneousInit.Winner ||
			got.SimultaneousInit.AliceSPKSigHex != fresh.SimultaneousInit.AliceSPKSigHex ||
			got.SimultaneousInit.ConversationID != fresh.SimultaneousInit.ConversationID {
			t.Fatalf("%s transcript[%d] simultaneous_init deterministic fields out of sync", differentialGoFixture, idx)
		}
	}
	if len(got.PaddingChecks) != len(fresh.PaddingChecks) || len(got.TieBreakChecks) != len(fresh.TieBreakChecks) {
		t.Fatalf("%s transcript[%d] padding/tie-break check counts are out of sync", differentialGoFixture, idx)
	}
	for j := range fresh.PaddingChecks {
		if got.PaddingChecks[j] != fresh.PaddingChecks[j] {
			t.Fatalf("%s transcript[%d] padding_checks[%d] mismatch", differentialGoFixture, idx, j)
		}
	}
}

func TestDifferentialFixtures_Go(t *testing.T) {
	t.Parallel()

	if os.Getenv("WICKET_UPDATE_DIFF_FIXTURES") == "1" {
		interop, interopErr := GenerateInteropCheck(12345)
		if interopErr != nil {
			t.Fatalf("GenerateInteropCheck: %v", interopErr)
		}
		suite := DifferentialSuite{
			Version:      2,
			GeneratedBy:  "go",
			Transcripts:  make([]DifferentialTranscript, 0, len(differentialSeeds)),
			InteropCheck: interop,
		}
		for _, tc := range differentialSeeds {
			tx, err := generateDifferentialTranscriptOpts(tc.seed, tc.withOPK, tc.withSimultaneousInit)
			if err != nil {
				t.Fatalf("generateDifferentialTranscriptOpts(seed=%d, withOPK=%v, sim=%v): %v", tc.seed, tc.withOPK, tc.withSimultaneousInit, err)
			}
			suite.Transcripts = append(suite.Transcripts, *tx)
		}
		if err := os.MkdirAll(filepath.Dir(differentialGoFixture), 0o755); err != nil {
			t.Fatal(err)
		}
		raw, err := json.MarshalIndent(suite, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(differentialGoFixture, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(differentialGoFixture)
	if err != nil {
		t.Fatalf("read %s: %v", differentialGoFixture, err)
	}
	var suite DifferentialSuite
	if unmarshalErr := json.Unmarshal(data, &suite); unmarshalErr != nil {
		t.Fatalf("unmarshal %s: %v", differentialGoFixture, unmarshalErr)
	}
	if suite.GeneratedBy != "go" {
		t.Fatalf("expected generated_by=go, got %q", suite.GeneratedBy)
	}
	assertSuiteCoverage(t, &suite)
	if interopErr := VerifyInteropCheck(suite.InteropCheck); interopErr != nil {
		t.Fatalf("VerifyInteropCheck: %v", interopErr)
	}
	freshInterop, err := GenerateInteropCheck(12345)
	if err != nil {
		t.Fatalf("GenerateInteropCheck: %v", err)
	}
	if suite.InteropCheck.ServerKeyID != freshInterop.ServerKeyID ||
		suite.InteropCheck.OwnerIdentityID != freshInterop.OwnerIdentityID ||
		suite.InteropCheck.SPKSigHex != freshInterop.SPKSigHex ||
		suite.InteropCheck.OPKSigHex != freshInterop.OPKSigHex ||
		suite.InteropCheck.X25519SSHex != freshInterop.X25519SSHex ||
		suite.InteropCheck.HKDFOutHex != freshInterop.HKDFOutHex ||
		suite.InteropCheck.AEADCiphertextHex != freshInterop.AEADCiphertextHex {
		t.Fatalf("%s interop_check is out of sync with GenerateInteropCheck; rerun with WICKET_UPDATE_DIFF_FIXTURES=1", differentialGoFixture)
	}

	// Confirm deterministic fields in every fixture transcript still match fresh Go generation.
	// ML-KEM-768 encaps in Go's stdlib uses crypto/rand, so KEM ciphertext and derived DR ciphertexts differ.
	if len(suite.Transcripts) != len(differentialSeeds) {
		t.Fatalf("%s has %d transcripts, want %d; rerun with WICKET_UPDATE_DIFF_FIXTURES=1", differentialGoFixture, len(suite.Transcripts), len(differentialSeeds))
	}
	for i, tc := range differentialSeeds {
		fresh, err := generateDifferentialTranscriptOpts(tc.seed, tc.withOPK, tc.withSimultaneousInit)
		if err != nil {
			t.Fatalf("seed=%d withOPK=%v sim=%v: %v", tc.seed, tc.withOPK, tc.withSimultaneousInit, err)
		}
		assertTranscriptDeterministicMatch(t, i, &suite.Transcripts[i], fresh)
	}
}

func TestDifferentialFixtures_TypeScriptToGo(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(differentialTSFixture)
	if err != nil {
		t.Fatalf("read %s: %v", differentialTSFixture, err)
	}
	var suite DifferentialSuite
	if err := json.Unmarshal(data, &suite); err != nil {
		t.Fatalf("unmarshal %s: %v", differentialTSFixture, err)
	}
	if suite.GeneratedBy != "ts" {
		t.Fatalf("expected generated_by=ts, got %q", suite.GeneratedBy)
	}
	assertSuiteCoverage(t, &suite)
}

func TestNegativeVectors_Go(t *testing.T) {
	t.Parallel()

	if os.Getenv("WICKET_UPDATE_DIFF_FIXTURES") == "1" {
		suite, err := GenerateNegativeVectorSuite(54321)
		if err != nil {
			t.Fatalf("GenerateNegativeVectorSuite: %v", err)
		}
		if mkErr := os.MkdirAll(filepath.Dir(negativeVectorFixture), 0o755); mkErr != nil {
			t.Fatal(mkErr)
		}
		raw, err := json.MarshalIndent(suite, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(negativeVectorFixture, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(negativeVectorFixture)
	if err != nil {
		t.Fatalf("read %s: %v", negativeVectorFixture, err)
	}
	var suite NegativeVectorSuite
	if err := json.Unmarshal(data, &suite); err != nil {
		t.Fatalf("unmarshal %s: %v", negativeVectorFixture, err)
	}
	if suite.ForgedFreshInitiator == nil || len(suite.RecoveryKitCases) == 0 ||
		len(suite.GroupMetaKeyCases) == 0 || len(suite.DRTamperedAADCases) == 0 ||
		len(suite.SKTamperedAADCases) == 0 || len(suite.PQXDHInvalidModeCases) == 0 ||
		len(suite.ResponderInitInvalidCases) == 0 {
		t.Fatalf("%s missing required negative vector categories", negativeVectorFixture)
	}
	if err := VerifyNegativeVectorSuite(&suite); err != nil {
		t.Fatalf("VerifyNegativeVectorSuite: %v", err)
	}
}
