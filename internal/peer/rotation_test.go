package peer_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func openRotationTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x33}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func seedTestPeer(t *testing.T, st *store.Store, baseURL, displayName string, isContact bool, nowMs int64) (sqlcgen.Peer, store.ServerKey) {
	t.Helper()
	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, displayName)
	if err != nil {
		t.Fatal(err)
	}
	var peerRow sqlcgen.Peer
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var pErr error
		if isContact {
			peerRow, pErr = q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
				PublicID:              uuid.NewV7().String(),
				BaseUrlCiphertext:     urlCT,
				BaseUrlNonce:          urlNonce,
				BaseUrlBlindIndex:     urlIdx,
				DisplayNameCiphertext: nameCT,
				DisplayNameNonce:      nameNonce,
				SupportedSuites:       suite.ID(),
				CreatedAt:             nowMs,
				UpdatedAt:             nowMs,
			})
		} else {
			peerRow, pErr = q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
				PublicID:                uuid.NewV7().String(),
				BaseUrlCiphertext:       urlCT,
				BaseUrlNonce:            urlNonce,
				BaseUrlBlindIndex:       urlIdx,
				DisplayNameCiphertext:   nameCT,
				DisplayNameNonce:        nameNonce,
				SupportedSuites:         suite.ID(),
				DisplayNameSelfAsserted: 0,
				CreatedAt:               nowMs,
				UpdatedAt:               nowMs,
			})
		}
		if pErr != nil {
			return pErr
		}
		if _, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    peerRow.ID,
			SuiteID:   suite.ID(),
			KeyID:     keyID,
			PublicKey: pub,
			CreatedAt: nowMs,
		}); kErr != nil {
			return kErr
		}
		if isContact {
			conv, cErr := q.InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
				PublicID:  uuid.NewV7().String(),
				Kind:      "dm",
				CreatedAt: nowMs,
				UpdatedAt: nowMs,
			})
			if cErr != nil {
				return cErr
			}
			return q.InsertConversationMember(t.Context(), sqlcgen.InsertConversationMemberParams{
				ConversationID: conv.ID,
				PeerID:         peerRow.ID,
				CreatedAt:      nowMs,
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seedTestPeer: %v", err)
	}
	return peerRow, store.ServerKey{
		SuiteID:    suite.ID(),
		KeyID:      keyID,
		PublicKey:  pub,
		PrivateKey: priv,
	}
}

func TestRotateServerKeyStepUpAndFanout(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	st := openRotationTestStore(t)
	nowFn := func() time.Time { return now }

	allowStepUp := false
	var resignedBinding *wicketv1.OwnerE2EEBinding
	svc, err := peer.NewService(st, peer.Config{
		PublicURL: "https://alice.example.com",
		Now:       nowFn,
		RequireStepUp: func(context.Context) error {
			if !allowStepUp {
				return connect.NewError(connect.CodePermissionDenied, "step-up required")
			}
			return nil
		},
		ResignOwnerE2EEBinding: func(_ context.Context, suiteID, keyID string, privKey []byte, _ []byte) (*wicketv1.OwnerE2EEBinding, error) {
			b, signErr := peercrypto.SignOwnerE2EEBinding(peercrypto.DefaultRegistry(), suiteID, keyID, privKey, &wicketv1.OwnerE2EEBinding{
				IdentityX25519Pub:   bytes.Repeat([]byte{0x11}, 32),
				IdentityMlkem768Pub: bytes.Repeat([]byte{0x22}, 64),
				IdentityEd25519Pub:  bytes.Repeat([]byte{0x33}, 32),
			})
			resignedBinding = b
			return b, signErr
		},
		GetOwnerE2EEBinding: func(context.Context) (*wicketv1.OwnerE2EEBinding, error) {
			return resignedBinding, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	k1, err := svc.EnsureServerKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	contactPeer, _ := seedTestPeer(t, st, "https://bob.example.com", "Bob", true, now.UnixMilli())
	groupPeer, _ := seedTestPeer(t, st, "https://charlie.example.com", "Charlie", false, now.UnixMilli())

	if _, err = svc.RotateServerKey(t.Context(), &wicketv1.RotateServerKeyRequest{}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("RotateServerKey without step-up = %v, want PermissionDenied", err)
	}

	allowStepUp = true
	resp, err := svc.RotateServerKey(t.Context(), &wicketv1.RotateServerKeyRequest{})
	if err != nil {
		t.Fatalf("RotateServerKey: %v", err)
	}
	if resp.GetKeyId() == "" || resp.GetKeyId() == k1.KeyID {
		t.Fatalf("unexpected new key ID: %q", resp.GetKeyId())
	}
	if resp.GetNotifiedPeerCount() != 2 {
		t.Fatalf("notified_peer_count = %d, want 2", resp.GetNotifiedPeerCount())
	}

	oldRow, err := st.Reader().GetServerKeyByKeyID(t.Context(), k1.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	if oldRow.IsActive != 0 || !oldRow.RetiredAt.Valid {
		t.Fatalf("old key not retired: active=%d retired_at=%v", oldRow.IsActive, oldRow.RetiredAt)
	}

	for _, p := range []sqlcgen.Peer{contactPeer, groupPeer} {
		tasks, listErr := st.Reader().ListControlOutboxByPeerID(t.Context(), p.ID)
		if listErr != nil {
			t.Fatal(listErr)
		}
		if len(tasks) != 1 || tasks[0].RpcType != controloutbox.RPCTypeRotateKey {
			t.Fatalf("peer %d outbox tasks = %+v, want 1 rotate_key task", p.ID, tasks)
		}
	}

	nonce := bytes.Repeat([]byte{0xAB}, peercrypto.ServerKeyNonceSize)
	gsk, err := svc.GetServerKey(t.Context(), &wicketv1.GetServerKeyRequest{Nonce: nonce})
	if err != nil {
		t.Fatalf("GetServerKey: %v", err)
	}
	if len(gsk.GetRotationChain()) != 1 {
		t.Fatalf("rotation_chain len = %d, want 1", len(gsk.GetRotationChain()))
	}
	if gsk.GetOwnerE2EeBinding() == nil || gsk.GetOwnerE2EeBinding().GetSigningKeyId() != resp.GetKeyId() {
		t.Fatalf("owner_e2ee_binding not re-signed with K2: %+v", gsk.GetOwnerE2EeBinding())
	}
}

func TestPeerServiceRotateKeyValidIdempotentAndForged(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	st := openRotationTestStore(t)
	nowFn := func() time.Time { return now }
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithRegistry(reg), peercrypto.WithClock(nowFn))

	svc, err := peer.NewService(st, peer.Config{
		PublicURL: "https://bob.example.com",
		Registry:  reg,
		Coder:     coder,
		Now:       nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.EnsureServerKeys(t.Context()); err != nil {
		t.Fatal(err)
	}

	alicePeer, aliceK1 := seedTestPeer(t, st, "https://alice.example.com", "Alice", true, now.UnixMilli())
	charliePeer, charlieK1 := seedTestPeer(t, st, "https://charlie.example.com", "Charlie", false, now.UnixMilli())

	suite, _ := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	k2Pub, k2Priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k2ID := peercrypto.KeyID(suite.ID(), k2Pub)

	validStmt, err := peercrypto.SignKeyRotationStatement(reg, aliceK1.SuiteID, aliceK1.KeyID, aliceK1.PrivateKey, k2Pub, k2Priv, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	// Forged statement (wrong old private key) must be rejected without modifying peer_keys.
	_, forgedPriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	forgedStmt, err := peercrypto.SignKeyRotationStatement(reg, aliceK1.SuiteID, aliceK1.KeyID, forgedPriv, k2Pub, k2Priv, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	forgedEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		k2ID,
		k2Priv,
		"https://bob.example.com",
		nil,
		&wicketv1.RotateKeyRequest{Statement: forgedStmt},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.RotateKey(t.Context(), forgedEnv); err == nil {
		t.Fatal("expected forged RotateKey to be rejected")
	}
	if _, err = st.Reader().GetPeerKeyByKeyID(t.Context(), k2ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("forged rotation must not pin K2, got err=%v", err)
	}

	// Valid rotation pins K2, sets K1.valid_until = now + 7d, and emits quiet DM system message.
	validEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		k2ID,
		k2Priv,
		"https://bob.example.com",
		nil,
		&wicketv1.RotateKeyRequest{Statement: validStmt},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.RotateKey(t.Context(), validEnv); err != nil {
		t.Fatalf("RotateKey valid: %v", err)
	}

	k1After, err := st.Reader().GetPeerKeyByKeyID(t.Context(), aliceK1.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	wantValidUntil := now.Add(peercrypto.KeyRotationGracePeriod).UnixMilli()
	if !k1After.ValidUntil.Valid || k1After.ValidUntil.Int64 != wantValidUntil {
		t.Fatalf("K1 valid_until = %v, want %d", k1After.ValidUntil, wantValidUntil)
	}

	conv, err := st.Reader().GetDMConversationByPeerID(t.Context(), alicePeer.ID)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := st.Reader().ListMessages(t.Context(), sqlcgen.ListMessagesParams{ConversationID: conv.ID, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].IsSystem != 1 {
		t.Fatalf("expected 1 system message, got %+v", msgs)
	}
	sysEv := events.DecodeSystemEvent(msgs[0].SystemEventJson)
	if sysEv == nil || sysEv.GetType() != events.SystemEventPeerKeyRotated || sysEv.GetActorPeerId() != alicePeer.PublicID {
		t.Fatalf("unexpected system event: %+v", sysEv)
	}

	// Idempotent redelivery 2 days later must not extend valid_until or duplicate message.
	now = now.Add(48 * time.Hour)
	redeliverEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		k2ID,
		k2Priv,
		"https://bob.example.com",
		nil,
		&wicketv1.RotateKeyRequest{Statement: validStmt},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.RotateKey(t.Context(), redeliverEnv); err != nil {
		t.Fatalf("RotateKey idempotent redelivery: %v", err)
	}
	k1Redeliv, err := st.Reader().GetPeerKeyByKeyID(t.Context(), aliceK1.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	if k1Redeliv.ValidUntil.Int64 != wantValidUntil {
		t.Fatalf("idempotent redelivery extended valid_until from %d to %d", wantValidUntil, k1Redeliv.ValidUntil.Int64)
	}
	msgs, err = st.Reader().ListMessages(t.Context(), sqlcgen.ListMessagesParams{ConversationID: conv.ID, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("idempotent redelivery duplicated system message: count=%d", len(msgs))
	}

	// Group-only peer (no DM conversation) rotates cleanly.
	ck2Pub, ck2Priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ck2ID := peercrypto.KeyID(suite.ID(), ck2Pub)
	cStmt, err := peercrypto.SignKeyRotationStatement(reg, charlieK1.SuiteID, charlieK1.KeyID, charlieK1.PrivateKey, ck2Pub, ck2Priv, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	cEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		charlieK1.SuiteID,
		ck2ID,
		ck2Priv,
		"https://bob.example.com",
		nil,
		&wicketv1.RotateKeyRequest{Statement: cStmt},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.RotateKey(t.Context(), cEnv); err != nil {
		t.Fatalf("RotateKey group-only peer: %v", err)
	}
	cKeys, err := st.Reader().ListPeerKeysByPeerID(t.Context(), charliePeer.ID)
	if err != nil || len(cKeys) != 2 {
		t.Fatalf("group-only peer keys = %d (err=%v), want 2", len(cKeys), err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPeerServiceRotateKeyRejectsRetiredOldKeyAndRateLimitsAfterVerify(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	st := openRotationTestStore(t)
	nowFn := func() time.Time { return now }
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithRegistry(reg), peercrypto.WithClock(nowFn))

	svc, err := peer.NewService(st, peer.Config{
		PublicURL:      "https://bob.example.com",
		Registry:       reg,
		Coder:          coder,
		PeerKeyLimiter: edge.NewLimiter(1, 1),
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.EnsureServerKeys(t.Context()); err != nil {
		t.Fatal(err)
	}

	_, aliceK1 := seedTestPeer(t, st, "https://alice.example.com", "Alice", true, now.UnixMilli())
	suite, _ := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	k2Pub, k2Priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k2ID := peercrypto.KeyID(suite.ID(), k2Pub)
	k3Pub, k3Priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k3ID := peercrypto.KeyID(suite.ID(), k3Pub)

	// Send 3 forged envelopes; they must not exhaust the burst-1 peerKeyLimiter.
	stmtK1K2, err := peercrypto.SignKeyRotationStatement(reg, aliceK1.SuiteID, aliceK1.KeyID, aliceK1.PrivateKey, k2Pub, k2Priv, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		forgedEnv, signErr := coder.SignMessage(
			wicketv1connect.PeerServiceRotateKeyProcedure,
			peercrypto.DirectionRequest,
			aliceK1.SuiteID,
			k2ID,
			k2Priv,
			"https://bob.example.com",
			nil,
			&wicketv1.RotateKeyRequest{Statement: stmtK1K2},
		)
		if signErr != nil {
			t.Fatal(signErr)
		}
		forgedEnv.Signature[0] ^= 0xff
		if _, rotErr := svc.RotateKey(t.Context(), forgedEnv); connect.CodeOf(rotErr) != connect.CodeUnauthenticated {
			t.Fatalf("forged RotateKey code = %v, want Unauthenticated", connect.CodeOf(rotErr))
		}
	}

	// Valid K1 -> K2 rotation still succeeds because forged requests did not consume the bucket.
	validEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		k2ID,
		k2Priv,
		"https://bob.example.com",
		nil,
		&wicketv1.RotateKeyRequest{Statement: stmtK1K2},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.RotateKey(t.Context(), validEnv); err != nil {
		t.Fatalf("valid RotateKey after forged burst failed: %v", err)
	}

	// Advance time so limiter refills; attempting to fork from retired K1 -> K3 must be rejected.
	now = now.Add(2 * time.Minute)
	forkStmt, err := peercrypto.SignKeyRotationStatement(reg, aliceK1.SuiteID, aliceK1.KeyID, aliceK1.PrivateKey, k3Pub, k3Priv, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	forkEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		k3ID,
		k3Priv,
		"https://bob.example.com",
		nil,
		&wicketv1.RotateKeyRequest{Statement: forkStmt},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.RotateKey(t.Context(), forkEnv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("fork from retired K1 = %v, want PermissionDenied", err)
	}
	if _, err = st.Reader().GetPeerKeyByKeyID(t.Context(), k3ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("forked K3 must not be pinned, got err=%v", err)
	}
}

func TestPeerServiceRotateKeyRapidDoubleRotation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	reg := peercrypto.DefaultRegistry()
	suite, _ := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)

	makeAliceChain := func(t *testing.T) (k1Pub, k3Pub, k3Priv []byte, k1ID, k2ID, k3ID string, s12, s23 *wicketv1.KeyRotationStatement) {
		t.Helper()
		var k1Priv, k2Pub, k2Priv []byte
		var err error
		k1Pub, k1Priv, err = suite.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		k2Pub, k2Priv, err = suite.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		k3Pub, k3Priv, err = suite.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		k1ID = peercrypto.KeyID(suite.ID(), k1Pub)
		k2ID = peercrypto.KeyID(suite.ID(), k2Pub)
		k3ID = peercrypto.KeyID(suite.ID(), k3Pub)
		s12, err = peercrypto.SignKeyRotationStatement(reg, suite.ID(), k1ID, k1Priv, k2Pub, k2Priv, now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		s23, err = peercrypto.SignKeyRotationStatement(reg, suite.ID(), k2ID, k2Priv, k3Pub, k3Priv, now.UnixMilli()+1000)
		if err != nil {
			t.Fatal(err)
		}
		return k1Pub, k3Pub, k3Priv, k1ID, k2ID, k3ID, s12, s23
	}

	seedKnownKey := func(t *testing.T, st *store.Store, baseURL, displayName, suiteID, keyID string, pub []byte) {
		t.Helper()
		urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL(baseURL)
		if err != nil {
			t.Fatal(err)
		}
		nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, displayName)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
			p, pErr := q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
				PublicID:              uuid.NewV7().String(),
				BaseUrlCiphertext:     urlCT,
				BaseUrlNonce:          urlNonce,
				BaseUrlBlindIndex:     urlIdx,
				DisplayNameCiphertext: nameCT,
				DisplayNameNonce:      nameNonce,
				SupportedSuites:       suiteID,
				CreatedAt:             now.UnixMilli(),
				UpdatedAt:             now.UnixMilli(),
			})
			if pErr != nil {
				return pErr
			}
			_, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
				PeerID:    p.ID,
				SuiteID:   suiteID,
				KeyID:     keyID,
				PublicKey: pub,
				CreatedAt: now.UnixMilli(),
			})
			return kErr
		}); err != nil {
			t.Fatal(err)
		}
	}

	makeMockGetServerKey := func(baseURL, suiteID string, activePub, activePriv []byte, chain []*wicketv1.KeyRotationStatement) *peerclient.Client {
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			var gskReq wicketv1.GetServerKeyRequest
			body, _ := io.ReadAll(req.Body)
			if err := proto.Unmarshal(body, &gskReq); err != nil {
				return nil, err
			}
			sig, err := peercrypto.SignServerKeyProof(reg, suiteID, activePriv, baseURL, gskReq.GetNonce())
			if err != nil {
				return nil, err
			}
			respBytes, _ := proto.Marshal(&wicketv1.GetServerKeyResponse{
				SuiteId:       suiteID,
				PublicKey:     activePub,
				BaseUrl:       baseURL,
				Signature:     sig,
				RotationChain: chain,
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/proto"}},
				Body:       io.NopCloser(bytes.NewReader(respBytes)),
				Request:    req,
			}, nil
		})
		return peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	}

	t.Run("old_k1_k2_task_signed_by_k3", func(t *testing.T) {
		t.Parallel()
		st := openRotationTestStore(t)
		k1Pub, k3Pub, k3Priv, k1ID, k2ID, k3ID, s12, s23 := makeAliceChain(t)
		seedKnownKey(t, st, "https://alice.example.com", "Alice", suite.ID(), k1ID, k1Pub)

		coder := peercrypto.NewEnvelopeCoder(peercrypto.WithRegistry(reg), peercrypto.WithClock(nowFn), peercrypto.WithSenderBaseURL("https://alice.example.com"))
		pc := makeMockGetServerKey("https://alice.example.com", suite.ID(), k3Pub, k3Priv, []*wicketv1.KeyRotationStatement{s12, s23})
		svc, err := peer.NewService(st, peer.Config{
			PublicURL:  "https://bob.example.com",
			Registry:   reg,
			Coder:      coder,
			PeerClient: pc,
			Now:        nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.EnsureServerKeys(t.Context()); err != nil {
			t.Fatal(err)
		}

		env, err := coder.SignMessage(
			wicketv1connect.PeerServiceRotateKeyProcedure,
			peercrypto.DirectionRequest,
			suite.ID(),
			k3ID,
			k3Priv,
			"https://bob.example.com",
			nil,
			&wicketv1.RotateKeyRequest{Statement: s12},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.RotateKey(t.Context(), env); err != nil {
			t.Fatalf("RotateKey K1->K2 signed by K3 failed: %v", err)
		}
		for _, wantID := range []string{k1ID, k2ID, k3ID} {
			if _, lookupErr := st.Reader().GetPeerKeyByKeyID(t.Context(), wantID); lookupErr != nil {
				t.Fatalf("expected key %s pinned: %v", wantID, lookupErr)
			}
		}
	})

	t.Run("k2_k3_arrives_before_k1_k2", func(t *testing.T) {
		t.Parallel()
		st := openRotationTestStore(t)
		k1Pub, k3Pub, k3Priv, k1ID, k2ID, k3ID, s12, s23 := makeAliceChain(t)
		seedKnownKey(t, st, "https://alice.example.com", "Alice", suite.ID(), k1ID, k1Pub)

		coder := peercrypto.NewEnvelopeCoder(peercrypto.WithRegistry(reg), peercrypto.WithClock(nowFn), peercrypto.WithSenderBaseURL("https://alice.example.com"))
		pc := makeMockGetServerKey("https://alice.example.com", suite.ID(), k3Pub, k3Priv, []*wicketv1.KeyRotationStatement{s12, s23})
		svc, err := peer.NewService(st, peer.Config{
			PublicURL:  "https://bob.example.com",
			Registry:   reg,
			Coder:      coder,
			PeerClient: pc,
			Now:        nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.EnsureServerKeys(t.Context()); err != nil {
			t.Fatal(err)
		}

		// K2 -> K3 arrives before Bob knows K2.
		env23, err := coder.SignMessage(
			wicketv1connect.PeerServiceRotateKeyProcedure,
			peercrypto.DirectionRequest,
			suite.ID(),
			k3ID,
			k3Priv,
			"https://bob.example.com",
			nil,
			&wicketv1.RotateKeyRequest{Statement: s23},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.RotateKey(t.Context(), env23); err != nil {
			t.Fatalf("out-of-order RotateKey K2->K3 failed: %v", err)
		}
		for _, wantID := range []string{k1ID, k2ID, k3ID} {
			if _, lookupErr := st.Reader().GetPeerKeyByKeyID(t.Context(), wantID); lookupErr != nil {
				t.Fatalf("expected key %s pinned: %v", wantID, lookupErr)
			}
		}

		// Delayed K1 -> K2 signed by K3 now succeeds idempotently.
		env12, err := coder.SignMessage(
			wicketv1connect.PeerServiceRotateKeyProcedure,
			peercrypto.DirectionRequest,
			suite.ID(),
			k3ID,
			k3Priv,
			"https://bob.example.com",
			nil,
			&wicketv1.RotateKeyRequest{Statement: s12},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.RotateKey(t.Context(), env12); err != nil {
			t.Fatalf("delayed RotateKey K1->K2 signed by K3 failed: %v", err)
		}
	})

	t.Run("ignores_untrusted_sender_base_url", func(t *testing.T) {
		t.Parallel()
		st := openRotationTestStore(t)
		k1Pub, k3Pub, k3Priv, k1ID, k2ID, k3ID, s12, s23 := makeAliceChain(t)
		seedKnownKey(t, st, "https://alice.example.com", "Alice", suite.ID(), k1ID, k1Pub)

		var dialedHosts []string
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			dialedHosts = append(dialedHosts, req.URL.Host)
			if req.URL.Host == "evil.example.com" {
				t.Errorf("must never dial attacker-supplied sender_base_url %s", req.URL.String())
				return nil, errors.New("unexpected dial to attacker host")
			}
			var gskReq wicketv1.GetServerKeyRequest
			body, _ := io.ReadAll(req.Body)
			if err := proto.Unmarshal(body, &gskReq); err != nil {
				return nil, err
			}
			sig, err := peercrypto.SignServerKeyProof(reg, suite.ID(), k3Priv, "https://alice.example.com", gskReq.GetNonce())
			if err != nil {
				return nil, err
			}
			respBytes, _ := proto.Marshal(&wicketv1.GetServerKeyResponse{
				SuiteId:       suite.ID(),
				PublicKey:     k3Pub,
				BaseUrl:       "https://alice.example.com",
				Signature:     sig,
				RotationChain: []*wicketv1.KeyRotationStatement{s12, s23},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/proto"}},
				Body:       io.NopCloser(bytes.NewReader(respBytes)),
				Request:    req,
			}, nil
		})
		pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
		coder := peercrypto.NewEnvelopeCoder(
			peercrypto.WithRegistry(reg),
			peercrypto.WithClock(nowFn),
			peercrypto.WithSenderBaseURL("https://evil.example.com"),
		)
		svc, err := peer.NewService(st, peer.Config{
			PublicURL:  "https://bob.example.com",
			Registry:   reg,
			Coder:      coder,
			PeerClient: pc,
			Now:        nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.EnsureServerKeys(t.Context()); err != nil {
			t.Fatal(err)
		}

		env, err := coder.SignMessage(
			wicketv1connect.PeerServiceRotateKeyProcedure,
			peercrypto.DirectionRequest,
			suite.ID(),
			k3ID,
			k3Priv,
			"https://bob.example.com",
			nil,
			&wicketv1.RotateKeyRequest{Statement: s12},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.RotateKey(t.Context(), env); err != nil {
			t.Fatalf("RotateKey with spoofed sender_base_url failed: %v", err)
		}
		if len(dialedHosts) != 1 || dialedHosts[0] != "alice.example.com" {
			t.Fatalf("dialed hosts = %v, want [alice.example.com]", dialedHosts)
		}
		for _, wantID := range []string{k1ID, k2ID, k3ID} {
			if _, lookupErr := st.Reader().GetPeerKeyByKeyID(t.Context(), wantID); lookupErr != nil {
				t.Fatalf("expected key %s pinned: %v", wantID, lookupErr)
			}
		}
	})
}

func TestPeerServiceRotateKeyRejectsExpiredRetiredEnvelopeKey(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	st := openRotationTestStore(t)
	nowFn := func() time.Time { return now }
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithRegistry(reg), peercrypto.WithClock(nowFn))

	svc, err := peer.NewService(st, peer.Config{
		PublicURL: "https://bob.example.com",
		Registry:  reg,
		Coder:     coder,
		Now:       nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.EnsureServerKeys(t.Context()); err != nil {
		t.Fatal(err)
	}

	_, aliceK1 := seedTestPeer(t, st, "https://alice.example.com", "Alice", true, now.UnixMilli())
	suite, _ := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	k2Pub, k2Priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k2ID := peercrypto.KeyID(suite.ID(), k2Pub)
	stmt12, err := peercrypto.SignKeyRotationStatement(reg, aliceK1.SuiteID, aliceK1.KeyID, aliceK1.PrivateKey, k2Pub, k2Priv, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	// First accept K1 -> K2 so K1 gets valid_until = now + 7d.
	envK2, err := coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		k2ID,
		k2Priv,
		"https://bob.example.com",
		nil,
		&wicketv1.RotateKeyRequest{Statement: stmt12},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.RotateKey(t.Context(), envK2); err != nil {
		t.Fatalf("RotateKey K1->K2: %v", err)
	}

	// Advance past grace period and resend K1->K2 signed by expired K1.
	now = now.Add(peercrypto.KeyRotationGracePeriod + time.Millisecond)
	envExpiredK1, err := coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		aliceK1.KeyID,
		aliceK1.PrivateKey,
		"https://bob.example.com",
		nil,
		&wicketv1.RotateKeyRequest{Statement: stmt12},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.RotateKey(t.Context(), envExpiredK1); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("RotateKey signed by expired retired K1 = %v, want Unauthenticated", err)
	}
}
