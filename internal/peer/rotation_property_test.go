package peer_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

type rotationModel struct {
	activeKey      string
	retiredKeys    map[string]int64 // keyID -> Alice's retiredAtUnixMs
	bobValidUntil  map[string]int64 // keyID -> Bob's valid_until (Bob's delivery time + 7d grace)
	pendingInvites map[string]int64 // invitePublicID -> expiresAtUnixMs
	revokedInvites map[string]int64 // invitePublicID -> revokedAtUnixMs
	now            time.Time
}

func checkRotationInvariants(
	t *testing.T,
	stepLabel string,
	m *rotationModel,
	aliceStore *store.Store,
	aliceSvc *peer.Service,
	bobStore *store.Store,
) {
	t.Helper()
	ctx := t.Context()
	nowMs := m.now.UnixMilli()

	// 1. Active key is never in retiredKeys.
	if _, inRetired := m.retiredKeys[m.activeKey]; inRetired {
		t.Fatalf("%s: activeKey %q is also in retiredKeys", stepLabel, m.activeKey)
	}

	// 2. pendingInvites and revokedInvites are disjoint.
	for id := range m.pendingInvites {
		if _, inRevoked := m.revokedInvites[id]; inRevoked {
			t.Fatalf("%s: invite %q is in both pendingInvites and revokedInvites", stepLabel, id)
		}
	}

	// 3. Alice's SQLite server_keys table matches model activeKey + retiredKeys.
	activeRow, err := aliceStore.Reader().GetActiveServerKey(ctx)
	if err != nil {
		t.Fatalf("%s: GetActiveServerKey: %v", stepLabel, err)
	}
	if activeRow.KeyID != m.activeKey || activeRow.IsActive != 1 || activeRow.RetiredAt.Valid {
		t.Fatalf("%s: active server_key = (%q, active=%d, retired=%v), want (%q, 1, null)",
			stepLabel, activeRow.KeyID, activeRow.IsActive, activeRow.RetiredAt, m.activeKey)
	}
	allServerKeys, err := aliceStore.Reader().ListServerKeys(ctx)
	if err != nil {
		t.Fatalf("%s: ListServerKeys: %v", stepLabel, err)
	}
	if len(allServerKeys) != 1+len(m.retiredKeys) {
		t.Fatalf("%s: server_keys count = %d, want %d", stepLabel, len(allServerKeys), 1+len(m.retiredKeys))
	}
	for _, sk := range allServerKeys {
		if sk.KeyID == m.activeKey {
			continue
		}
		wantRetiredAt, ok := m.retiredKeys[sk.KeyID]
		if !ok {
			t.Fatalf("%s: unexpected server_key %q in SQLite", stepLabel, sk.KeyID)
		}
		if sk.IsActive != 0 || !sk.RetiredAt.Valid || sk.RetiredAt.Int64 != wantRetiredAt {
			t.Fatalf("%s: retired server_key %q = (active=%d, retired=%v), want (0, %d)",
				stepLabel, sk.KeyID, sk.IsActive, sk.RetiredAt, wantRetiredAt)
		}
	}

	// 4. Alice's ListInvites returns exactly the unexpired pending invites in the model.
	listResp, err := aliceSvc.ListInvites(ctx, &wicketv1.ListInvitesRequest{})
	if err != nil {
		t.Fatalf("%s: ListInvites: %v", stepLabel, err)
	}
	wantUnexpired := make(map[string]struct{}, len(m.pendingInvites))
	for id, expAt := range m.pendingInvites {
		if expAt > nowMs {
			wantUnexpired[id] = struct{}{}
		}
	}
	if len(listResp.GetInvites()) != len(wantUnexpired) {
		t.Fatalf("%s: ListInvites len = %d, want %d", stepLabel, len(listResp.GetInvites()), len(wantUnexpired))
	}
	for _, inv := range listResp.GetInvites() {
		if _, ok := wantUnexpired[inv.GetId()]; !ok {
			t.Fatalf("%s: unexpected pending invite %q returned by ListInvites", stepLabel, inv.GetId())
		}
	}
	for id, wantRevAt := range m.revokedInvites {
		row, getErr := aliceStore.Reader().GetInviteByPublicID(ctx, id)
		if getErr != nil {
			t.Fatalf("%s: GetInviteByPublicID(%q): %v", stepLabel, id, getErr)
		}
		if !row.RevokedAt.Valid || row.RevokedAt.Int64 != wantRevAt {
			t.Fatalf("%s: revoked invite %q revoked_at = %v, want %d", stepLabel, id, row.RevokedAt, wantRevAt)
		}
	}

	// 5. Bob's peer_keys validity via peertransport.IsPeerKeyValid matches active + 7d grace period.
	activePeerKey, err := bobStore.Reader().GetPeerKeyByKeyID(ctx, m.activeKey)
	if err != nil {
		t.Fatalf("%s: bob GetPeerKeyByKeyID(active %q): %v", stepLabel, m.activeKey, err)
	}
	if !peertransport.IsPeerKeyValid(activePeerKey, nowMs) {
		t.Fatalf("%s: active key %q reported invalid by IsPeerKeyValid", stepLabel, m.activeKey)
	}
	for retiredID := range m.retiredKeys {
		pk, pkErr := bobStore.Reader().GetPeerKeyByKeyID(ctx, retiredID)
		if pkErr != nil {
			t.Fatalf("%s: bob GetPeerKeyByKeyID(retired %q): %v", stepLabel, retiredID, pkErr)
		}
		wantValidUntil, ok := m.bobValidUntil[retiredID]
		if !ok {
			t.Fatalf("%s: missing bobValidUntil for retired key %q", stepLabel, retiredID)
		}
		if !pk.ValidUntil.Valid || pk.ValidUntil.Int64 != wantValidUntil {
			t.Fatalf("%s: retired key %q valid_until = %v, want %d", stepLabel, retiredID, pk.ValidUntil, wantValidUntil)
		}
		if !peertransport.IsPeerKeyValid(pk, wantValidUntil) {
			t.Fatalf("%s: retired key %q invalid at exact grace boundary %d", stepLabel, retiredID, wantValidUntil)
		}
		if peertransport.IsPeerKeyValid(pk, wantValidUntil+1) {
			t.Fatalf("%s: retired key %q still valid past grace boundary %d", stepLabel, retiredID, wantValidUntil+1)
		}
		wantValid := nowMs <= wantValidUntil
		gotValid := peertransport.IsPeerKeyValid(pk, nowMs)
		if gotValid != wantValid {
			t.Fatalf("%s: IsPeerKeyValid(retired %q, now-validUntil=%dms) = %v, want %v",
				stepLabel, retiredID, nowMs-wantValidUntil, gotValid, wantValid)
		}
	}
	// Unknown key must not exist in bob's peer_keys and an expired key is invalid.
	if _, unknownErr := bobStore.Reader().GetPeerKeyByKeyID(ctx, "unknown-key-id"); !errors.Is(unknownErr, sql.ErrNoRows) {
		t.Fatalf("%s: unknown key lookup err = %v, want sql.ErrNoRows", stepLabel, unknownErr)
	}
	if peertransport.IsPeerKeyValid(sqlcgen.PeerKey{ValidUntil: sql.NullInt64{Int64: nowMs - 1, Valid: true}}, nowMs) {
		t.Fatalf("%s: synthetic expired key reported valid", stepLabel)
	}
}

func TestServerKeyRotation_StatefulModelProperty(t *testing.T) {
	t.Parallel()

	seeds := [][2]uint64{
		{0x507A7E01, 0x10203040},
		{0x507A7E02, 0x50607080},
		{0x507A7E03, 0x90A0B0C0},
	}

	for seedIdx, seed := range seeds {
		t.Run(fmt.Sprintf("seed_%02d", seedIdx), func(t *testing.T) {
			t.Parallel()
			rng := mrand.New(mrand.NewPCG(seed[0], seed[1]))
			reg := peercrypto.DefaultRegistry()

			m := &rotationModel{
				retiredKeys:    make(map[string]int64),
				bobValidUntil:  make(map[string]int64),
				pendingInvites: make(map[string]int64),
				revokedInvites: make(map[string]int64),
				now:            time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC),
			}
			nowFn := func() time.Time { return m.now }

			aliceStore := openRotationTestStore(t)
			bobStore := openRotationTestStore(t)

			discardLogger := slog.New(slog.DiscardHandler)
			allowStepUp := true
			aliceSvc, err := peer.NewService(aliceStore, peer.Config{
				PublicURL: "https://alice.example.com",
				Registry:  reg,
				Now:       nowFn,
				Logger:    discardLogger,
				RequireStepUp: func(context.Context) error {
					if !allowStepUp {
						return connect.NewError(connect.CodePermissionDenied, "step-up required")
					}
					return nil
				},
			})
			if err != nil {
				t.Fatalf("alice NewService: %v", err)
			}
			k0, err := aliceSvc.EnsureServerKeys(t.Context())
			if err != nil {
				t.Fatalf("alice EnsureServerKeys: %v", err)
			}
			m.activeKey = k0.KeyID

			coder := peercrypto.NewEnvelopeCoder(
				peercrypto.WithRegistry(reg),
				peercrypto.WithClock(nowFn),
				peercrypto.WithSenderBaseURL("https://alice.example.com"),
			)
			bobSvc, err := peer.NewService(bobStore, peer.Config{
				PublicURL: "https://bob.example.com",
				Registry:  reg,
				Coder:     coder,
				Now:       nowFn,
				Logger:    discardLogger,
			})
			if err != nil {
				t.Fatalf("bob NewService: %v", err)
			}
			if _, err = bobSvc.EnsureServerKeys(t.Context()); err != nil {
				t.Fatalf("bob EnsureServerKeys: %v", err)
			}

			// Pin Alice's initial key K0 on Bob.
			urlCT, urlNonce, urlIdx, err := bobStore.EncryptPeerBaseURL("https://alice.example.com")
			if err != nil {
				t.Fatal(err)
			}
			nameCT, nameNonce, err := bobStore.EncryptPeerDisplayName(urlIdx, "Alice")
			if err != nil {
				t.Fatal(err)
			}
			if err = bobStore.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
				p, pErr := q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
					PublicID:              "alice-peer-id",
					BaseUrlCiphertext:     urlCT,
					BaseUrlNonce:          urlNonce,
					BaseUrlBlindIndex:     urlIdx,
					DisplayNameCiphertext: nameCT,
					DisplayNameNonce:      nameNonce,
					SupportedSuites:       k0.SuiteID,
					CreatedAt:             m.now.UnixMilli(),
					UpdatedAt:             m.now.UnixMilli(),
				})
				if pErr != nil {
					return pErr
				}
				_, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
					PeerID:    p.ID,
					SuiteID:   k0.SuiteID,
					KeyID:     k0.KeyID,
					PublicKey: k0.PublicKey,
					CreatedAt: m.now.UnixMilli(),
				})
				return kErr
			}); err != nil {
				t.Fatalf("pin alice K0 on bob: %v", err)
			}

			// Track private keys and retired key order deterministically for fork tests.
			privByKeyID := map[string][]byte{k0.KeyID: k0.PrivateKey}
			var retiredOrder []string

			checkRotationInvariants(t, "init", m, aliceStore, aliceSvc, bobStore)

			// Execute a deterministic command sequence covering invites, valid/invalid rotations,
			// 7-day grace boundary clock advances, and retired-key fork rejections.
			const totalSteps = 36
			for step := range totalSteps {
				stepLabel := fmt.Sprintf("step=%d", step)
				op := rng.IntN(100)

				switch {
				case op < 30:
					// Create pending invite bound to active key.
					invResp, invErr := aliceSvc.CreateInvite(t.Context(), &wicketv1.CreateInviteRequest{
						Label: fmt.Sprintf("invite-%d", step),
					})
					if invErr != nil {
						t.Fatalf("%s: CreateInvite: %v", stepLabel, invErr)
					}
					parsed, parseErr := peercrypto.ParseInvite(invResp.GetInviteCode())
					if parseErr != nil {
						t.Fatalf("%s: ParseInviteCode: %v", stepLabel, parseErr)
					}
					if parsed.Fingerprint != m.activeKey {
						t.Fatalf("%s: invite bound to key %q, want active %q", stepLabel, parsed.Fingerprint, m.activeKey)
					}
					m.pendingInvites[invResp.GetInvite().GetId()] = invResp.GetInvite().GetExpiresAtUnixMs()

				case op < 55:
					// Rotate server key with valid step-up and propagate statement to Bob.
					allowStepUp = true
					oldKeyID := m.activeKey
					rotResp, rotErr := aliceSvc.RotateServerKey(t.Context(), &wicketv1.RotateServerKeyRequest{})
					if rotErr != nil {
						t.Fatalf("%s: RotateServerKey: %v", stepLabel, rotErr)
					}
					newKeyID := rotResp.GetKeyId()
					if newKeyID == "" || newKeyID == oldKeyID {
						t.Fatalf("%s: invalid rotated key_id %q (old=%q)", stepLabel, newKeyID, oldKeyID)
					}

					// Update reference model atomically: only unexpired pending invites
					// transition to revoked (Expired -> Revoked is forbidden).
					nowMs := m.now.UnixMilli()
					m.retiredKeys[oldKeyID] = nowMs
					retiredOrder = append(retiredOrder, oldKeyID)
					m.activeKey = newKeyID
					for id, expAt := range m.pendingInvites {
						if expAt > nowMs {
							m.revokedInvites[id] = nowMs
						}
					}
					clear(m.pendingInvites)

					// Verify 0 pending invites immediately after rotation.
					listAfter, listErr := aliceSvc.ListInvites(t.Context(), &wicketv1.ListInvitesRequest{})
					if listErr != nil {
						t.Fatalf("%s: ListInvites immediately after rotate: %v", stepLabel, listErr)
					}
					if len(listAfter.GetInvites()) != 0 {
						t.Fatalf("%s: expected 0 pending invites immediately after rotation, got %d", stepLabel, len(listAfter.GetInvites()))
					}

					// Deliver the recorded rotation statement to Bob so Bob pins newKeyID
					// and starts the 7-day grace period on oldKeyID.
					rots, listRotErr := aliceStore.Reader().ListServerKeyRotations(t.Context())
					if listRotErr != nil || len(rots) == 0 {
						t.Fatalf("%s: ListServerKeyRotations: len=%d err=%v", stepLabel, len(rots), listRotErr)
					}
					latestRot := rots[len(rots)-1]
					var stmt wicketv1.KeyRotationStatement
					if uErr := proto.Unmarshal(latestRot.StatementProto, &stmt); uErr != nil {
						t.Fatalf("%s: unmarshal rotation statement: %v", stepLabel, uErr)
					}
					newRow, keyErr := aliceStore.Reader().GetActiveServerKey(t.Context())
					if keyErr != nil {
						t.Fatalf("%s: GetActiveServerKey: %v", stepLabel, keyErr)
					}
					newKey, decErr := aliceStore.DecryptServerKey(newRow)
					if decErr != nil {
						t.Fatalf("%s: DecryptServerKey: %v", stepLabel, decErr)
					}
					privByKeyID[newKey.KeyID] = newKey.PrivateKey

					// Deliver the recorded rotation statement to Bob after a non-zero delay so Bob's
					// 7-day grace period starts at Bob's delivery clock, distinct from Alice's retired_at.
					m.now = m.now.Add(time.Duration(1+rng.IntN(120)) * time.Second)
					env, signErr := coder.SignMessage(
						wicketv1connect.PeerServiceRotateKeyProcedure,
						peercrypto.DirectionRequest,
						newKey.SuiteID,
						newKey.KeyID,
						newKey.PrivateKey,
						"https://bob.example.com",
						nil,
						&wicketv1.RotateKeyRequest{Statement: &stmt},
					)
					if signErr != nil {
						t.Fatalf("%s: sign RotateKey: %v", stepLabel, signErr)
					}
					if _, bobErr := bobSvc.RotateKey(t.Context(), env); bobErr != nil {
						t.Fatalf("%s: bob.RotateKey: %v", stepLabel, bobErr)
					}
					m.bobValidUntil[oldKeyID] = m.now.UnixMilli() + peercrypto.KeyRotationGracePeriod.Milliseconds()

				case op < 65:
					// Invalid command: RotateServerKey without step-up must fail and leave state unchanged.
					allowStepUp = false
					if _, rotErr := aliceSvc.RotateServerKey(t.Context(), &wicketv1.RotateServerKeyRequest{}); connect.CodeOf(rotErr) != connect.CodePermissionDenied {
						t.Fatalf("%s: RotateServerKey without step-up = %v, want PermissionDenied", stepLabel, rotErr)
					}
					allowStepUp = true

				case op < 75:
					// Invalid command: attempting to fork a rotation from an already-retired key must be rejected.
					if len(retiredOrder) > 0 {
						retiredID := retiredOrder[rng.IntN(len(retiredOrder))]
						suite, suiteErr := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
						if suiteErr != nil {
							t.Fatal(suiteErr)
						}
						forkPub, forkPriv, genErr := suite.GenerateKey()
						if genErr != nil {
							t.Fatal(genErr)
						}
						forkID := peercrypto.KeyID(suite.ID(), forkPub)
						forkStmt, stmtErr := peercrypto.SignKeyRotationStatement(
							reg, suite.ID(), retiredID, privByKeyID[retiredID], forkPub, forkPriv, m.now.UnixMilli(),
						)
						if stmtErr != nil {
							t.Fatal(stmtErr)
						}
						forkEnv, signErr := coder.SignMessage(
							wicketv1connect.PeerServiceRotateKeyProcedure,
							peercrypto.DirectionRequest,
							suite.ID(),
							forkID,
							forkPriv,
							"https://bob.example.com",
							nil,
							&wicketv1.RotateKeyRequest{Statement: forkStmt},
						)
						if signErr != nil {
							t.Fatal(signErr)
						}
						if _, bobErr := bobSvc.RotateKey(t.Context(), forkEnv); connect.CodeOf(bobErr) != connect.CodePermissionDenied {
							t.Fatalf("%s: fork from retired key %q = %v, want PermissionDenied", stepLabel, retiredID, bobErr)
						}
					}

				default:
					// Advance fake clock, deliberately hitting exact 7-day grace boundary and past it.
					deltas := []time.Duration{
						6 * time.Hour,
						24 * time.Hour,
						3 * 24 * time.Hour,
						peercrypto.KeyRotationGracePeriod,
						peercrypto.KeyRotationGracePeriod + time.Millisecond,
					}
					m.now = m.now.Add(deltas[rng.IntN(len(deltas))])
				}

				checkRotationInvariants(t, stepLabel, m, aliceStore, aliceSvc, bobStore)
			}

			// Explicit 7-day boundary check on the final active key if any retired keys remain within grace.
			m.now = m.now.Add(peercrypto.KeyRotationGracePeriod + time.Millisecond)
			checkRotationInvariants(t, "post_grace_final", m, aliceStore, aliceSvc, bobStore)
		})
	}
}
