package e2eeserver_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/e2ee"
	"github.com/wicketorg/wicket/internal/e2eeserver"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/server"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type handlerTransport struct {
	mu       sync.RWMutex
	handlers map[string]http.Handler
}

func (ht *handlerTransport) register(baseURL string, h http.Handler) {
	ht.mu.Lock()
	defer ht.mu.Unlock()
	ht.handlers[baseURL] = h
}

func (ht *handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	origin := req.URL.Scheme + "://" + req.URL.Host
	ht.mu.RLock()
	h, ok := ht.handlers[origin]
	ht.mu.RUnlock()
	if !ok {
		return nil, errors.New("unknown test peer origin")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

type testNode struct {
	app     *server.App
	dataDir string
	kek     []byte
	baseURL string
	logs    *logBuffer
}

func newTestNode(t *testing.T, rt *handlerTransport, baseURL string, nowFn func() time.Time) *testNode {
	t.Helper()
	dataDir := t.TempDir()
	kek := bytes.Repeat([]byte{0x42}, 32)
	logs := &logBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:   dataDir,
		KEK:       kek,
		PublicURL: baseURL,
		PeerClientConfig: &peerclient.Config{
			AllowPrivatePeers: true,
			Transport:         rt,
		},
		Now:    nowFn,
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("server.NewApp(%s): %v", baseURL, err)
	}
	t.Cleanup(func() { _ = app.Close() })
	rt.register(baseURL, app.Handler())
	return &testNode{
		app:     app,
		dataDir: dataDir,
		kek:     kek,
		baseURL: baseURL,
		logs:    logs,
	}
}

func activeKey(t *testing.T, st *store.Store) store.ServerKey {
	t.Helper()
	row, err := st.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatalf("GetActiveServerKey: %v", err)
	}
	k, err := st.DecryptServerKey(row)
	if err != nil {
		t.Fatalf("DecryptServerKey: %v", err)
	}
	return k
}

func linkPeers(t *testing.T, a, b *testNode, nowMs int64) (aPeerIDOnB, bPeerIDOnA string) {
	t.Helper()
	keyA := activeKey(t, a.app.Store)
	keyB := activeKey(t, b.app.Store)

	insert := func(st *store.Store, peerURL, name string, k store.ServerKey) string {
		urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL(peerURL)
		if err != nil {
			t.Fatal(err)
		}
		nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, name)
		if err != nil {
			t.Fatal(err)
		}
		pubID := uuid.NewV7().String()
		if err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
			p, pErr := q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
				PublicID:              pubID,
				BaseUrlCiphertext:     urlCT,
				BaseUrlNonce:          urlNonce,
				BaseUrlBlindIndex:     urlIdx,
				DisplayNameCiphertext: nameCT,
				DisplayNameNonce:      nameNonce,
				SupportedSuites:       k.SuiteID,
				CreatedAt:             nowMs,
				UpdatedAt:             nowMs,
			})
			if pErr != nil {
				return pErr
			}
			_, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
				PeerID:    p.ID,
				SuiteID:   k.SuiteID,
				KeyID:     k.KeyID,
				PublicKey: k.PublicKey,
				CreatedAt: nowMs,
			})
			return kErr
		}); err != nil {
			t.Fatal(err)
		}
		return pubID
	}

	bPeerIDOnA = insert(a.app.Store, b.baseURL, "Bob", keyB)
	aPeerIDOnB = insert(b.app.Store, a.baseURL, "Alice", keyA)
	return aPeerIDOnB, bPeerIDOnA
}

func makeTestIdentity(t *testing.T) *e2ee.OwnerIdentity {
	t.Helper()
	mk, err := e2ee.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := e2ee.DeriveOwnerIdentity(mk)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func makeSignedPreKey(t *testing.T, id *e2ee.OwnerIdentity) (spkX, spkKEM, sig []byte) {
	t.Helper()
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	spkX = xPriv.PublicKey().Bytes()
	spkKEM = dk.EncapsulationKey().Bytes()
	sig, err = e2ee.SignPreKeyTranscript(id.Ed25519Priv, spkX, spkKEM)
	if err != nil {
		t.Fatal(err)
	}
	return spkX, spkKEM, sig
}

func makeOPK(t *testing.T, id *e2ee.OwnerIdentity, prekeyID uint32) *wicketv1.OneTimePreKey {
	t.Helper()
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	xPub := xPriv.PublicKey().Bytes()
	kemPub := dk.EncapsulationKey().Bytes()
	sig, err := e2ee.SignOneTimePreKey(id.Ed25519Priv, prekeyID, xPub, kemPub)
	if err != nil {
		t.Fatal(err)
	}
	return &wicketv1.OneTimePreKey{
		PrekeyId:    prekeyID,
		X25519Pub:   xPub,
		Mlkem768Pub: kemPub,
		OpkSig:      sig,
	}
}

func makeEncryptedPayload(suite string, headerLen int) *wicketv1.EncryptedPayload {
	return &wicketv1.EncryptedPayload{
		CipherSuite: suite,
		Header:      bytes.Repeat([]byte{0x11}, headerLen),
		Nonce:       bytes.Repeat([]byte{0x22}, 12),
		Ciphertext:  bytes.Repeat([]byte{0x33}, peercrypto.PaddingBucketSize+peercrypto.AEADTagSize),
	}
}

func TestKeyVaultAndRotationResign(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	linkPeers(t, alice, bob, now.UnixMilli())

	// Initially absent.
	getEmpty, err := alice.app.E2EE.GetKeyVault(t.Context(), &wicketv1.GetKeyVaultRequest{})
	if err != nil {
		t.Fatalf("GetKeyVault empty: %v", err)
	}
	if getEmpty.GetExists() {
		t.Fatal("expected vault to not exist yet")
	}

	// Reject invalid key lengths.
	if _, err = alice.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   []byte{1, 2, 3},
		IdentityMlkem768Pub: bytes.Repeat([]byte{1}, 1184),
		IdentityEd25519Pub:  bytes.Repeat([]byte{2}, 32),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for bad x25519 pub, got %v", err)
	}

	id := makeTestIdentity(t)
	prfWrap := bytes.Repeat([]byte{0xAA}, 60)
	prfSalt := bytes.Repeat([]byte{0xBB}, 32)
	prfCred := bytes.Repeat([]byte{0xCC}, 16)

	putResp, err := alice.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   id.X25519Pub,
		IdentityMlkem768Pub: id.MLKEM768Pub,
		IdentityEd25519Pub:  id.Ed25519Pub,
		PrfWrappedMasterKey: prfWrap,
		PrfSalt:             prfSalt,
		PrfCredentialId:     prfCred,
	})
	if err != nil {
		t.Fatalf("PutKeyVault: %v", err)
	}
	k1 := activeKey(t, alice.app.Store)
	if err = peercrypto.VerifyOwnerE2EEBinding(peercrypto.DefaultRegistry(), k1.SuiteID, k1.PublicKey, putResp.GetIdentityBinding()); err != nil {
		t.Fatalf("VerifyOwnerE2EEBinding K1: %v", err)
	}

	getResp, err := alice.app.E2EE.GetKeyVault(t.Context(), &wicketv1.GetKeyVaultRequest{})
	if err != nil {
		t.Fatalf("GetKeyVault: %v", err)
	}
	if !getResp.GetExists() || !bytes.Equal(getResp.GetPrfWrappedMasterKey(), prfWrap) || !bytes.Equal(getResp.GetPrfSalt(), prfSalt) {
		t.Fatalf("unexpected GetKeyVault response: %+v", getResp)
	}

	// GetServerKey exposes the signed binding.
	serverKeyResp, err := alice.app.Peer.GetServerKey(t.Context(), &wicketv1.GetServerKeyRequest{Nonce: bytes.Repeat([]byte{0x09}, 32)})
	if err != nil {
		t.Fatalf("GetServerKey: %v", err)
	}
	if serverKeyResp.GetOwnerE2EeBinding().GetSigningKeyId() != k1.KeyID {
		t.Fatalf("GetServerKey binding signing_key_id = %q, want %q", serverKeyResp.GetOwnerE2EeBinding().GetSigningKeyId(), k1.KeyID)
	}

	// Rotate server key via CLI `wicket rotate-key` (which wires ResignOwnerE2EEBindingFunc).
	dbPath := filepath.Join(alice.dataDir, "wicket.db")
	kekHex := hex.EncodeToString(alice.kek)
	var out bytes.Buffer
	if err = server.RunCLI(t.Context(), []string{"rotate-key", "--db", dbPath}, server.CLIOptions{
		Getenv: func(k string) string {
			if k == "WICKET_KEY_ENCRYPTION_KEY" {
				return kekHex
			}
			return ""
		},
		Stdout: &out,
	}); err != nil {
		t.Fatalf("wicket rotate-key: %v", err)
	}

	k2 := activeKey(t, alice.app.Store)
	if k2.KeyID == k1.KeyID {
		t.Fatal("expected rotated key ID to differ from K1")
	}

	// Vault binding was atomically re-signed with K2.
	getAfter, err := alice.app.E2EE.GetKeyVault(t.Context(), &wicketv1.GetKeyVaultRequest{})
	if err != nil {
		t.Fatalf("GetKeyVault after rotate-key: %v", err)
	}
	if err = peercrypto.VerifyOwnerE2EEBinding(peercrypto.DefaultRegistry(), k2.SuiteID, k2.PublicKey, getAfter.GetIdentityBinding()); err != nil {
		t.Fatalf("VerifyOwnerE2EEBinding K2: %v", err)
	}
	if getAfter.GetIdentityBinding().GetSigningKeyId() != k2.KeyID {
		t.Fatalf("expected binding signing_key_id %q, got %q", k2.KeyID, getAfter.GetIdentityBinding().GetSigningKeyId())
	}

	// Outbound RotateKey task in control_outbox carries the K2-signed binding.
	tasks, err := alice.app.Store.Reader().ListDueControlOutbox(t.Context(), sqlcgen.ListDueControlOutboxParams{
		NextAttemptAt: math.MaxInt64,
		Limit:         10,
	})
	if err != nil || len(tasks) != 1 {
		t.Fatalf("ListDueControlOutbox: len=%d err=%v", len(tasks), err)
	}
	rawPayload, err := alice.app.Store.DecryptControlOutboxPayload(tasks[0].RpcType, tasks[0].PeerID, tasks[0].DedupeKey, tasks[0].PayloadCiphertext, tasks[0].PayloadNonce)
	if err != nil {
		t.Fatalf("DecryptControlOutboxPayload: %v", err)
	}
	var rotReq wicketv1.RotateKeyRequest
	if err = proto.Unmarshal(rawPayload, &rotReq); err != nil {
		t.Fatalf("unmarshal RotateKeyRequest: %v", err)
	}
	if err = peercrypto.VerifyOwnerE2EEBinding(peercrypto.DefaultRegistry(), k2.SuiteID, k2.PublicKey, rotReq.GetReSignedBinding()); err != nil {
		t.Fatalf("RotateKeyRequest.ReSignedBinding invalid under K2: %v", err)
	}

	// GetServerKey now returns the K2-signed binding.
	serverKeyResp2, err := alice.app.Peer.GetServerKey(t.Context(), &wicketv1.GetServerKeyRequest{Nonce: bytes.Repeat([]byte{0x0A}, 32)})
	if err != nil {
		t.Fatalf("GetServerKey after rotate: %v", err)
	}
	if err = peercrypto.VerifyOwnerE2EEBinding(peercrypto.DefaultRegistry(), k2.SuiteID, k2.PublicKey, serverKeyResp2.GetOwnerE2EeBinding()); err != nil {
		t.Fatalf("GetServerKey binding invalid under K2: %v", err)
	}
}

func TestPreKeyBundleAndRotatedFetch(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	_, bobIDOnAlice := linkPeers(t, alice, bob, now.UnixMilli())

	bobIdentity := makeTestIdentity(t)
	if _, err := bob.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   bobIdentity.X25519Pub,
		IdentityMlkem768Pub: bobIdentity.MLKEM768Pub,
		IdentityEd25519Pub:  bobIdentity.Ed25519Pub,
	}); err != nil {
		t.Fatalf("Bob PutKeyVault: %v", err)
	}

	spkX, spkKEM, spkSig := makeSignedPreKey(t, bobIdentity)

	// Invalid signature must be rejected.
	badSig := bytes.Clone(spkSig)
	badSig[0] ^= 0xFF
	if _, err := bob.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX,
		SignedPrekeyMlkem768Pub: spkKEM,
		SignedPrekeySig:         badSig,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for bad signed_prekey_sig, got %v", err)
	}

	opk1 := makeOPK(t, bobIdentity, 1)
	wantOPKSig := bytes.Clone(opk1.GetOpkSig())

	// Missing opk_sig must be rejected.
	opkMissingSig := &wicketv1.OneTimePreKey{
		PrekeyId:    99,
		X25519Pub:   opk1.GetX25519Pub(),
		Mlkem768Pub: opk1.GetMlkem768Pub(),
	}
	if _, err := bob.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX,
		SignedPrekeyMlkem768Pub: spkKEM,
		SignedPrekeySig:         spkSig,
		OnetimePrekeys:          []*wicketv1.OneTimePreKey{opkMissingSig},
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for missing opk_sig, got %v", err)
	}

	// Tampered opk_sig must be rejected.
	badOPKSig := bytes.Clone(wantOPKSig)
	badOPKSig[0] ^= 0xFF
	opkBadSig := &wicketv1.OneTimePreKey{
		PrekeyId:    1,
		X25519Pub:   opk1.GetX25519Pub(),
		Mlkem768Pub: opk1.GetMlkem768Pub(),
		OpkSig:      badOPKSig,
	}
	if _, err := bob.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX,
		SignedPrekeyMlkem768Pub: spkKEM,
		SignedPrekeySig:         spkSig,
		OnetimePrekeys:          []*wicketv1.OneTimePreKey{opkBadSig},
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for invalid opk_sig, got %v", err)
	}

	uploadResp, err := bob.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX,
		SignedPrekeyMlkem768Pub: spkKEM,
		SignedPrekeySig:         spkSig,
		OnetimePrekeys:          []*wicketv1.OneTimePreKey{opk1},
	})
	if err != nil {
		t.Fatalf("UploadPreKeyBundle: %v", err)
	}
	if uploadResp.GetAvailableOnetimePrekeys() != 1 {
		t.Fatalf("available OPKs = %d, want 1", uploadResp.GetAvailableOnetimePrekeys())
	}

	// First fetch consumes OPK 1 and triggers prekey_pool_low (remaining 0 < 10).
	fetched1, err := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
	if err != nil {
		t.Fatalf("FetchPeerPreKeyBundle 1: %v", err)
	}
	b1 := fetched1.GetBundle()
	if b1.GetOnetimePrekeyId() != 1 || !bytes.Equal(b1.GetOnetimePrekeyX25519Pub(), opk1.GetX25519Pub()) || !bytes.Equal(b1.GetOnetimePrekeySig(), wantOPKSig) {
		t.Fatalf("unexpected OPK on first fetch: id=%d sigLen=%d", b1.GetOnetimePrekeyId(), len(b1.GetOnetimePrekeySig()))
	}
	if !strings.Contains(bob.logs.String(), "prekey_pool_low") {
		t.Fatalf("expected prekey_pool_low warning in Bob logs, got %s", bob.logs.String())
	}

	// Second fetch succeeds with OPK depleted (onetime_prekey_id == 0).
	fetched2, err := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
	if err != nil {
		t.Fatalf("FetchPeerPreKeyBundle 2: %v", err)
	}
	if fetched2.GetBundle().GetOnetimePrekeyId() != 0 {
		t.Fatalf("expected depleted OPK id 0, got %d", fetched2.GetBundle().GetOnetimePrekeyId())
	}

	// Rotate Bob's server key; Alice's FetchPeerPreKeyBundle catches up via SignedPeerCallWithResolver.
	kekHex := hex.EncodeToString(bob.kek)
	if err = server.RunCLI(t.Context(), []string{"rotate-key", "--db", filepath.Join(bob.dataDir, "wicket.db")}, server.CLIOptions{
		Getenv: func(k string) string {
			if k == "WICKET_KEY_ENCRYPTION_KEY" {
				return kekHex
			}
			return ""
		},
	}); err != nil {
		t.Fatalf("Bob rotate-key: %v", err)
	}
	bobK2 := activeKey(t, bob.app.Store)
	fetched3, err := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
	if err != nil {
		t.Fatalf("FetchPeerPreKeyBundle after Bob rotation: %v", err)
	}
	if err = peercrypto.VerifyOwnerE2EEBinding(peercrypto.DefaultRegistry(), bobK2.SuiteID, bobK2.PublicKey, fetched3.GetBundle().GetIdentityBinding()); err != nil {
		t.Fatalf("fetched binding invalid under Bob K2: %v", err)
	}
}

func TestRatchetStateCASAndVaultAndContactName(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	_, bobIDOnAlice := linkPeers(t, alice, bob, now.UnixMilli())

	// Ratchet state CAS lifecycle.
	empty, err := alice.app.E2EE.GetRatchetState(t.Context(), &wicketv1.GetRatchetStateRequest{SessionId: "sess-1"})
	if err != nil || empty.GetExists() {
		t.Fatalf("GetRatchetState empty: exists=%v err=%v", empty.GetExists(), err)
	}
	nonce := bytes.Repeat([]byte{0x01}, 12)
	ct1 := bytes.Repeat([]byte{0x02}, 48)
	put1, err := alice.app.E2EE.PutRatchetState(t.Context(), &wicketv1.PutRatchetStateRequest{
		SessionId:       "sess-1",
		ExpectedVersion: 0,
		Nonce:           nonce,
		Ciphertext:      ct1,
	})
	if err != nil || put1.GetVersion() != 1 {
		t.Fatalf("PutRatchetState create: v=%d err=%v", put1.GetVersion(), err)
	}

	// Duplicate create fails with FailedPrecondition and logs ratchet_cas_conflict_total.
	if _, err = alice.app.E2EE.PutRatchetState(t.Context(), &wicketv1.PutRatchetStateRequest{
		SessionId:       "sess-1",
		ExpectedVersion: 0,
		Nonce:           nonce,
		Ciphertext:      ct1,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition on duplicate create, got %v", err)
	}
	if !strings.Contains(alice.logs.String(), "ratchet_cas_conflict_total") {
		t.Fatalf("expected ratchet_cas_conflict_total log, got %s", alice.logs.String())
	}

	ct2 := bytes.Repeat([]byte{0x03}, 48)
	put2, err := alice.app.E2EE.PutRatchetState(t.Context(), &wicketv1.PutRatchetStateRequest{
		SessionId:       "sess-1",
		ExpectedVersion: 1,
		Nonce:           nonce,
		Ciphertext:      ct2,
	})
	if err != nil || put2.GetVersion() != 2 {
		t.Fatalf("PutRatchetState update: v=%d err=%v", put2.GetVersion(), err)
	}
	if _, err = alice.app.E2EE.PutRatchetState(t.Context(), &wicketv1.PutRatchetStateRequest{
		SessionId:       "sess-1",
		ExpectedVersion: 1,
		Nonce:           nonce,
		Ciphertext:      ct1,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition on stale update, got %v", err)
	}

	// Encrypted contact nickname persisted and returned by ListContacts.
	encNick := bytes.Repeat([]byte{0x55}, 36)
	if _, err = alice.app.E2EE.UpdateEncryptedContactName(t.Context(), &wicketv1.UpdateEncryptedContactNameRequest{
		ContactId:         bobIDOnAlice,
		EncryptedNickname: encNick,
	}); err != nil {
		t.Fatalf("UpdateEncryptedContactName: %v", err)
	}
	contacts, err := alice.app.Peer.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil || len(contacts.GetContacts()) != 1 {
		t.Fatalf("ListContacts: len=%d err=%v", len(contacts.GetContacts()), err)
	}
	if !bytes.Equal(contacts.GetContacts()[0].GetEncryptedNickname(), encNick) {
		t.Fatal("ListContacts did not return encrypted_nickname")
	}

	// Encrypted DM message + SaveMessageVaultCiphertext.
	dmConvID := contacts.GetContacts()[0].GetConversationId()
	if dmConvID == "" {
		// Create DM conversation directly for test.
		var bobRow sqlcgen.Peer
		bobRow, err = alice.app.Store.Reader().GetPeerByPublicID(t.Context(), bobIDOnAlice)
		if err != nil {
			t.Fatal(err)
		}
		if err = alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
			c, cErr := q.InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
				PublicID:  uuid.NewV7().String(),
				Kind:      "dm",
				CreatedAt: now.UnixMilli(),
				UpdatedAt: now.UnixMilli(),
			})
			if cErr != nil {
				return cErr
			}
			dmConvID = c.PublicID
			return q.InsertConversationMember(t.Context(), sqlcgen.InsertConversationMemberParams{
				ConversationID: c.ID,
				PeerID:         bobRow.ID,
				CreatedAt:      now.UnixMilli(),
			})
		}); err != nil {
			t.Fatal(err)
		}
	}

	transit := makeEncryptedPayload("pqxdh-dr-v1", 41)
	sendResp, err := alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: dmConvID,
		TransitPayload: transit,
	})
	if err != nil {
		t.Fatalf("SendMessage encrypted DM: %v", err)
	}
	msgID := sendResp.GetMessage().GetId()
	if sendResp.GetMessage().GetTransitPayload().GetCipherSuite() != "pqxdh-dr-v1" {
		t.Fatalf("unexpected transit payload suite: %+v", sendResp.GetMessage().GetTransitPayload())
	}

	vaultNonce := bytes.Repeat([]byte{0x77}, 12)
	vaultCT := bytes.Repeat([]byte{0x88}, 272)
	if _, err = alice.app.E2EE.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		ConversationId:  dmConvID,
		MessageId:       msgID,
		VaultNonce:      vaultNonce,
		VaultCiphertext: vaultCT,
	}); err != nil {
		t.Fatalf("SaveMessageVaultCiphertext: %v", err)
	}
	listed, err := alice.app.Messaging.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: dmConvID})
	if err != nil || len(listed.GetMessages()) != 1 {
		t.Fatalf("ListMessages: len=%d err=%v", len(listed.GetMessages()), err)
	}
	gotMsg := listed.GetMessages()[0]
	if !bytes.Equal(gotMsg.GetVaultNonce(), vaultNonce) || !bytes.Equal(gotMsg.GetVaultCiphertext(), vaultCT) {
		t.Fatal("ListMessages did not return saved vault ciphertext")
	}
	if !bytes.Equal(gotMsg.GetTransitPayload().GetCiphertext(), transit.GetCiphertext()) {
		t.Fatal("ListMessages did not return transit payload")
	}
	convs, err := alice.app.Messaging.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil || len(convs.GetConversations()) != 1 {
		t.Fatalf("ListConversations: len=%d err=%v", len(convs.GetConversations()), err)
	}
	if !bytes.Equal(convs.GetConversations()[0].GetPeer().GetEncryptedNickname(), encNick) {
		t.Fatal("ListConversations did not return encrypted_nickname on Conversation.Peer")
	}
}

func TestSenderKeyDistributionAndEncryptedGroupFlows(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	aliceIDOnBob, bobIDOnAlice := linkPeers(t, alice, bob, now.UnixMilli())

	// Create encrypted group with per-invitee metadata key.
	encName1 := bytes.Repeat([]byte{0xA1}, 40)
	metaKey := makeEncryptedPayload("sk-dist-v1", 41)
	createResp, err := alice.app.Group.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: encName1,
		ContactIds:    []string{bobIDOnAlice},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: bobIDOnAlice, EncryptedMetadataKey: metaKey},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup encrypted: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	if !bytes.Equal(createResp.GetConversation().GetEncryptedName(), encName1) {
		t.Fatal("CreateGroup did not echo encrypted_name")
	}

	// Verify outgoing invite carries encrypted_name and encrypted_metadata_key.
	invites, err := alice.app.Group.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
	if err != nil || len(invites.GetInvites()) != 1 {
		t.Fatalf("ListGroupInvites: len=%d err=%v", len(invites.GetInvites()), err)
	}
	if !bytes.Equal(invites.GetInvites()[0].GetEncryptedName(), encName1) {
		t.Fatal("GroupInvite missing encrypted_name")
	}
	if !bytes.Equal(invites.GetInvites()[0].GetEncryptedMetadataKey().GetCiphertext(), metaKey.GetCiphertext()) {
		t.Fatal("GroupInvite missing encrypted_metadata_key")
	}

	// Rename group with encrypted_name and verify SystemEvent.encrypted_new_name.
	encName2 := bytes.Repeat([]byte{0xB2}, 44)
	renameResp, err := alice.app.Group.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: groupID,
		EncryptedName:  encName2,
	})
	if err != nil {
		t.Fatalf("RenameGroup encrypted: %v", err)
	}
	if !bytes.Equal(renameResp.GetConversation().GetEncryptedName(), encName2) {
		t.Fatal("RenameGroup did not update encrypted_name")
	}
	msgs, err := alice.app.Messaging.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: groupID})
	if err != nil || len(msgs.GetMessages()) != 1 {
		t.Fatalf("ListMessages after rename: len=%d err=%v", len(msgs.GetMessages()), err)
	}
	if !bytes.Equal(msgs.GetMessages()[0].GetSystemEvent().GetEncryptedNewName(), encName2) {
		t.Fatal("SystemEvent missing encrypted_new_name")
	}

	// Add Bob to Alice's group membership and Alice to Bob's group conversation for SK dist & DM request tests.
	aliceRowOnBob, err := bob.app.Store.Reader().GetPeerByPublicID(t.Context(), aliceIDOnBob)
	if err != nil {
		t.Fatal(err)
	}
	bobRowOnAlice, err := alice.app.Store.Reader().GetPeerByPublicID(t.Context(), bobIDOnAlice)
	if err != nil {
		t.Fatal(err)
	}
	aliceConv, err := alice.app.Store.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatal(err)
	}
	if err = alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		return q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: aliceConv.ID,
			PeerID:         bobRowOnAlice.ID,
			Role:           "member",
			CreatedAt:      now.UnixMilli(),
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err = bob.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		c, cErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:      groupID,
			EncryptedName: encName2,
			OwnRole:       "member",
			CreatedAt:     now.UnixMilli(),
			UpdatedAt:     now.UnixMilli(),
		})
		if cErr != nil {
			return cErr
		}
		return q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: c.ID,
			PeerID:         aliceRowOnBob.ID,
			Role:           "owner",
			CreatedAt:      now.UnixMilli(),
		})
	}); err != nil {
		t.Fatal(err)
	}

	// SendSenderKeyDistribution queues in control_outbox; deliver directly via signed envelope to Bob.
	skPayload := makeEncryptedPayload("sender-key-v1", peercrypto.SenderKeyHeaderBytes)
	if _, err = alice.app.E2EE.SendSenderKeyDistribution(t.Context(), &wicketv1.SendSenderKeyDistributionRequest{
		GroupId: groupID,
		PeerId:  bobIDOnAlice,
		Payload: skPayload,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for wrong cipher_suite, got %v", err)
	}

	distID := uuid.NewV7().String()
	skDistPayload := makeEncryptedPayload("sk-dist-v1", 41)
	if _, err = alice.app.E2EE.SendSenderKeyDistribution(t.Context(), &wicketv1.SendSenderKeyDistributionRequest{
		GroupId:        groupID,
		PeerId:         bobIDOnAlice,
		DistributionId: distID,
		Payload:        skDistPayload,
	}); err != nil {
		t.Fatalf("SendSenderKeyDistribution: %v", err)
	}

	aliceKey := activeKey(t, alice.app.Store)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }), peercrypto.WithSenderBaseURL(alice.baseURL))
	signedEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peercrypto.DirectionRequest,
		aliceKey.SuiteID,
		aliceKey.KeyID,
		aliceKey.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverSenderKeyDistributionRequest{
			GroupId:        groupID,
			DistributionId: distID,
			Payload:        skDistPayload,
			SentAtUnixMs:   now.UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bob.app.E2EE.DeliverSenderKeyDistribution(t.Context(), signedEnv); err != nil {
		t.Fatalf("DeliverSenderKeyDistribution: %v", err)
	}
	// Duplicate delivery is idempotent.
	if _, err = bob.app.E2EE.DeliverSenderKeyDistribution(t.Context(), signedEnv); err != nil {
		t.Fatalf("DeliverSenderKeyDistribution duplicate: %v", err)
	}

	// Event emitted once.
	evRows, err := bob.app.Store.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{ID: 0, Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	var skEvCount int
	for _, r := range evRows {
		if r.EventType == events.TypeSenderKeyDistributionReceived {
			skEvCount++
		}
	}
	if skEvCount != 1 {
		t.Fatalf("SenderKeyDistributionReceived event count = %d, want 1", skEvCount)
	}

	// List -> Ack -> List empty.
	pending, err := bob.app.E2EE.ListPendingSenderKeyDistributions(t.Context(), &wicketv1.ListPendingSenderKeyDistributionsRequest{})
	if err != nil || len(pending.GetDistributions()) != 1 {
		t.Fatalf("ListPendingSenderKeyDistributions: len=%d err=%v", len(pending.GetDistributions()), err)
	}
	if pending.GetDistributions()[0].GetDistributionId() != distID || pending.GetDistributions()[0].GetSenderKeyId() != aliceKey.KeyID {
		t.Fatalf("unexpected pending distribution: %+v", pending.GetDistributions()[0])
	}
	if _, err = bob.app.E2EE.AckSenderKeyDistribution(t.Context(), &wicketv1.AckSenderKeyDistributionRequest{DistributionId: distID}); err != nil {
		t.Fatalf("AckSenderKeyDistribution: %v", err)
	}
	pendingAfter, err := bob.app.E2EE.ListPendingSenderKeyDistributions(t.Context(), &wicketv1.ListPendingSenderKeyDistributionsRequest{})
	if err != nil || len(pendingAfter.GetDistributions()) != 0 {
		t.Fatalf("expected 0 unacked distributions after ack, got %d (err=%v)", len(pendingAfter.GetDistributions()), err)
	}

	// DMRequest populates shared_group_ids alongside shared_group_names.
	if err = bob.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		_, drErr := q.InsertDMRequest(t.Context(), sqlcgen.InsertDMRequestParams{
			RequestID:     uuid.NewV7().String(),
			PeerID:        aliceRowOnBob.ID,
			SharedGroupID: groupID,
			Direction:     "incoming",
			Status:        "pending",
			ExpiresAt:     now.Add(24 * time.Hour).UnixMilli(),
			CreatedAt:     now.UnixMilli(),
			UpdatedAt:     now.UnixMilli(),
		})
		return drErr
	}); err != nil {
		t.Fatal(err)
	}
	dmReqs, err := bob.app.Group.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
	if err != nil || len(dmReqs.GetRequests()) != 1 {
		t.Fatalf("ListDMRequests: len=%d err=%v", len(dmReqs.GetRequests()), err)
	}
	gotIDs := dmReqs.GetRequests()[0].GetSharedGroupIds()
	if len(gotIDs) != 1 || gotIDs[0] != groupID {
		t.Fatalf("shared_group_ids = %v, want [%s]", gotIDs, groupID)
	}

	// Encrypted DeliverMessage (DM) and DeliverGroupMessage (group) round-trip.
	dmTransit := makeEncryptedPayload("pqxdh-dr-v1", 41)
	dmID := uuid.NewV7().String()
	dmEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		aliceKey.SuiteID,
		aliceKey.KeyID,
		aliceKey.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:    dmID,
			Payload:      dmTransit,
			SentAtUnixMs: now.UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bob.app.Messaging.DeliverMessage(t.Context(), dmEnv); err != nil {
		t.Fatalf("DeliverMessage encrypted DM: %v", err)
	}
	bobConvs, err := bob.app.Messaging.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var bobDMID string
	for _, c := range bobConvs.GetConversations() {
		if c.GetKind() == "dm" {
			bobDMID = c.GetId()
			if c.GetLastMessage().GetTransitPayload().GetCipherSuite() != "pqxdh-dr-v1" {
				t.Fatalf("expected DM last_message transit_payload suite pqxdh-dr-v1, got %+v", c.GetLastMessage().GetTransitPayload())
			}
		}
	}
	if bobDMID == "" {
		t.Fatal("expected DM conversation on Bob")
	}

	grpTransit := makeEncryptedPayload("sender-key-v1", peercrypto.SenderKeyHeaderBytes)
	grpMsgID := uuid.NewV7().String()
	grpEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
		peercrypto.DirectionRequest,
		aliceKey.SuiteID,
		aliceKey.KeyID,
		aliceKey.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverGroupMessageRequest{
			GroupId:      groupID,
			MessageId:    grpMsgID,
			Payload:      grpTransit,
			SentAtUnixMs: now.UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bob.app.Messaging.DeliverGroupMessage(t.Context(), grpEnv); err != nil {
		t.Fatalf("DeliverGroupMessage encrypted: %v", err)
	}
	grpMsgs, err := bob.app.Messaging.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: groupID})
	if err != nil || len(grpMsgs.GetMessages()) != 1 {
		t.Fatalf("ListMessages group on Bob: len=%d err=%v", len(grpMsgs.GetMessages()), err)
	}
	if !bytes.Equal(grpMsgs.GetMessages()[0].GetTransitPayload().GetCiphertext(), grpTransit.GetCiphertext()) {
		t.Fatal("group message transit_payload ciphertext mismatch")
	}
}

func TestReviewFixesClientIDsAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	carol := newTestNode(t, rt, "https://carol.example", func() time.Time { return now })
	_, bobIDOnAlice := linkPeers(t, alice, bob, now.UnixMilli())
	_, carolIDOnAlice := linkPeers(t, alice, carol, now.UnixMilli())

	// CreateGroup preserves client-supplied group_id and invite_id.
	customGroupID := uuid.NewV7().String()
	customInviteID := uuid.NewV7().String()
	encName := bytes.Repeat([]byte{0xA1}, 40)
	metaKey := makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 41)

	createResp, err := alice.app.Group.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		GroupId:       customGroupID,
		EncryptedName: encName,
		ContactIds:    []string{bobIDOnAlice},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{
				ContactId:            bobIDOnAlice,
				InviteId:             customInviteID,
				EncryptedMetadataKey: metaKey,
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup custom IDs: %v", err)
	}
	if createResp.GetConversation().GetId() != customGroupID {
		t.Fatalf("group_id = %q, want %q", createResp.GetConversation().GetId(), customGroupID)
	}
	invites, err := alice.app.Group.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
	if err != nil || len(invites.GetInvites()) != 1 {
		t.Fatalf("ListGroupInvites: len=%d err=%v", len(invites.GetInvites()), err)
	}
	if invites.GetInvites()[0].GetInviteId() != customInviteID {
		t.Fatalf("invite_id = %q, want %q", invites.GetInvites()[0].GetInviteId(), customInviteID)
	}

	// Duplicate group_id rejected with AlreadyExists.
	if _, err = alice.app.Group.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		GroupId:       customGroupID,
		EncryptedName: encName,
	}); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate group_id code = %v, want AlreadyExists (err=%v)", connect.CodeOf(err), err)
	}

	// Invalid group_id rejected.
	if _, err = alice.app.Group.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		GroupId:       "not-a-uuid",
		EncryptedName: encName,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid group_id code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// Invalid encrypted_name bounds rejected.
	if _, err = alice.app.Group.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: bytes.Repeat([]byte{0x01}, 31),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("short encrypted_name code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err = alice.app.Group.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: customGroupID,
		EncryptedName:  bytes.Repeat([]byte{0x01}, 1025),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("oversized encrypted_name code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// Invalid encrypted_metadata_key rejected in CreateGroup and InviteToGroup.
	badMetaKey := makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 0)
	if _, err = alice.app.Group.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: encName,
		ContactIds:    []string{carolIDOnAlice},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: carolIDOnAlice, EncryptedMetadataKey: badMetaKey},
		},
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("bad metaKey in CreateGroup code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err = alice.app.Group.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       customGroupID,
		ContactId:            carolIDOnAlice,
		EncryptedMetadataKey: badMetaKey,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("bad metaKey in InviteToGroup code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// InviteToGroup preserves client-supplied invite_id and rejects duplicates.
	carolInviteID := uuid.NewV7().String()
	invResp, err := alice.app.Group.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       customGroupID,
		ContactId:            carolIDOnAlice,
		InviteId:             carolInviteID,
		EncryptedMetadataKey: metaKey,
	})
	if err != nil {
		t.Fatalf("InviteToGroup custom invite_id: %v", err)
	}
	if invResp.GetInvite().GetInviteId() != carolInviteID {
		t.Fatalf("InviteToGroup invite_id = %q, want %q", invResp.GetInvite().GetInviteId(), carolInviteID)
	}
	if _, err = alice.app.Group.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       customGroupID,
		ContactId:            carolIDOnAlice,
		InviteId:             customInviteID,
		EncryptedMetadataKey: metaKey,
	}); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate invite_id code = %v, want AlreadyExists (err=%v)", connect.CodeOf(err), err)
	}

	// DM setup for SendMessage tests.
	bobRow, err := alice.app.Store.Reader().GetPeerByPublicID(t.Context(), bobIDOnAlice)
	if err != nil {
		t.Fatal(err)
	}
	var dmConvID string
	if err = alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		c, cErr := q.InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
			PublicID:  uuid.NewV7().String(),
			Kind:      "dm",
			CreatedAt: now.UnixMilli(),
			UpdatedAt: now.UnixMilli(),
		})
		if cErr != nil {
			return cErr
		}
		dmConvID = c.PublicID
		return q.InsertConversationMember(t.Context(), sqlcgen.InsertConversationMemberParams{
			ConversationID: c.ID,
			PeerID:         bobRow.ID,
			CreatedAt:      now.UnixMilli(),
		})
	}); err != nil {
		t.Fatal(err)
	}

	aliceKey := activeKey(t, alice.app.Store)
	customMsgID := "msg-" + uuid.NewV7().String()
	vaultMaxCT := bytes.Repeat([]byte{0x44}, peercrypto.MaxVaultCiphertextBytes)
	vaultNonce := bytes.Repeat([]byte{0x55}, peercrypto.AEADNonceSize)

	sendResp, err := alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		MessageId:       customMsgID,
		ConversationId:  dmConvID,
		TransitPayload:  makeEncryptedPayload(peercrypto.CipherSuitePQXDHDR, 41),
		VaultNonce:      vaultNonce,
		VaultCiphertext: vaultMaxCT,
	})
	if err != nil {
		t.Fatalf("SendMessage custom ID + max vault_ciphertext: %v", err)
	}
	if sendResp.GetMessage().GetId() != customMsgID {
		t.Fatalf("message_id = %q, want %q", sendResp.GetMessage().GetId(), customMsgID)
	}
	if sendResp.GetMessage().GetSenderKeyId() != aliceKey.KeyID {
		t.Fatalf("sender_key_id = %q, want %q", sendResp.GetMessage().GetSenderKeyId(), aliceKey.KeyID)
	}

	// Duplicate, invalid, oversized vault, bad header, and smuggled body/content_type rejected.
	if _, err = alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		MessageId:      customMsgID,
		ConversationId: dmConvID,
		TransitPayload: makeEncryptedPayload(peercrypto.CipherSuitePQXDHDR, 41),
	}); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate message_id code = %v, want AlreadyExists", connect.CodeOf(err))
	}
	if _, err = alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		MessageId:      "has space",
		ConversationId: dmConvID,
		TransitPayload: makeEncryptedPayload(peercrypto.CipherSuitePQXDHDR, 41),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid message_id code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err = alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: dmConvID,
		TransitPayload: makeEncryptedPayload(peercrypto.CipherSuitePQXDHDR, 0),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("empty header code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err = alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: dmConvID,
		TransitPayload: makeEncryptedPayload(peercrypto.CipherSuitePQXDHDR, peercrypto.MaxEncryptedHeaderBytes+1),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("oversized header code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err = alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: dmConvID,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("missing transit_payload code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err = alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId:  dmConvID,
		TransitPayload:  makeEncryptedPayload(peercrypto.CipherSuitePQXDHDR, 41),
		VaultNonce:      vaultNonce,
		VaultCiphertext: bytes.Repeat([]byte{0x44}, peercrypto.MaxVaultCiphertextBytes+1),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("oversized vault_ciphertext code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err = alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId:  dmConvID,
		TransitPayload:  makeEncryptedPayload(peercrypto.CipherSuitePQXDHDR, 41),
		VaultNonce:      []byte{1, 2, 3},
		VaultCiphertext: bytes.Repeat([]byte{0x44}, 32),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid vault_nonce code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// Sender-key header must be exact 20 bytes.
	if _, err = alice.app.Messaging.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: customGroupID,
		TransitPayload: makeEncryptedPayload(peercrypto.CipherSuiteSenderKey, 19),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("short sender-key header code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// SK-dist header bounds enforced.
	if _, err = alice.app.E2EE.SendSenderKeyDistribution(t.Context(), &wicketv1.SendSenderKeyDistributionRequest{
		GroupId: customGroupID,
		PeerId:  bobIDOnAlice,
		Payload: makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 0),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("empty sk-dist header code = %v, want InvalidArgument", connect.CodeOf(err))
	}
}

func TestReviewFixesOPKIdempotencyAndSenderKeyIDAcrossRotation(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	aliceIDOnBob, _ := linkPeers(t, alice, bob, now.UnixMilli())

	// UploadPreKeyBundle retry with same OPK batch does not duplicate rows.
	bobID := makeTestIdentity(t)
	if _, err := bob.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   bobID.X25519Pub,
		IdentityMlkem768Pub: bobID.MLKEM768Pub,
		IdentityEd25519Pub:  bobID.Ed25519Pub,
	}); err != nil {
		t.Fatalf("Bob PutKeyVault: %v", err)
	}
	spkX, spkKEM, spkSig := makeSignedPreKey(t, bobID)
	opkBatch := []*wicketv1.OneTimePreKey{makeOPK(t, bobID, 10), makeOPK(t, bobID, 11)}
	for i := range 2 {
		resp, err := bob.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
			SignedPrekeyX25519Pub:   spkX,
			SignedPrekeyMlkem768Pub: spkKEM,
			SignedPrekeySig:         spkSig,
			OnetimePrekeys:          opkBatch,
		})
		if err != nil {
			t.Fatalf("UploadPreKeyBundle attempt %d: %v", i+1, err)
		}
		if resp.GetAvailableOnetimePrekeys() != 2 {
			t.Fatalf("attempt %d available OPKs = %d, want 2", i+1, resp.GetAvailableOnetimePrekeys())
		}
	}

	// Set up group on Bob with Alice as member.
	groupID := uuid.NewV7().String()
	aliceRowOnBob, err := bob.app.Store.Reader().GetPeerByPublicID(t.Context(), aliceIDOnBob)
	if err != nil {
		t.Fatal(err)
	}
	if err = bob.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		c, cErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:  groupID,
			OwnRole:   "member",
			CreatedAt: now.UnixMilli(),
			UpdatedAt: now.UnixMilli(),
		})
		if cErr != nil {
			return cErr
		}
		return q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: c.ID,
			PeerID:         aliceRowOnBob.ID,
			Role:           "owner",
			CreatedAt:      now.UnixMilli(),
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Alice sends a sender key distribution and an encrypted DM signed with K1.
	aliceK1 := activeKey(t, alice.app.Store)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }), peercrypto.WithSenderBaseURL(alice.baseURL))
	distID := uuid.NewV7().String()
	skEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		aliceK1.KeyID,
		aliceK1.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverSenderKeyDistributionRequest{
			GroupId:        groupID,
			DistributionId: distID,
			Payload:        makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 41),
			SentAtUnixMs:   now.UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bob.app.E2EE.DeliverSenderKeyDistribution(t.Context(), skEnv); err != nil {
		t.Fatalf("DeliverSenderKeyDistribution: %v", err)
	}

	dmMsgID := uuid.NewV7().String()
	dmEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		aliceK1.KeyID,
		aliceK1.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:    dmMsgID,
			Payload:      makeEncryptedPayload(peercrypto.CipherSuitePQXDHDR, 41),
			SentAtUnixMs: now.UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bob.app.Messaging.DeliverMessage(t.Context(), dmEnv); err != nil {
		t.Fatalf("DeliverMessage: %v", err)
	}

	// Simulate Alice rotating her key so Bob retires K1 and records a newer peer_keys row K2.
	if err = bob.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		if retErr := q.SetPeerKeyValidUntil(t.Context(), sqlcgen.SetPeerKeyValidUntilParams{
			ValidUntil: sql.NullInt64{Int64: now.UnixMilli() + peercrypto.KeyRotationGracePeriod.Milliseconds(), Valid: true},
			KeyID:      aliceK1.KeyID,
		}); retErr != nil {
			return retErr
		}
		_, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    aliceRowOnBob.ID,
			SuiteID:   aliceK1.SuiteID,
			KeyID:     "alice-k2-newer",
			PublicKey: bytes.Repeat([]byte{0x99}, len(aliceK1.PublicKey)),
			CreatedAt: now.UnixMilli() + 1000,
		})
		return kErr
	}); err != nil {
		t.Fatal(err)
	}

	// Offline catch-up MUST still return original K1 sender_key_id.
	pending, err := bob.app.E2EE.ListPendingSenderKeyDistributions(t.Context(), &wicketv1.ListPendingSenderKeyDistributionsRequest{})
	if err != nil || len(pending.GetDistributions()) != 1 {
		t.Fatalf("ListPendingSenderKeyDistributions: len=%d err=%v", len(pending.GetDistributions()), err)
	}
	if got := pending.GetDistributions()[0].GetSenderKeyId(); got != aliceK1.KeyID {
		t.Fatalf("pending distribution sender_key_id = %q, want %q", got, aliceK1.KeyID)
	}

	convs, err := bob.app.Messaging.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range convs.GetConversations() {
		if c.GetKind() == "dm" {
			if got := c.GetLastMessage().GetSenderKeyId(); got != aliceK1.KeyID {
				t.Fatalf("DM last_message sender_key_id = %q, want %q", got, aliceK1.KeyID)
			}
			msgs, mErr := bob.app.Messaging.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: c.GetId()})
			if mErr != nil || len(msgs.GetMessages()) != 1 {
				t.Fatalf("ListMessages DM: len=%d err=%v", len(msgs.GetMessages()), mErr)
			}
			if got := msgs.GetMessages()[0].GetSenderKeyId(); got != aliceK1.KeyID {
				t.Fatalf("DM message sender_key_id = %q, want %q", got, aliceK1.KeyID)
			}
		}
	}
}

func TestRotateServerKeyConflictOnConcurrentVaultUpdate(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })

	id1 := makeTestIdentity(t)
	if _, err := alice.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   id1.X25519Pub,
		IdentityMlkem768Pub: id1.MLKEM768Pub,
		IdentityEd25519Pub:  id1.Ed25519Pub,
	}); err != nil {
		t.Fatalf("PutKeyVault id1: %v", err)
	}
	k1 := activeKey(t, alice.app.Store)

	id2 := makeTestIdentity(t)
	resignFn := e2eeserver.ResignOwnerE2EEBindingFunc(peercrypto.DefaultRegistry())
	_, err := peer.RotateServerKey(t.Context(), alice.app.Store, peer.RotateServerKeyOptions{
		Now: func() time.Time { return now },
		ResignBinding: func(ctx context.Context, suiteID, keyID string, privKey []byte, existing []byte) (*wicketv1.OwnerE2EEBinding, error) {
			// Simulate concurrent vault binding update mid-rotation.
			id2Binding, signErr := peercrypto.SignOwnerE2EEBinding(peercrypto.DefaultRegistry(), suiteID, k1.KeyID, k1.PrivateKey, &wicketv1.OwnerE2EEBinding{
				IdentityX25519Pub:   id2.X25519Pub,
				IdentityMlkem768Pub: id2.MLKEM768Pub,
				IdentityEd25519Pub:  id2.Ed25519Pub,
			})
			if signErr != nil {
				return nil, signErr
			}
			blob, mErr := proto.Marshal(id2Binding)
			if mErr != nil {
				return nil, mErr
			}
			if txErr := alice.app.Store.WithTx(ctx, func(q *sqlcgen.Queries) error {
				_, uErr := q.UpdateOwnerKeyVaultBindingIfMatches(ctx, sqlcgen.UpdateOwnerKeyVaultBindingIfMatchesParams{
					IdentityBindingProto:   blob,
					UpdatedAt:              now.UnixMilli() + 1,
					IdentityBindingProto_2: existing,
				})
				return uErr
			}); txErr != nil {
				return nil, txErr
			}
			return resignFn(ctx, suiteID, keyID, privKey, existing)
		},
	})
	if !errors.Is(err, peer.ErrRotationConflict) {
		t.Fatalf("RotateServerKey err = %v, want ErrRotationConflict", err)
	}

	// Active server key must remain K1 after aborted rotation.
	if got := activeKey(t, alice.app.Store).KeyID; got != k1.KeyID {
		t.Fatalf("active server key = %q, want %q", got, k1.KeyID)
	}
}

func TestSaveMessageVaultCiphertextScopedByConversation(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	carol := newTestNode(t, rt, "https://carol.example", func() time.Time { return now })
	_, bobIDOnAlice := linkPeers(t, alice, bob, now.UnixMilli())
	_, carolIDOnAlice := linkPeers(t, alice, carol, now.UnixMilli())

	bobRow, err := alice.app.Store.Reader().GetPeerByPublicID(t.Context(), bobIDOnAlice)
	if err != nil {
		t.Fatal(err)
	}
	carolRow, err := alice.app.Store.Reader().GetPeerByPublicID(t.Context(), carolIDOnAlice)
	if err != nil {
		t.Fatal(err)
	}

	sharedMsgID := "shared-" + uuid.NewV7().String()
	vaultNonceA := bytes.Repeat([]byte{0x11}, peercrypto.AEADNonceSize)
	vaultCTA := bytes.Repeat([]byte{0x22}, 48)
	vaultNonceB := bytes.Repeat([]byte{0x33}, peercrypto.AEADNonceSize)
	vaultCTB := bytes.Repeat([]byte{0x44}, 48)

	var convAID, convBID string
	if err = alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		convA, cErr := q.InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
			PublicID:  uuid.NewV7().String(),
			Kind:      "dm",
			CreatedAt: now.UnixMilli(),
			UpdatedAt: now.UnixMilli(),
		})
		if cErr != nil {
			return cErr
		}
		convAID = convA.PublicID
		if mErr := q.InsertConversationMember(t.Context(), sqlcgen.InsertConversationMemberParams{
			ConversationID: convA.ID,
			PeerID:         bobRow.ID,
			CreatedAt:      now.UnixMilli(),
		}); mErr != nil {
			return mErr
		}
		if _, iErr := q.InsertMessage(t.Context(), sqlcgen.InsertMessageParams{
			PublicID:        sharedMsgID,
			ConversationID:  convA.ID,
			Direction:       "incoming",
			Status:          "received",
			VaultNonce:      vaultNonceA,
			VaultCiphertext: vaultCTA,
			CreatedAt:       now.UnixMilli(),
			UpdatedAt:       now.UnixMilli(),
		}); iErr != nil {
			return iErr
		}

		convB, cErr := q.InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
			PublicID:  uuid.NewV7().String(),
			Kind:      "dm",
			CreatedAt: now.UnixMilli(),
			UpdatedAt: now.UnixMilli(),
		})
		if cErr != nil {
			return cErr
		}
		convBID = convB.PublicID
		if mErr := q.InsertConversationMember(t.Context(), sqlcgen.InsertConversationMemberParams{
			ConversationID: convB.ID,
			PeerID:         carolRow.ID,
			CreatedAt:      now.UnixMilli(),
		}); mErr != nil {
			return mErr
		}
		_, iErr := q.InsertMessage(t.Context(), sqlcgen.InsertMessageParams{
			PublicID:       sharedMsgID,
			ConversationID: convB.ID,
			Direction:      "incoming",
			Status:         "received",
			CreatedAt:      now.UnixMilli(),
			UpdatedAt:      now.UnixMilli(),
		})
		return iErr
	}); err != nil {
		t.Fatal(err)
	}

	if _, err = alice.app.E2EE.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		MessageId:       sharedMsgID,
		VaultNonce:      vaultNonceB,
		VaultCiphertext: vaultCTB,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("missing conversation_id code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err = alice.app.E2EE.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		ConversationId:  uuid.NewV7().String(),
		MessageId:       sharedMsgID,
		VaultNonce:      vaultNonceB,
		VaultCiphertext: vaultCTB,
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("unknown conversation_id code = %v, want NotFound", connect.CodeOf(err))
	}

	if _, err = alice.app.E2EE.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		ConversationId:  convBID,
		MessageId:       sharedMsgID,
		VaultNonce:      vaultNonceB,
		VaultCiphertext: vaultCTB,
	}); err != nil {
		t.Fatalf("SaveMessageVaultCiphertext convB: %v", err)
	}

	msgsA, err := alice.app.Messaging.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: convAID})
	if err != nil || len(msgsA.GetMessages()) != 1 {
		t.Fatalf("ListMessages convA: len=%d err=%v", len(msgsA.GetMessages()), err)
	}
	if !bytes.Equal(msgsA.GetMessages()[0].GetVaultNonce(), vaultNonceA) || !bytes.Equal(msgsA.GetMessages()[0].GetVaultCiphertext(), vaultCTA) {
		t.Fatal("convA vault ciphertext was overwritten by convB update")
	}

	msgsB, err := alice.app.Messaging.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: convBID})
	if err != nil || len(msgsB.GetMessages()) != 1 {
		t.Fatalf("ListMessages convB: len=%d err=%v", len(msgsB.GetMessages()), err)
	}
	if !bytes.Equal(msgsB.GetMessages()[0].GetVaultNonce(), vaultNonceB) || !bytes.Equal(msgsB.GetMessages()[0].GetVaultCiphertext(), vaultCTB) {
		t.Fatal("convB vault ciphertext was not saved")
	}
}

func TestFetchPeerPreKeyBundleRejectsInvalidBinding(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	_, bobIDOnAlice := linkPeers(t, alice, bob, now.UnixMilli())

	bobIdentity := makeTestIdentity(t)
	putResp, err := bob.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   bobIdentity.X25519Pub,
		IdentityMlkem768Pub: bobIdentity.MLKEM768Pub,
		IdentityEd25519Pub:  bobIdentity.Ed25519Pub,
	})
	if err != nil {
		t.Fatalf("Bob PutKeyVault: %v", err)
	}
	spkX, spkKEM, spkSig := makeSignedPreKey(t, bobIdentity)
	if _, err = bob.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX,
		SignedPrekeyMlkem768Pub: spkKEM,
		SignedPrekeySig:         spkSig,
	}); err != nil {
		t.Fatalf("Bob UploadPreKeyBundle: %v", err)
	}

	writeVaultBinding := func(t *testing.T, binding *wicketv1.OwnerE2EEBinding) {
		t.Helper()
		blob, mErr := proto.Marshal(binding)
		if mErr != nil {
			t.Fatal(mErr)
		}
		if txErr := bob.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
			cur, gErr := q.GetOwnerKeyVault(t.Context())
			if gErr != nil {
				return gErr
			}
			_, uErr := q.UpdateOwnerKeyVaultBindingIfMatches(t.Context(), sqlcgen.UpdateOwnerKeyVaultBindingIfMatchesParams{
				IdentityBindingProto:   blob,
				UpdatedAt:              now.UnixMilli(),
				IdentityBindingProto_2: cur.IdentityBindingProto,
			})
			return uErr
		}); txErr != nil {
			t.Fatal(txErr)
		}
	}

	t.Run("forged signature", func(t *testing.T) {
		forged := proto.CloneOf(putResp.GetIdentityBinding())
		forged.ServerSignature[0] ^= 0xFF
		writeVaultBinding(t, forged)

		_, fetchErr := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
		if connect.CodeOf(fetchErr) != connect.CodeUnauthenticated {
			t.Fatalf("forged binding code = %v, want Unauthenticated (err=%v)", connect.CodeOf(fetchErr), fetchErr)
		}
	})

	t.Run("signed by wrong server key", func(t *testing.T) {
		aliceKey := activeKey(t, alice.app.Store)
		wrongSigned, sErr := peercrypto.SignOwnerE2EEBinding(
			peercrypto.DefaultRegistry(),
			aliceKey.SuiteID,
			aliceKey.KeyID,
			aliceKey.PrivateKey,
			&wicketv1.OwnerE2EEBinding{
				IdentityX25519Pub:   bobIdentity.X25519Pub,
				IdentityMlkem768Pub: bobIdentity.MLKEM768Pub,
				IdentityEd25519Pub:  bobIdentity.Ed25519Pub,
			},
		)
		if sErr != nil {
			t.Fatal(sErr)
		}
		writeVaultBinding(t, wrongSigned)

		_, fetchErr := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
		if connect.CodeOf(fetchErr) != connect.CodeUnauthenticated {
			t.Fatalf("wrong-key binding code = %v, want Unauthenticated (err=%v)", connect.CodeOf(fetchErr), fetchErr)
		}
	})

	t.Run("missing signing_key_id", func(t *testing.T) {
		emptyKeyID := proto.CloneOf(putResp.GetIdentityBinding())
		emptyKeyID.SigningKeyId = ""
		writeVaultBinding(t, emptyKeyID)

		_, fetchErr := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
		if connect.CodeOf(fetchErr) != connect.CodeUnauthenticated {
			t.Fatalf("missing signing_key_id code = %v, want Unauthenticated (err=%v)", connect.CodeOf(fetchErr), fetchErr)
		}
	})

	t.Run("missing identity_binding", func(t *testing.T) {
		bobKey := activeKey(t, bob.app.Store)
		coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }), peercrypto.WithSenderBaseURL(bob.baseURL))
		_, fakeHandler := peerclient.NewPeerServiceHandler(missingBindingPeerHandler{
			bobKey: bobKey,
			coder:  coder,
			peerTo: alice.baseURL,
			spkX:   spkX,
			spkKEM: spkKEM,
			spkSig: spkSig,
		})
		rt.register(bob.baseURL, fakeHandler)
		t.Cleanup(func() { rt.register(bob.baseURL, bob.app.Handler()) })

		_, fetchErr := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
		if connect.CodeOf(fetchErr) != connect.CodeFailedPrecondition {
			t.Fatalf("missing identity_binding code = %v, want FailedPrecondition (err=%v)", connect.CodeOf(fetchErr), fetchErr)
		}
	})
}

type missingBindingPeerHandler struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	bobKey store.ServerKey
	coder  *peercrypto.EnvelopeCoder
	peerTo string
	spkX   []byte
	spkKEM []byte
	spkSig []byte
}

func (h missingBindingPeerHandler) FetchPreKeyBundle(_ context.Context, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	reqHash, err := peercrypto.RequestHash(env, wicketv1connect.PeerServiceFetchPreKeyBundleProcedure)
	if err != nil {
		return nil, err
	}
	return h.coder.SignMessage(
		wicketv1connect.PeerServiceFetchPreKeyBundleProcedure,
		peercrypto.DirectionResponse,
		h.bobKey.SuiteID,
		h.bobKey.KeyID,
		h.bobKey.PrivateKey,
		h.peerTo,
		reqHash,
		&wicketv1.FetchPreKeyBundleResponse{
			Bundle: &wicketv1.PreKeyBundle{
				SignedPrekeyX25519Pub:   h.spkX,
				SignedPrekeyMlkem768Pub: h.spkKEM,
				SignedPrekeySig:         h.spkSig,
			},
		},
	)
}

func TestPendingSenderKeyDistributionCapAndPagination(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	aliceIDOnBob, _ := linkPeers(t, alice, bob, now.UnixMilli())
	aliceRowOnBob, err := bob.app.Store.Reader().GetPeerByPublicID(t.Context(), aliceIDOnBob)
	if err != nil {
		t.Fatal(err)
	}

	group1 := uuid.NewV7().String()
	group2 := uuid.NewV7().String()
	for _, gID := range []string{group1, group2} {
		if err = bob.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
			c, cErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
				PublicID:  gID,
				OwnRole:   "member",
				CreatedAt: now.UnixMilli(),
				UpdatedAt: now.UnixMilli(),
			})
			if cErr != nil {
				return cErr
			}
			return q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
				ConversationID: c.ID,
				PeerID:         aliceRowOnBob.ID,
				Role:           "owner",
				CreatedAt:      now.UnixMilli(),
			})
		}); err != nil {
			t.Fatal(err)
		}
	}

	aliceKey := activeKey(t, alice.app.Store)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }), peercrypto.WithSenderBaseURL(alice.baseURL))
	deliver := func(gID, distID string) error {
		t.Helper()
		now = now.Add(5 * time.Second)
		env, signErr := coder.SignMessage(
			wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
			peercrypto.DirectionRequest,
			aliceKey.SuiteID,
			aliceKey.KeyID,
			aliceKey.PrivateKey,
			bob.baseURL,
			nil,
			&wicketv1.DeliverSenderKeyDistributionRequest{
				GroupId:        gID,
				DistributionId: distID,
				Payload:        makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 1),
				SentAtUnixMs:   now.UnixMilli(),
			},
		)
		if signErr != nil {
			t.Fatal(signErr)
		}
		_, dErr := bob.app.E2EE.DeliverSenderKeyDistribution(t.Context(), env)
		return dErr
	}

	// Fill group1 up to the 64 unacked cap.
	var firstDistID string
	for i := range 64 {
		distID := uuid.NewV7().String()
		if i == 0 {
			firstDistID = distID
		}
		if dErr := deliver(group1, distID); dErr != nil {
			t.Fatalf("deliver %d: %v", i, dErr)
		}
	}

	// 65th distinct distribution for (alice, group1) -> ResourceExhausted.
	extraDistID := uuid.NewV7().String()
	if dErr := deliver(group1, extraDistID); connect.CodeOf(dErr) != connect.CodeResourceExhausted || !strings.Contains(dErr.Error(), "unacknowledged sender key distributions") {
		t.Fatalf("65th unacked SK dist = %v, want ResourceExhausted for unacknowledged sender key distributions", dErr)
	}

	// Idempotent replay of an existing distribution_id at the cap still succeeds.
	if dErr := deliver(group1, firstDistID); dErr != nil {
		t.Fatalf("idempotent replay at cap failed: %v", dErr)
	}

	// Another group still has its own 64-row cap.
	group2DistID := uuid.NewV7().String()
	if dErr := deliver(group2, group2DistID); dErr != nil {
		t.Fatalf("group2 SK dist failed while group1 at cap: %v", dErr)
	}

	// ListPendingSenderKeyDistributions must return at most 64 rows (65 total unacked)
	// and report has_more=true so a cursor follow-up reaches the 65th row.
	listResp, err := bob.app.E2EE.ListPendingSenderKeyDistributions(t.Context(), &wicketv1.ListPendingSenderKeyDistributionsRequest{})
	if err != nil {
		t.Fatalf("ListPendingSenderKeyDistributions: %v", err)
	}
	if len(listResp.GetDistributions()) != 64 {
		t.Fatalf("ListPendingSenderKeyDistributions returned %d rows, want 64", len(listResp.GetDistributions()))
	}
	if !listResp.GetHasMore() {
		t.Fatal("ListPendingSenderKeyDistributions has_more = false, want true with 65 unacked rows")
	}

	lastFirstPage := listResp.GetDistributions()[len(listResp.GetDistributions())-1]
	page2Resp, err := bob.app.E2EE.ListPendingSenderKeyDistributions(t.Context(), &wicketv1.ListPendingSenderKeyDistributionsRequest{
		AfterCreatedAtUnixMs: lastFirstPage.GetCreatedAtUnixMs(),
		AfterDistributionId:  lastFirstPage.GetDistributionId(),
	})
	if err != nil {
		t.Fatalf("ListPendingSenderKeyDistributions page 2: %v", err)
	}
	if len(page2Resp.GetDistributions()) != 1 {
		t.Fatalf("page 2 returned %d rows, want 1", len(page2Resp.GetDistributions()))
	}
	if page2Resp.GetHasMore() {
		t.Fatal("page 2 has_more = true, want false")
	}
	if page2Resp.GetDistributions()[0].GetDistributionId() != group2DistID {
		t.Fatalf("page 2 row = %q, want %q", page2Resp.GetDistributions()[0].GetDistributionId(), group2DistID)
	}

	// Acking one row frees a slot for (alice, group1) and reveals the 65th row on the next list call.
	if _, err = bob.app.E2EE.AckSenderKeyDistribution(t.Context(), &wicketv1.AckSenderKeyDistributionRequest{
		DistributionId: firstDistID,
	}); err != nil {
		t.Fatalf("AckSenderKeyDistribution: %v", err)
	}
	if dErr := deliver(group1, extraDistID); dErr != nil {
		t.Fatalf("deliver after ack failed: %v", dErr)
	}
	listResp2, err := bob.app.E2EE.ListPendingSenderKeyDistributions(t.Context(), &wicketv1.ListPendingSenderKeyDistributionsRequest{})
	if err != nil {
		t.Fatalf("ListPendingSenderKeyDistributions(2): %v", err)
	}
	if len(listResp2.GetDistributions()) != 64 {
		t.Fatalf("second list returned %d rows, want 64", len(listResp2.GetDistributions()))
	}
}

func TestFetchPreKeyBundlePerPeerOPKCooldown(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	carol := newTestNode(t, rt, "https://carol.example", func() time.Time { return now })
	_, bobIDOnAlice := linkPeers(t, alice, bob, now.UnixMilli())
	_, bobIDOnCarol := linkPeers(t, carol, bob, now.UnixMilli())

	bobID := makeTestIdentity(t)
	if _, err := bob.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   bobID.X25519Pub,
		IdentityMlkem768Pub: bobID.MLKEM768Pub,
		IdentityEd25519Pub:  bobID.Ed25519Pub,
	}); err != nil {
		t.Fatal(err)
	}
	spkX, spkKEM, spkSig := makeSignedPreKey(t, bobID)
	opks := make([]*wicketv1.OneTimePreKey, 0, 3)
	for i := uint32(1); i <= 3; i++ {
		opks = append(opks, makeOPK(t, bobID, i))
	}
	if _, err := bob.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX,
		SignedPrekeyMlkem768Pub: spkKEM,
		SignedPrekeySig:         spkSig,
		OnetimePrekeys:          opks,
	}); err != nil {
		t.Fatal(err)
	}

	// First fetch by Alice consumes OPK 1.
	f1, err := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
	if err != nil {
		t.Fatal(err)
	}
	if f1.GetBundle().GetOnetimePrekeyId() != 1 {
		t.Fatalf("alice fetch 1 OPK = %d, want 1", f1.GetBundle().GetOnetimePrekeyId())
	}

	// Second fetch by Alice within cooldown does NOT consume another OPK.
	f2, err := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
	if err != nil {
		t.Fatal(err)
	}
	if f2.GetBundle().GetOnetimePrekeyId() != 0 {
		t.Fatalf("alice fetch 2 within cooldown OPK = %d, want 0", f2.GetBundle().GetOnetimePrekeyId())
	}

	// prekey_pool_low log must be rate-limited (only logged once).
	if count := strings.Count(bob.logs.String(), "prekey_pool_low"); count != 1 {
		t.Fatalf("prekey_pool_low log count = %d, want 1", count)
	}

	// Carol (distinct peer) can still fetch OPK 2 immediately.
	fc, err := carol.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnCarol})
	if err != nil {
		t.Fatal(err)
	}
	if fc.GetBundle().GetOnetimePrekeyId() != 2 {
		t.Fatalf("carol fetch OPK = %d, want 2", fc.GetBundle().GetOnetimePrekeyId())
	}

	// After 24h cooldown expires, Alice can fetch OPK 3.
	now = now.Add(24 * time.Hour)
	f3, err := alice.app.E2EE.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: bobIDOnAlice})
	if err != nil {
		t.Fatal(err)
	}
	if f3.GetBundle().GetOnetimePrekeyId() != 3 {
		t.Fatalf("alice fetch after cooldown OPK = %d, want 3", f3.GetBundle().GetOnetimePrekeyId())
	}
}

func TestPutKeyVaultCASAndPRFBounds(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	id1 := makeTestIdentity(t)
	id2 := makeTestIdentity(t)

	// Invalid PRF blob bounds rejected.
	for _, tc := range []struct {
		name string
		wrap []byte
		salt []byte
		cred []byte
	}{
		{name: "bad wrap len", wrap: bytes.Repeat([]byte{1}, 59), salt: bytes.Repeat([]byte{2}, 32), cred: bytes.Repeat([]byte{3}, 16)},
		{name: "bad salt len", wrap: bytes.Repeat([]byte{1}, 60), salt: bytes.Repeat([]byte{2}, 31), cred: bytes.Repeat([]byte{3}, 16)},
		{name: "oversized cred", wrap: bytes.Repeat([]byte{1}, 60), salt: bytes.Repeat([]byte{2}, 32), cred: bytes.Repeat([]byte{3}, 1025)},
		{name: "partial prf fields", wrap: bytes.Repeat([]byte{1}, 60)},
	} {
		if _, err := alice.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
			IdentityX25519Pub:   id1.X25519Pub,
			IdentityMlkem768Pub: id1.MLKEM768Pub,
			IdentityEd25519Pub:  id1.Ed25519Pub,
			PrfWrappedMasterKey: tc.wrap,
			PrfSalt:             tc.salt,
			PrfCredentialId:     tc.cred,
		}); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("%s: code = %v, want InvalidArgument (err=%v)", tc.name, connect.CodeOf(err), err)
		}
	}

	// Seed a stale OPK while vault is absent; creating the vault must clear it.
	if err := alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		_, insErr := q.InsertOwnerOneTimePreKey(t.Context(), sqlcgen.InsertOwnerOneTimePreKeyParams{
			PrekeyID:     99,
			PublicBundle: []byte("stale"),
			OpkSig:       bytes.Repeat([]byte{0xab}, 64),
			CreatedAt:    now.UnixMilli(),
		})
		return insErr
	}); err != nil {
		t.Fatal(err)
	}

	first, err := alice.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   id1.X25519Pub,
		IdentityMlkem768Pub: id1.MLKEM768Pub,
		IdentityEd25519Pub:  id1.Ed25519Pub,
	})
	if err != nil {
		t.Fatalf("first PutKeyVault: %v", err)
	}
	avail, err := alice.app.Store.Reader().CountAvailableOneTimePreKeys(t.Context())
	if err != nil || avail != 0 {
		t.Fatalf("stale OPKs after first PutKeyVault = %d err=%v, want 0", avail, err)
	}

	// Different identity keys rejected with FailedPrecondition.
	if _, err = alice.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   id2.X25519Pub,
		IdentityMlkem768Pub: id2.MLKEM768Pub,
		IdentityEd25519Pub:  id2.Ed25519Pub,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("overwrite with different identity code = %v, want FailedPrecondition (err=%v)", connect.CodeOf(err), err)
	}

	// Non-PRF update (same identity, unchanged empty PRF fields) succeeds without step-up.
	if _, err = alice.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   id1.X25519Pub,
		IdentityMlkem768Pub: id1.MLKEM768Pub,
		IdentityEd25519Pub:  id1.Ed25519Pub,
	}); err != nil {
		t.Fatalf("non-PRF update without step-up failed: %v", err)
	}

	// Same identity PRF-wrapper update requires a recent passkey step-up.
	prfWrap := bytes.Repeat([]byte{0xAA}, 60)
	prfSalt := bytes.Repeat([]byte{0xBB}, 32)
	prfCred := bytes.Repeat([]byte{0xCC}, 16)
	prfReq := &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   id1.X25519Pub,
		IdentityMlkem768Pub: id1.MLKEM768Pub,
		IdentityEd25519Pub:  id1.Ed25519Pub,
		PrfWrappedMasterKey: prfWrap,
		PrfSalt:             prfSalt,
		PrfCredentialId:     prfCred,
	}

	insertSession := func(token string, createdAt time.Time) {
		t.Helper()
		hash := sha256.Sum256([]byte(token))
		if _, sErr := alice.app.Store.Writer().InsertSession(t.Context(), sqlcgen.InsertSessionParams{
			TokenHash:  hash[:],
			CreatedAt:  createdAt.UnixMilli(),
			ExpiresAt:  now.Add(24 * time.Hour).UnixMilli(),
			LastSeenAt: now.UnixMilli(),
		}); sErr != nil {
			t.Fatalf("InsertSession: %v", sErr)
		}
	}
	clientCli := wicketv1connect.NewClientServiceClient(
		connect.NewClient(connecthttp.NewTransport(&http.Client{Transport: rt}, alice.baseURL)),
	)
	callWithCookie := func(token string) (*wicketv1.PutKeyVaultResponse, error) {
		ctx, info := connect.NewClientContext(t.Context())
		info.RequestHeader().Set("Cookie", "wicket_session="+token)
		return clientCli.PutKeyVault(ctx, prfReq)
	}

	// Stale session (older than 5m step-up window) is rejected with PermissionDenied.
	insertSession("stale-session-token", now.Add(-10*time.Minute))
	if _, err = callWithCookie("stale-session-token"); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("PRF update with stale session code = %v, want PermissionDenied (err=%v)", connect.CodeOf(err), err)
	}

	// Fresh session (within step-up window) succeeds and preserves existing binding.
	insertSession("fresh-stepup-token", now.Add(-1*time.Minute))
	upd, err := callWithCookie("fresh-stepup-token")
	if err != nil {
		t.Fatalf("PRF update PutKeyVault with step-up: %v", err)
	}
	if !bytes.Equal(upd.GetIdentityBinding().GetServerSignature(), first.GetIdentityBinding().GetServerSignature()) {
		t.Fatal("PRF-only update unexpectedly changed existing server_signature")
	}
	got, err := alice.app.E2EE.GetKeyVault(t.Context(), &wicketv1.GetKeyVaultRequest{})
	if err != nil || !bytes.Equal(got.GetPrfWrappedMasterKey(), prfWrap) || !bytes.Equal(got.GetPrfSalt(), prfSalt) || !bytes.Equal(got.GetPrfCredentialId(), prfCred) {
		t.Fatalf("GetKeyVault after PRF update unexpected: err=%v got=%+v", err, got)
	}
}

func TestUploadPreKeyBundleTotalCap(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	id := makeTestIdentity(t)

	if _, err := alice.app.E2EE.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   id.X25519Pub,
		IdentityMlkem768Pub: id.MLKEM768Pub,
		IdentityEd25519Pub:  id.Ed25519Pub,
	}); err != nil {
		t.Fatalf("PutKeyVault: %v", err)
	}
	spkX, spkKEM, spkSig := makeSignedPreKey(t, id)

	// Upload 5 batches of 200 OPKs to reach the 1000-key total cap.
	for batchIdx := range 5 {
		batch := make([]*wicketv1.OneTimePreKey, 0, 200)
		for i := range 200 {
			prekeyID := uint32(batchIdx*200 + i + 1)
			batch = append(batch, makeOPK(t, id, prekeyID))
		}
		resp, err := alice.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
			SignedPrekeyX25519Pub:   spkX,
			SignedPrekeyMlkem768Pub: spkKEM,
			SignedPrekeySig:         spkSig,
			OnetimePrekeys:          batch,
		})
		if err != nil {
			t.Fatalf("UploadPreKeyBundle batch %d: %v", batchIdx, err)
		}
		want := int32((batchIdx + 1) * 200)
		if resp.GetAvailableOnetimePrekeys() != want {
			t.Fatalf("batch %d available = %d, want %d", batchIdx, resp.GetAvailableOnetimePrekeys(), want)
		}
	}

	// Adding 1 more OPK exceeds the 1000-key cap and fails with ResourceExhausted.
	if _, err := alice.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX,
		SignedPrekeyMlkem768Pub: spkKEM,
		SignedPrekeySig:         spkSig,
		OnetimePrekeys:          []*wicketv1.OneTimePreKey{makeOPK(t, id, 1001)},
	}); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("UploadPreKeyBundle over cap code = %v, want ResourceExhausted (err=%v)", connect.CodeOf(err), err)
	}

	avail, err := alice.app.Store.Reader().CountAvailableOneTimePreKeys(t.Context())
	if err != nil || avail != 1000 {
		t.Fatalf("available OPKs after rejected upload = %d err=%v, want 1000", avail, err)
	}

	// Idempotent retry of an existing prekey_id at the cap still succeeds.
	retryResp, err := alice.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX,
		SignedPrekeyMlkem768Pub: spkKEM,
		SignedPrekeySig:         spkSig,
		OnetimePrekeys:          []*wicketv1.OneTimePreKey{makeOPK(t, id, 1000)},
	})
	if err != nil {
		t.Fatalf("idempotent retry at cap failed: %v", err)
	}
	if retryResp.GetAvailableOnetimePrekeys() != 1000 {
		t.Fatalf("available OPKs after idempotent retry = %d, want 1000", retryResp.GetAvailableOnetimePrekeys())
	}

	// Rotating the signed prekey with 0 new OPKs still succeeds at the cap.
	spkX2, spkKEM2, spkSig2 := makeSignedPreKey(t, id)
	resp, err := alice.app.E2EE.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkX2,
		SignedPrekeyMlkem768Pub: spkKEM2,
		SignedPrekeySig:         spkSig2,
	})
	if err != nil {
		t.Fatalf("signed prekey rotation with 0 OPKs at cap failed: %v", err)
	}
	if resp.GetAvailableOnetimePrekeys() != 1000 {
		t.Fatalf("available OPKs after SPK-only upload = %d, want 1000", resp.GetAvailableOnetimePrekeys())
	}
}

func TestRatchetStatesCascadeDeletePreservesPeerPins(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice.example", func() time.Time { return now })
	bob := newTestNode(t, rt, "https://bob.example", func() time.Time { return now })
	_, bobIDOnAlice := linkPeers(t, alice, bob, now.UnixMilli())

	groupID := uuid.NewV7().String()
	var convID int64
	if err := alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		c, cErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:  groupID,
			OwnRole:   "owner",
			CreatedAt: now.UnixMilli(),
			UpdatedAt: now.UnixMilli(),
		})
		if cErr != nil {
			return cErr
		}
		convID = c.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	nonce := bytes.Repeat([]byte{0x11}, 12)
	ct := bytes.Repeat([]byte{0x22}, 32)
	for _, sid := range []string{
		"dm:" + bobIDOnAlice,
		"peer-pin:" + bobIDOnAlice,
		"group-meta:" + groupID,
		"group-sk-self:" + groupID,
		"group-sk-peer:" + groupID + ":sender-abc",
	} {
		if _, err := alice.app.E2EE.PutRatchetState(t.Context(), &wicketv1.PutRatchetStateRequest{
			SessionId:       sid,
			ExpectedVersion: 0,
			Nonce:           nonce,
			Ciphertext:      ct,
		}); err != nil {
			t.Fatalf("PutRatchetState(%q): %v", sid, err)
		}
	}

	// Deleting the group conversation cascades group ratchet rows.
	if err := alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		_, delErr := q.DeleteConversationByID(t.Context(), convID)
		return delErr
	}); err != nil {
		t.Fatalf("DeleteConversationByID: %v", err)
	}
	for _, sid := range []string{
		"group-meta:" + groupID,
		"group-sk-self:" + groupID,
		"group-sk-peer:" + groupID + ":sender-abc",
	} {
		resp, err := alice.app.E2EE.GetRatchetState(t.Context(), &wicketv1.GetRatchetStateRequest{SessionId: sid})
		if err != nil {
			t.Fatalf("GetRatchetState(%q): %v", sid, err)
		}
		if resp.GetExists() {
			t.Fatalf("expected %q to cascade-delete with group conversation", sid)
		}
	}

	// Deleting the peer cascades dm:<peer> while preserving peer-pin:<peer>.
	peerRow, err := alice.app.Store.Reader().GetPeerByPublicID(t.Context(), bobIDOnAlice)
	if err != nil {
		t.Fatal(err)
	}
	if err = alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		_, delErr := q.DeletePeerByID(t.Context(), peerRow.ID)
		return delErr
	}); err != nil {
		t.Fatalf("DeletePeerByID: %v", err)
	}
	dmResp, err := alice.app.E2EE.GetRatchetState(t.Context(), &wicketv1.GetRatchetStateRequest{SessionId: "dm:" + bobIDOnAlice})
	if err != nil || dmResp.GetExists() {
		t.Fatalf("dm row after DeletePeer: exists=%v err=%v, want false/nil", dmResp.GetExists(), err)
	}
	pinResp, err := alice.app.E2EE.GetRatchetState(t.Context(), &wicketv1.GetRatchetStateRequest{SessionId: "peer-pin:" + bobIDOnAlice})
	if err != nil || !pinResp.GetExists() {
		t.Fatalf("peer-pin row after DeletePeer: exists=%v err=%v, want true/nil", pinResp.GetExists(), err)
	}
}

func TestSaveMessageVaultCiphertextCASGuard(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	transport := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, transport, "https://alice.wicket.test", func() time.Time { return now })

	var convPublicID string
	var convID int64
	msgID := uuid.NewV7().String()
	sysMsgID := uuid.NewV7().String()

	if err := alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		c, cErr := q.InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
			PublicID:  uuid.NewV7().String(),
			Kind:      "dm",
			CreatedAt: now.UnixMilli(),
			UpdatedAt: now.UnixMilli(),
		})
		if cErr != nil {
			return cErr
		}
		convPublicID = c.PublicID
		convID = c.ID
		if _, mErr := q.InsertMessage(t.Context(), sqlcgen.InsertMessageParams{
			PublicID:       msgID,
			ConversationID: c.ID,
			Direction:      "incoming",
			Status:         "received",
			CreatedAt:      now.UnixMilli(),
			UpdatedAt:      now.UnixMilli(),
		}); mErr != nil {
			return mErr
		}
		_, sErr := q.InsertSystemMessage(t.Context(), sqlcgen.InsertSystemMessageParams{
			PublicID:        sysMsgID,
			ConversationID:  c.ID,
			CreatedAt:       now.UnixMilli() + 1,
			UpdatedAt:       now.UnixMilli() + 1,
			SystemEventJson: `{"type":"MEMBER_JOINED"}`,
		})
		return sErr
	}); err != nil {
		t.Fatal(err)
	}

	firstNonce := bytes.Repeat([]byte{0x11}, 12)
	firstCT := bytes.Repeat([]byte{0x22}, 32)
	secondNonce := bytes.Repeat([]byte{0x33}, 12)
	secondCT := bytes.Repeat([]byte{0x44}, 32)

	// First backfill succeeds and persists firstNonce/firstCT.
	if _, err := alice.app.E2EE.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		ConversationId:  convPublicID,
		MessageId:       msgID,
		VaultNonce:      firstNonce,
		VaultCiphertext: firstCT,
	}); err != nil {
		t.Fatalf("first SaveMessageVaultCiphertext: %v", err)
	}

	// Second backfill with different bytes must NOT overwrite (CAS guard).
	if _, err := alice.app.E2EE.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		ConversationId:  convPublicID,
		MessageId:       msgID,
		VaultNonce:      secondNonce,
		VaultCiphertext: secondCT,
	}); err != nil {
		t.Fatalf("second SaveMessageVaultCiphertext: %v", err)
	}

	got, err := alice.app.Store.Reader().GetMessageByConversationAndPublicID(t.Context(), sqlcgen.GetMessageByConversationAndPublicIDParams{
		ConversationID: convID,
		PublicID:       msgID,
	})
	if err != nil {
		t.Fatalf("GetMessageByConversationAndPublicID: %v", err)
	}
	if !bytes.Equal(got.VaultNonce, firstNonce) || !bytes.Equal(got.VaultCiphertext, firstCT) {
		t.Fatalf("CAS guard failed: vault ciphertext was overwritten")
	}

	// System messages must be rejected with FailedPrecondition.
	if _, err = alice.app.E2EE.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		ConversationId:  convPublicID,
		MessageId:       sysMsgID,
		VaultNonce:      firstNonce,
		VaultCiphertext: firstCT,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("system message vault backfill code = %v, want FailedPrecondition", connect.CodeOf(err))
	}
}

func TestAckSenderKeyDistributionFirstVsRepeatAndReplayWindow(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
	}

	transport := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, transport, "https://alice.wicket.test", nowFn)
	bob := newTestNode(t, transport, "https://bob.wicket.test", nowFn)
	_, bobIDOnAlice := linkPeers(t, alice, bob, nowFn().UnixMilli())

	groupID := uuid.NewV7().String()
	if err := alice.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		bobRow, bErr := q.GetPeerByPublicID(t.Context(), bobIDOnAlice)
		if bErr != nil {
			return bErr
		}
		c, cErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:  groupID,
			OwnRole:   "owner",
			CreatedAt: nowFn().UnixMilli(),
			UpdatedAt: nowFn().UnixMilli(),
		})
		if cErr != nil {
			return cErr
		}
		return q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: c.ID,
			PeerID:         bobRow.ID,
			Role:           "member",
			CreatedAt:      nowFn().UnixMilli(),
		})
	}); err != nil {
		t.Fatal(err)
	}

	bobKey := activeKey(t, bob.app.Store)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(nowFn))

	// 1. Stale distribution at the replay window boundary (14d - 5m) must be rejected.
	const replayWindow = store.DefaultAckedSKDistRetention - 5*time.Minute
	staleEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobKey.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.DeliverSenderKeyDistributionRequest{
			GroupId:        groupID,
			DistributionId: uuid.NewV7().String(),
			Payload:        makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 1),
			SentAtUnixMs:   nowFn().Add(-replayWindow).UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = alice.app.E2EE.DeliverSenderKeyDistribution(t.Context(), staleEnv); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("stale DeliverSenderKeyDistribution code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// 1a. Distribution slightly newer than the replay window (14d - 5m - 1s) must be accepted.
	nearEdgeEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobKey.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.DeliverSenderKeyDistributionRequest{
			GroupId:        groupID,
			DistributionId: uuid.NewV7().String(),
			Payload:        makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 1),
			SentAtUnixMs:   nowFn().Add(-(replayWindow - time.Second)).UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = alice.app.E2EE.DeliverSenderKeyDistribution(t.Context(), nearEdgeEnv); err != nil {
		t.Fatalf("near-edge DeliverSenderKeyDistribution: %v", err)
	}

	// 1b. Far-future sent_at_unix_ms (> 5m ahead) must also be rejected.
	futureEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobKey.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.DeliverSenderKeyDistributionRequest{
			GroupId:        groupID,
			DistributionId: uuid.NewV7().String(),
			Payload:        makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 1),
			SentAtUnixMs:   nowFn().Add(5*time.Minute + time.Millisecond).UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = alice.app.E2EE.DeliverSenderKeyDistribution(t.Context(), futureEnv); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("future DeliverSenderKeyDistribution code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// 2. Fresh distribution succeeds; first ack sets acked_at, repeat ack preserves original acked_at.
	distID := uuid.NewV7().String()
	freshEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobKey.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.DeliverSenderKeyDistributionRequest{
			GroupId:        groupID,
			DistributionId: distID,
			Payload:        makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 2),
			SentAtUnixMs:   nowFn().UnixMilli(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = alice.app.E2EE.DeliverSenderKeyDistribution(t.Context(), freshEnv); err != nil {
		t.Fatalf("fresh DeliverSenderKeyDistribution: %v", err)
	}

	advance(5 * time.Second)
	firstAckAt := nowFn().UnixMilli()
	if _, err = alice.app.E2EE.AckSenderKeyDistribution(t.Context(), &wicketv1.AckSenderKeyDistributionRequest{
		DistributionId: distID,
	}); err != nil {
		t.Fatalf("first AckSenderKeyDistribution: %v", err)
	}

	advance(10 * time.Second)
	if _, err = alice.app.E2EE.AckSenderKeyDistribution(t.Context(), &wicketv1.AckSenderKeyDistributionRequest{
		DistributionId: distID,
	}); err != nil {
		t.Fatalf("repeat AckSenderKeyDistribution: %v", err)
	}

	row, err := alice.app.Store.Reader().GetPendingSenderKeyDistribution(t.Context(), distID)
	if err != nil {
		t.Fatalf("GetPendingSenderKeyDistribution: %v", err)
	}
	if !row.AckedAt.Valid || row.AckedAt.Int64 != firstAckAt {
		t.Fatalf("acked_at = %+v, want %d (must not be overwritten on repeat ack)", row.AckedAt, firstAckAt)
	}

	// 3. Backward NTP wall-clock step (now < created_at) must clamp acked_at to created_at instead of failing CHECK.
	skewDistID := uuid.NewV7().String()
	skewCreatedAt := nowFn().UnixMilli()
	skewEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobKey.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.DeliverSenderKeyDistributionRequest{
			GroupId:        groupID,
			DistributionId: skewDistID,
			Payload:        makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 3),
			SentAtUnixMs:   skewCreatedAt,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = alice.app.E2EE.DeliverSenderKeyDistribution(t.Context(), skewEnv); err != nil {
		t.Fatalf("skew DeliverSenderKeyDistribution: %v", err)
	}
	advance(-30 * time.Second)
	if _, err = alice.app.E2EE.AckSenderKeyDistribution(t.Context(), &wicketv1.AckSenderKeyDistributionRequest{
		DistributionId: skewDistID,
	}); err != nil {
		t.Fatalf("backward clock AckSenderKeyDistribution: %v", err)
	}
	skewRow, err := alice.app.Store.Reader().GetPendingSenderKeyDistribution(t.Context(), skewDistID)
	if err != nil {
		t.Fatalf("GetPendingSenderKeyDistribution(skew): %v", err)
	}
	if !skewRow.AckedAt.Valid || skewRow.AckedAt.Int64 != skewCreatedAt {
		t.Fatalf("clamped acked_at = %+v, want %d", skewRow.AckedAt, skewCreatedAt)
	}
}

func TestPutRatchetStateDistinguishesNotFoundFromConflictAndBackfillsOwner(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	rt := &handlerTransport{handlers: make(map[string]http.Handler)}
	alice := newTestNode(t, rt, "https://alice-ratchet.example", func() time.Time { return now })

	nonce := bytes.Repeat([]byte{0x11}, 12)
	ct1 := bytes.Repeat([]byte{0x22}, 48)
	ct2 := bytes.Repeat([]byte{0x33}, 48)

	// 1. Updating a missing session with expected_version > 0 returns CodeNotFound (distinct from CAS conflict).
	_, err := alice.app.E2EE.PutRatchetState(ctx, &wicketv1.PutRatchetStateRequest{
		SessionId:       "dm:missing-peer",
		ExpectedVersion: 1,
		Nonce:           nonce,
		Ciphertext:      ct1,
	})
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("PutRatchetState(missing, v=1) code = %v, want NotFound (err=%v)", connect.CodeOf(err), err)
	}
	if !errors.Is(err, e2eeserver.ErrRatchetStateNotFound) {
		t.Fatalf("expected ErrRatchetStateNotFound, got %v", err)
	}
	if !strings.Contains(alice.logs.String(), "ratchet_state_not_found_total") {
		t.Fatalf("expected ratchet_state_not_found_total warning log, got %q", alice.logs.String())
	}

	// 2. Create dm:<peer> before peer row exists (owner is initially NULL).
	const earlyPeerPublicID = "peer-created-later"
	sessionID := "dm:" + earlyPeerPublicID
	put1, err := alice.app.E2EE.PutRatchetState(ctx, &wicketv1.PutRatchetStateRequest{
		SessionId:       sessionID,
		ExpectedVersion: 0,
		Nonce:           nonce,
		Ciphertext:      ct1,
	})
	if err != nil || put1.GetVersion() != 1 {
		t.Fatalf("PutRatchetState(create early) = (%v, %v), want v=1", put1, err)
	}

	// Stale expected_version on existing row returns CodeFailedPrecondition wrapping ErrRatchetStateConflict.
	_, err = alice.app.E2EE.PutRatchetState(ctx, &wicketv1.PutRatchetStateRequest{
		SessionId:       sessionID,
		ExpectedVersion: 2,
		Nonce:           nonce,
		Ciphertext:      ct2,
	})
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !errors.Is(err, e2eeserver.ErrRatchetStateConflict) {
		t.Fatalf("PutRatchetState(stale v=2) = (%v, %v), want FailedPrecondition/ErrRatchetStateConflict", connect.CodeOf(err), err)
	}

	// 3. Now insert the peer row and update the ratchet state; peer_id must be backfilled.
	urlCT, urlNonce, urlIdx, err := alice.app.Store.EncryptPeerBaseURL("https://later-peer.example")
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	peerRow, err := alice.app.Store.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:          earlyPeerPublicID,
		BaseUrlCiphertext: urlCT,
		BaseUrlNonce:      urlNonce,
		BaseUrlBlindIndex: urlIdx,
		CreatedAt:         now.UnixMilli(),
		UpdatedAt:         now.UnixMilli(),
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}

	put2, err := alice.app.E2EE.PutRatchetState(ctx, &wicketv1.PutRatchetStateRequest{
		SessionId:       sessionID,
		ExpectedVersion: 1,
		Nonce:           nonce,
		Ciphertext:      ct2,
	})
	if err != nil || put2.GetVersion() != 2 {
		t.Fatalf("PutRatchetState(update backfill) = (%v, %v), want v=2", put2, err)
	}

	// Deleting the peer must now cascade-delete the backfilled ratchet_states row.
	if _, err = alice.app.Store.Writer().DeletePeerByID(ctx, peerRow.ID); err != nil {
		t.Fatalf("DeletePeerByID: %v", err)
	}
	afterDelete, err := alice.app.E2EE.GetRatchetState(ctx, &wicketv1.GetRatchetStateRequest{SessionId: sessionID})
	if err != nil {
		t.Fatalf("GetRatchetState after cascade: %v", err)
	}
	if afterDelete.GetExists() {
		t.Fatal("expected backfilled ratchet_states row to be cascade-deleted when peer was deleted")
	}
}
