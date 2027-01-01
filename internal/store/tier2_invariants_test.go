package store

import (
	"database/sql"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
	"uuid"

	"github.com/pressly/goose/v3"

	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestMigration00010To00011CleanUpgradeAndDownUp(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "tier2-migrate.db")
	db, err := sql.Open("sqlite", buildDSN(dbPath, true))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	subFS, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		t.Fatalf("fs.Sub(migrations): %v", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, db, subFS)
	if err != nil {
		t.Fatalf("goose.NewProvider: %v", err)
	}

	if _, err = provider.UpTo(ctx, 10); err != nil {
		t.Fatalf("UpTo(10): %v", err)
	}

	now := int64(1_700_000_000_000)

	// 1. peers: impossible (is_contact=1, is_blocked=1) must fail closed to (0, 1).
	res, err := db.ExecContext(ctx,
		`INSERT INTO peers (public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, is_contact, is_blocked, created_at, updated_at)
		 VALUES ('peer-dirty', ?, ?, ?, 1, 1, ?, ?)`,
		[]byte("ct"), []byte("nonce"), []byte("idx-dirty"), now, now,
	)
	if err != nil {
		t.Fatalf("seed dirty peer: %v", err)
	}
	peerID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("peer LastInsertId: %v", err)
	}

	// 2. server_keys: two active keys for same suite (older must retire), plus inactive with NULL retired_at, plus active with non-NULL retired_at.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO server_keys (suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at, retired_at)
		 VALUES
		   ('s1', 'sk-inactive-null-ret', ?, ?, ?, 0, ?, NULL),
		   ('s1', 'sk-active-old', ?, ?, ?, 1, ?, NULL),
		   ('s1', 'sk-active-newest', ?, ?, ?, 1, ?, ?)`,
		[]byte("p0"), []byte("c0"), []byte("n0"), now-2000,
		[]byte("p1"), []byte("c1"), []byte("n1"), now-1000,
		[]byte("p2"), []byte("c2"), []byte("n2"), now, now+500,
	); err != nil {
		t.Fatalf("seed dirty server_keys: %v", err)
	}

	// 3. peer_keys: two active (valid_until IS NULL) keys for same (peer_id, suite_id).
	if _, err = db.ExecContext(ctx,
		`INSERT INTO peer_keys (peer_id, suite_id, key_id, public_key, created_at, valid_until)
		 VALUES
		   (?, 's1', 'pk-old-active', ?, ?, NULL),
		   (?, 's1', 'pk-new-active', ?, ?, NULL)`,
		peerID, []byte("p1"), now-1000,
		peerID, []byte("p2"), now,
	); err != nil {
		t.Fatalf("seed dirty peer_keys: %v", err)
	}

	// 4. invites: simultaneous consumed_at + revoked_at, and consumed_by_peer_id without consumed_at.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO invites (public_id, token_hash, label_ciphertext, label_nonce, created_at, expires_at, consumed_at, consumed_by_peer_id, revoked_at)
		 VALUES
		   ('inv-both', ?, ?, ?, ?, ?, ?, ?, ?),
		   ('inv-orphan-peer', ?, ?, ?, ?, ?, NULL, ?, NULL)`,
		[]byte("h1"), []byte("l1"), []byte("n1"), now, now+1000, now+10, peerID, now+20,
		[]byte("h2"), []byte("l2"), []byte("n2"), now, now+1000, peerID,
	); err != nil {
		t.Fatalf("seed dirty invites: %v", err)
	}

	// 5. group_invites: outgoing + declined must normalize to revoked.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO group_invites (
			invite_id, group_id, direction,
			inviter_base_url_ciphertext, inviter_base_url_nonce,
			inviter_display_name_ciphertext, inviter_display_name_nonce, inviter_key_id,
			invitee_base_url_ciphertext, invitee_base_url_nonce,
			invitee_display_name_ciphertext, invitee_display_name_nonce, invitee_key_id,
			proof_ciphertext, proof_nonce, snapshot_ciphertext, snapshot_nonce,
			status, expires_at, created_at, updated_at
		) VALUES ('gi-dirty', 'grp-1', 'outgoing', ?, ?, ?, ?, 'ik', ?, ?, ?, ?, 'ek', ?, ?, ?, ?, 'declined', ?, ?, ?)`,
		[]byte("a"), []byte("b"), []byte("c"), []byte("d"),
		[]byte("e"), []byte("f"), []byte("g"), []byte("h"),
		[]byte("p"), []byte("pn"), []byte("s"), []byte("sn"),
		now+1000, now, now,
	); err != nil {
		t.Fatalf("seed dirty group_invites: %v", err)
	}

	// 6. dm_requests: incoming + cancelled, plus duplicate pending (peer_id, direction).
	if _, err = db.ExecContext(ctx,
		`INSERT INTO dm_requests (request_id, peer_id, shared_group_id, direction, status, expires_at, created_at, updated_at)
		 VALUES
		   ('dm-in-cancelled', ?, 'grp-1', 'incoming', 'cancelled', ?, ?, ?),
		   ('dm-out-pend-1', ?, 'grp-1', 'outgoing', 'pending', ?, ?, ?),
		   ('dm-out-pend-2', ?, 'grp-1', 'outgoing', 'pending', ?, ?, ?)`,
		peerID, now+1000, now, now,
		peerID, now+1000, now-1000, now-1000,
		peerID, now+1000, now, now,
	); err != nil {
		t.Fatalf("seed dirty dm_requests: %v", err)
	}

	// 7. auth_tokens: expires_at < created_at and used_at < created_at.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO auth_tokens (kind, token_hash, created_at, expires_at, used_at)
		 VALUES ('setup', ?, ?, ?, ?)`,
		[]byte("tok-skew"), now, now-500, now-100,
	); err != nil {
		t.Fatalf("seed dirty auth_tokens: %v", err)
	}

	// 8. sessions: expires_at < created_at and last_seen_at < created_at.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, created_at, expires_at, last_seen_at)
		 VALUES (?, ?, ?, ?)`,
		[]byte("sess-skew"), now, now-1000, now-500,
	); err != nil {
		t.Fatalf("seed dirty sessions: %v", err)
	}

	// Upgrade 00010 -> 00011.
	if _, err = provider.UpTo(ctx, 11); err != nil {
		t.Fatalf("UpTo(11): %v", err)
	}

	// Verify normalized rows.
	var isContact, isBlocked int
	if err = db.QueryRowContext(ctx, `SELECT is_contact, is_blocked FROM peers WHERE public_id = 'peer-dirty'`).Scan(&isContact, &isBlocked); err != nil {
		t.Fatalf("query peer-dirty: %v", err)
	}
	if isContact != 0 || isBlocked != 1 {
		t.Fatalf("peer-dirty = (%d, %d), want (0, 1)", isContact, isBlocked)
	}

	var activeCount int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_keys WHERE suite_id = 's1' AND is_active = 1`).Scan(&activeCount); err != nil {
		t.Fatalf("count active server_keys: %v", err)
	}
	if activeCount != 1 {
		t.Fatalf("active server_keys = %d, want 1", activeCount)
	}
	var newestRetired sql.NullInt64
	if err = db.QueryRowContext(ctx, `SELECT retired_at FROM server_keys WHERE key_id = 'sk-active-newest'`).Scan(&newestRetired); err != nil {
		t.Fatalf("query sk-active-newest: %v", err)
	}
	if newestRetired.Valid {
		t.Fatalf("sk-active-newest retired_at = %+v, want NULL", newestRetired)
	}

	var oldPKValidUntil, newPKValidUntil sql.NullInt64
	if err = db.QueryRowContext(ctx, `SELECT valid_until FROM peer_keys WHERE key_id = 'pk-old-active'`).Scan(&oldPKValidUntil); err != nil {
		t.Fatalf("query pk-old-active: %v", err)
	}
	if err = db.QueryRowContext(ctx, `SELECT valid_until FROM peer_keys WHERE key_id = 'pk-new-active'`).Scan(&newPKValidUntil); err != nil {
		t.Fatalf("query pk-new-active: %v", err)
	}
	if !oldPKValidUntil.Valid || newPKValidUntil.Valid {
		t.Fatalf("peer_keys valid_until = (old=%+v, new=%+v), want (valid, NULL)", oldPKValidUntil, newPKValidUntil)
	}

	var viewKeyID string
	if err = db.QueryRowContext(ctx, `SELECT key_id FROM active_peer_keys WHERE peer_id = ?`, peerID).Scan(&viewKeyID); err != nil {
		t.Fatalf("query active_peer_keys after UpTo(11): %v", err)
	}
	if viewKeyID != "pk-new-active" {
		t.Fatalf("active_peer_keys key_id = %q, want pk-new-active", viewKeyID)
	}

	var invRevoked sql.NullInt64
	if err = db.QueryRowContext(ctx, `SELECT revoked_at FROM invites WHERE public_id = 'inv-both'`).Scan(&invRevoked); err != nil {
		t.Fatalf("query inv-both: %v", err)
	}
	if invRevoked.Valid {
		t.Fatalf("inv-both revoked_at = %+v, want NULL", invRevoked)
	}

	var giStatus string
	if err = db.QueryRowContext(ctx, `SELECT status FROM group_invites WHERE invite_id = 'gi-dirty'`).Scan(&giStatus); err != nil {
		t.Fatalf("query gi-dirty: %v", err)
	}
	if giStatus != "revoked" {
		t.Fatalf("gi-dirty status = %q, want revoked", giStatus)
	}

	var dmCancelledStatus, dmOldPendStatus, dmNewPendStatus string
	if err = db.QueryRowContext(ctx, `SELECT status FROM dm_requests WHERE request_id = 'dm-in-cancelled'`).Scan(&dmCancelledStatus); err != nil {
		t.Fatalf("query dm-in-cancelled: %v", err)
	}
	if err = db.QueryRowContext(ctx, `SELECT status FROM dm_requests WHERE request_id = 'dm-out-pend-1'`).Scan(&dmOldPendStatus); err != nil {
		t.Fatalf("query dm-out-pend-1: %v", err)
	}
	if err = db.QueryRowContext(ctx, `SELECT status FROM dm_requests WHERE request_id = 'dm-out-pend-2'`).Scan(&dmNewPendStatus); err != nil {
		t.Fatalf("query dm-out-pend-2: %v", err)
	}
	if dmCancelledStatus != "expired" || dmOldPendStatus != "expired" || dmNewPendStatus != "pending" {
		t.Fatalf("dm_requests statuses = (%q, %q, %q), want (expired, expired, pending)", dmCancelledStatus, dmOldPendStatus, dmNewPendStatus)
	}

	// Verify Down -> Up reversibility (including 'failed' rows in both dm_requests and group_invites mapped back safely on Down).
	if _, err = db.ExecContext(ctx,
		`INSERT INTO dm_requests (request_id, peer_id, shared_group_id, direction, status, expires_at, created_at, updated_at)
		 VALUES ('dm-out-failed', ?, 'grp-1', 'outgoing', 'failed', ?, ?, ?)`,
		peerID, now+1000, now, now,
	); err != nil {
		t.Fatalf("seed failed dm_request: %v", err)
	}
	if _, err = db.ExecContext(ctx,
		`INSERT INTO group_invites (
			invite_id, group_id, direction,
			inviter_base_url_ciphertext, inviter_base_url_nonce,
			inviter_display_name_ciphertext, inviter_display_name_nonce, inviter_key_id,
			invitee_base_url_ciphertext, invitee_base_url_nonce,
			invitee_display_name_ciphertext, invitee_display_name_nonce, invitee_key_id,
			proof_ciphertext, proof_nonce, snapshot_ciphertext, snapshot_nonce,
			status, expires_at, created_at, updated_at
		) VALUES ('gi-out-failed', 'grp-1', 'outgoing', ?, ?, ?, ?, 'ik', ?, ?, ?, ?, 'ek', ?, ?, ?, ?, 'failed', ?, ?, ?)`,
		[]byte("a"), []byte("b"), []byte("c"), []byte("d"),
		[]byte("e"), []byte("f"), []byte("g"), []byte("h"),
		[]byte("p"), []byte("pn"), []byte("s"), []byte("sn"),
		now+1000, now, now,
	); err != nil {
		t.Fatalf("seed failed group_invite: %v", err)
	}
	if _, err = provider.DownTo(ctx, 10); err != nil {
		t.Fatalf("DownTo(10): %v", err)
	}
	if _, err = provider.UpTo(ctx, 11); err != nil {
		t.Fatalf("re-UpTo(11): %v", err)
	}
	ver, err := provider.GetDBVersion(ctx)
	if err != nil {
		t.Fatalf("GetDBVersion: %v", err)
	}
	if ver != 11 {
		t.Fatalf("schema version = %d, want 11", ver)
	}
	var viewKeyIDAfterRoundtrip string
	if err = db.QueryRowContext(ctx, `SELECT key_id FROM active_peer_keys WHERE peer_id = ?`, peerID).Scan(&viewKeyIDAfterRoundtrip); err != nil {
		t.Fatalf("query active_peer_keys after Down->Up roundtrip: %v", err)
	}
	if viewKeyIDAfterRoundtrip != "pk-new-active" {
		t.Fatalf("active_peer_keys key_id after roundtrip = %q, want pk-new-active", viewKeyIDAfterRoundtrip)
	}
}

func TestTier2CheckConstraintsAndGuards(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st := openTestStore(t)
	now := int64(1_700_000_000_000)

	// Seed a valid group-only peer and a blocked group-only peer.
	groupPeer, err := st.Writer().InsertVerifiedGroupPeer(ctx, sqlcgen.InsertVerifiedGroupPeerParams{
		PublicID:          uuid.NewV7().String(),
		BaseUrlCiphertext: []byte("ct1"),
		BaseUrlNonce:      []byte("n1"),
		BaseUrlBlindIndex: []byte("idx-group-1"),
		CreatedAt:         now,
		UpdatedAt:         now,
	})
	if err != nil {
		t.Fatalf("InsertVerifiedGroupPeer: %v", err)
	}
	if err = st.Writer().SetPeerBlocked(ctx, sqlcgen.SetPeerBlockedParams{
		IsBlocked: 1,
		UpdatedAt: now,
		ID:        groupPeer.ID,
	}); err != nil {
		t.Fatalf("SetPeerBlocked: %v", err)
	}

	// 1. peers: CHECK forbids (is_contact=1, is_blocked=1), and UpsertPeer must NOT silently clear is_blocked.
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO peers (public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, is_contact, is_blocked, created_at, updated_at)
		 VALUES (?, ?, ?, ?, 1, 1, ?, ?)`,
		uuid.NewV7().String(), []byte("ct"), []byte("n"), []byte("idx-bad"), now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for (is_contact=1, is_blocked=1)")
	}
	if _, err = st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     []byte("ct1"),
		BaseUrlNonce:          []byte("n1"),
		BaseUrlBlindIndex:     []byte("idx-group-1"),
		DisplayNameCiphertext: []byte("dn"),
		DisplayNameNonce:      []byte("dnn"),
		CreatedAt:             now,
		UpdatedAt:             now + 1,
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpsertPeer on blocked peer err = %v, want sql.ErrNoRows", err)
	}
	reloaded, err := st.Reader().GetPeerByID(ctx, groupPeer.ID)
	if err != nil || reloaded.IsBlocked != 1 || reloaded.IsContact != 0 {
		t.Fatalf("blocked peer after UpsertPeer = (is_contact=%d is_blocked=%d err=%v), want (0, 1, nil)", reloaded.IsContact, reloaded.IsBlocked, err)
	}

	// PromotePeerToContact must NOT promote a blocked peer.
	promRows, err := st.Writer().PromotePeerToContact(ctx, sqlcgen.PromotePeerToContactParams{
		UpdatedAt: now + 2,
		ID:        groupPeer.ID,
	})
	if err != nil || promRows != 0 {
		t.Fatalf("PromotePeerToContact on blocked peer = (rows=%d err=%v), want (0, nil)", promRows, err)
	}
	reloaded, err = st.Reader().GetPeerByID(ctx, groupPeer.ID)
	if err != nil || reloaded.IsBlocked != 1 || reloaded.IsContact != 0 {
		t.Fatalf("blocked peer after PromotePeerToContact = (is_contact=%d is_blocked=%d err=%v), want (0, 1, nil)", reloaded.IsContact, reloaded.IsBlocked, err)
	}

	// 2. server_keys: CHECK + partial unique index for active key per suite.
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO server_keys (suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at, retired_at)
		 VALUES ('s1', 'sk-bad-1', ?, ?, ?, 1, ?, ?)`,
		[]byte("p"), []byte("c"), []byte("n"), now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for active server_key with non-NULL retired_at")
	}
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO server_keys (suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at, retired_at)
		 VALUES ('s1', 'sk-bad-2', ?, ?, ?, 0, ?, NULL)`,
		[]byte("p"), []byte("c"), []byte("n"), now,
	); err == nil {
		t.Fatal("expected CHECK failure for inactive server_key with NULL retired_at")
	}
	if _, err = st.Writer().InsertServerKey(ctx, sqlcgen.InsertServerKeyParams{
		SuiteID:              "s1",
		KeyID:                "sk-active-1",
		PublicKey:            []byte("p1"),
		PrivateKeyCiphertext: []byte("c1"),
		PrivateKeyNonce:      []byte("n1"),
		IsActive:             1,
		CreatedAt:            now,
	}); err != nil {
		t.Fatalf("InsertServerKey 1: %v", err)
	}
	if _, err = st.Writer().InsertServerKey(ctx, sqlcgen.InsertServerKeyParams{
		SuiteID:              "s1",
		KeyID:                "sk-active-2",
		PublicKey:            []byte("p2"),
		PrivateKeyCiphertext: []byte("c2"),
		PrivateKeyNonce:      []byte("n2"),
		IsActive:             1,
		CreatedAt:            now + 1,
	}); err == nil {
		t.Fatal("expected UNIQUE failure for second active server_key in same suite")
	}

	// 3. peer_keys: partial unique index for active (valid_until IS NULL) key per (peer_id, suite_id).
	if _, err = st.Writer().UpsertPeerKey(ctx, sqlcgen.UpsertPeerKeyParams{
		PeerID:    groupPeer.ID,
		SuiteID:   "s1",
		KeyID:     "pk-1",
		PublicKey: []byte("p1"),
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertPeerKey 1: %v", err)
	}
	if _, err = st.Writer().UpsertPeerKey(ctx, sqlcgen.UpsertPeerKeyParams{
		PeerID:    groupPeer.ID,
		SuiteID:   "s1",
		KeyID:     "pk-2",
		PublicKey: []byte("p2"),
		CreatedAt: now + 1,
	}); err == nil {
		t.Fatal("expected UNIQUE failure for second active peer_key in same (peer_id, suite_id)")
	}
	// Multi-suite active keys + retired keys: active_peer_keys must return exactly one row (latest active id DESC).
	if _, err = st.Writer().UpsertPeerKey(ctx, sqlcgen.UpsertPeerKeyParams{
		PeerID:    groupPeer.ID,
		SuiteID:   "s2",
		KeyID:     "pk-s2",
		PublicKey: []byte("p-s2"),
		CreatedAt: now + 2,
	}); err != nil {
		t.Fatalf("UpsertPeerKey s2: %v", err)
	}
	var activeKeyCount int
	if err = st.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM active_peer_keys WHERE peer_id = ?`, groupPeer.ID).Scan(&activeKeyCount); err != nil {
		t.Fatalf("count active_peer_keys (multi-suite): %v", err)
	}
	if activeKeyCount != 1 {
		t.Fatalf("active_peer_keys count (multi-suite) = %d, want 1", activeKeyCount)
	}
	var activeKeyID string
	if err = st.reader.QueryRowContext(ctx, `SELECT key_id FROM active_peer_keys WHERE peer_id = ?`, groupPeer.ID).Scan(&activeKeyID); err != nil {
		t.Fatalf("select active_peer_keys (multi-suite): %v", err)
	}
	if activeKeyID != "pk-s2" {
		t.Fatalf("active_peer_keys key_id (multi-suite) = %q, want pk-s2", activeKeyID)
	}
	if err = st.Writer().SetPeerKeyValidUntil(ctx, sqlcgen.SetPeerKeyValidUntilParams{
		ValidUntil: sql.NullInt64{Int64: now + 1000, Valid: true},
		KeyID:      "pk-s2",
	}); err != nil {
		t.Fatalf("SetPeerKeyValidUntil pk-s2: %v", err)
	}
	if err = st.reader.QueryRowContext(ctx, `SELECT key_id FROM active_peer_keys WHERE peer_id = ?`, groupPeer.ID).Scan(&activeKeyID); err != nil {
		t.Fatalf("select active_peer_keys after retiring pk-s2: %v", err)
	}
	if activeKeyID != "pk-1" {
		t.Fatalf("active_peer_keys key_id after retiring pk-s2 = %q, want pk-1", activeKeyID)
	}

	// 4. invites: mutual-exclusion CHECK and Expired -> Revoked guard.
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO invites (public_id, token_hash, label_ciphertext, label_nonce, created_at, expires_at, consumed_at, revoked_at)
		 VALUES ('inv-bad', ?, ?, ?, ?, ?, ?, ?)`,
		[]byte("th-bad"), []byte("lc"), []byte("ln"), now, now+1000, now+10, now+20,
	); err == nil {
		t.Fatal("expected CHECK failure for invite with both consumed_at and revoked_at")
	}
	expInv, err := st.Writer().InsertInvite(ctx, sqlcgen.InsertInviteParams{
		PublicID:        "inv-expired",
		TokenHash:       []byte("th-exp"),
		LabelCiphertext: []byte("lc"),
		LabelNonce:      []byte("ln"),
		CreatedAt:       now - 2000,
		ExpiresAt:       now - 1000,
	})
	if err != nil {
		t.Fatalf("InsertInvite expired: %v", err)
	}
	rows, err := st.Writer().RevokeInviteByPublicID(ctx, sqlcgen.RevokeInviteByPublicIDParams{
		RevokedAt: now,
		PublicID:  expInv.PublicID,
		ExpiresAt: now,
	})
	if err != nil || rows != 0 {
		t.Fatalf("RevokeInviteByPublicID on expired invite = (rows=%d err=%v), want (0, nil)", rows, err)
	}

	// 5. group_invites: direction/status CHECK + guarded UpdateGroupInviteStatus.
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO group_invites (
			invite_id, group_id, direction,
			inviter_base_url_ciphertext, inviter_base_url_nonce,
			inviter_display_name_ciphertext, inviter_display_name_nonce, inviter_key_id,
			invitee_base_url_ciphertext, invitee_base_url_nonce,
			invitee_display_name_ciphertext, invitee_display_name_nonce, invitee_key_id,
			proof_ciphertext, proof_nonce, snapshot_ciphertext, snapshot_nonce,
			status, expires_at, created_at, updated_at
		) VALUES ('gi-bad', 'g1', 'outgoing', ?, ?, ?, ?, 'ik', ?, ?, ?, ?, 'ek', ?, ?, ?, ?, 'declined', ?, ?, ?)`,
		[]byte("a"), []byte("b"), []byte("c"), []byte("d"),
		[]byte("e"), []byte("f"), []byte("g"), []byte("h"),
		[]byte("p"), []byte("pn"), []byte("s"), []byte("sn"),
		now+1000, now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for outgoing + declined group_invite")
	}
	if _, err = st.Writer().InsertGroupInvite(ctx, sqlcgen.InsertGroupInviteParams{
		InviteID:                     "gi-valid",
		GroupID:                      "g1",
		Direction:                    "outgoing",
		InviterBaseUrlCiphertext:     []byte("a"),
		InviterBaseUrlNonce:          []byte("b"),
		InviterDisplayNameCiphertext: []byte("c"),
		InviterDisplayNameNonce:      []byte("d"),
		InviterKeyID:                 "ik",
		InviteeBaseUrlCiphertext:     []byte("e"),
		InviteeBaseUrlNonce:          []byte("f"),
		InviteeDisplayNameCiphertext: []byte("g"),
		InviteeDisplayNameNonce:      []byte("h"),
		InviteeKeyID:                 "ek",
		ProofCiphertext:              []byte("p"),
		ProofNonce:                   []byte("pn"),
		SnapshotCiphertext:           []byte("s"),
		SnapshotNonce:                []byte("sn"),
		Status:                       "pending",
		ExpiresAt:                    now + 1000,
		CreatedAt:                    now,
		UpdatedAt:                    now,
	}); err != nil {
		t.Fatalf("InsertGroupInvite: %v", err)
	}
	if _, err = st.Writer().UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
		Status:    "failed",
		UpdatedAt: now + 1,
		InviteID:  "gi-valid",
	}); err != nil {
		t.Fatalf("UpdateGroupInviteStatus pending->failed: %v", err)
	}
	if _, err = st.Writer().UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
		Status:    "revoked",
		UpdatedAt: now + 2,
		InviteID:  "gi-valid",
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateGroupInviteStatus failed->revoked err = %v, want sql.ErrNoRows", err)
	}

	// 6. dm_requests: direction/status CHECK, pending partial unique index, guarded UpdateDMRequestStatus.
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO dm_requests (request_id, peer_id, shared_group_id, direction, status, expires_at, created_at, updated_at)
		 VALUES ('dm-bad-in-cancel', ?, 'g1', 'incoming', 'cancelled', ?, ?, ?)`,
		groupPeer.ID, now+1000, now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for incoming + cancelled dm_request")
	}
	if _, err = st.Writer().InsertDMRequest(ctx, sqlcgen.InsertDMRequestParams{
		RequestID:     "dm-pend-1",
		PeerID:        groupPeer.ID,
		SharedGroupID: "g1",
		Direction:     "outgoing",
		Status:        "pending",
		ExpiresAt:     now + 1000,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("InsertDMRequest 1: %v", err)
	}
	if _, err = st.Writer().InsertDMRequest(ctx, sqlcgen.InsertDMRequestParams{
		RequestID:     "dm-pend-2",
		PeerID:        groupPeer.ID,
		SharedGroupID: "g1",
		Direction:     "outgoing",
		Status:        "pending",
		ExpiresAt:     now + 1000,
		CreatedAt:     now + 1,
		UpdatedAt:     now + 1,
	}); err == nil {
		t.Fatal("expected UNIQUE failure for duplicate pending dm_request per (peer_id, direction)")
	}
	if _, err = st.Writer().UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
		Status:    "failed",
		UpdatedAt: now + 2,
		RequestID: "dm-pend-1",
	}); err != nil {
		t.Fatalf("UpdateDMRequestStatus pending->failed: %v", err)
	}
	if _, err = st.Writer().UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
		Status:    "accepted",
		UpdatedAt: now + 3,
		RequestID: "dm-pend-1",
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateDMRequestStatus failed->accepted err = %v, want sql.ErrNoRows", err)
	}

	// 7. sessions: CHECKs + DeleteExpiredSessions cleans idle-expired rows too.
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?)`,
		[]byte("s-bad"), now, now-1, now,
	); err == nil {
		t.Fatal("expected CHECK failure for session expires_at < created_at")
	}
	idleCutoff := now - DefaultSessionIdleMax.Milliseconds()
	if _, err = st.Writer().InsertSession(ctx, sqlcgen.InsertSessionParams{
		TokenHash:  []byte("sess-hard-exp"),
		CreatedAt:  now - 10_000,
		ExpiresAt:  now - 1,
		LastSeenAt: now - 100,
	}); err != nil {
		t.Fatalf("insert hard-expired session: %v", err)
	}
	if _, err = st.Writer().InsertSession(ctx, sqlcgen.InsertSessionParams{
		TokenHash:  []byte("sess-idle-exp"),
		CreatedAt:  idleCutoff - 1000,
		ExpiresAt:  now + 100_000,
		LastSeenAt: idleCutoff - 1,
	}); err != nil {
		t.Fatalf("insert idle-expired session: %v", err)
	}
	if _, err = st.Writer().InsertSession(ctx, sqlcgen.InsertSessionParams{
		TokenHash:  []byte("sess-active"),
		CreatedAt:  now - 1000,
		ExpiresAt:  now + 100_000,
		LastSeenAt: now - 500,
	}); err != nil {
		t.Fatalf("insert active session: %v", err)
	}
	deleted, err := st.Writer().DeleteExpiredSessions(ctx, sqlcgen.DeleteExpiredSessionsParams{
		NowMs:        now,
		IdleCutoffMs: idleCutoff,
	})
	if err != nil {
		t.Fatalf("DeleteExpiredSessions: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("DeleteExpiredSessions deleted = %d, want 2 (hard-expired + idle-expired)", deleted)
	}
	if _, err = st.Reader().GetSessionByTokenHash(ctx, []byte("sess-active")); err != nil {
		t.Fatalf("active session should remain: %v", err)
	}
}

func TestBackwardClockStepClampsWrittenTimestamps(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st := openTestStore(t)
	createdAt := int64(1_700_000_000_000)
	expiresAt := createdAt + 60_000
	steppedBackNow := createdAt - 5_000

	// 1. ConsumeAuthToken clamps used_at to created_at when now_ms < created_at.
	tok, err := st.Writer().InsertAuthToken(ctx, sqlcgen.InsertAuthTokenParams{
		Kind:      "setup",
		TokenHash: []byte("tok-clock-step"),
		CreatedAt: createdAt,
		ExpiresAt: sql.NullInt64{Int64: expiresAt, Valid: true},
	})
	if err != nil {
		t.Fatalf("InsertAuthToken: %v", err)
	}
	rows, err := st.Writer().ConsumeAuthToken(ctx, sqlcgen.ConsumeAuthTokenParams{
		NowMs: steppedBackNow,
		ID:    tok.ID,
	})
	if err != nil || rows != 1 {
		t.Fatalf("ConsumeAuthToken(steppedBackNow) = (rows=%d, err=%v), want (1, nil)", rows, err)
	}
	gotTok, err := st.Reader().GetAuthTokenByHash(ctx, []byte("tok-clock-step"))
	if err != nil {
		t.Fatalf("GetAuthTokenByHash: %v", err)
	}
	if !gotTok.UsedAt.Valid || gotTok.UsedAt.Int64 != createdAt {
		t.Fatalf("auth_token used_at = %+v, want %d (clamped to created_at)", gotTok.UsedAt, createdAt)
	}

	// 2. ConsumeInvite clamps consumed_at to created_at when now_ms < created_at.
	peerRow, err := st.Writer().InsertVerifiedGroupPeer(ctx, sqlcgen.InsertVerifiedGroupPeerParams{
		PublicID:          uuid.NewV7().String(),
		BaseUrlCiphertext: []byte("ct"),
		BaseUrlNonce:      []byte("n"),
		BaseUrlBlindIndex: []byte("idx-clock-step"),
		CreatedAt:         createdAt,
		UpdatedAt:         createdAt,
	})
	if err != nil {
		t.Fatalf("InsertVerifiedGroupPeer: %v", err)
	}
	invConsume, err := st.Writer().InsertInvite(ctx, sqlcgen.InsertInviteParams{
		PublicID:        "inv-clock-consume",
		TokenHash:       []byte("th-clock-consume"),
		LabelCiphertext: []byte("lc"),
		LabelNonce:      []byte("ln"),
		CreatedAt:       createdAt,
		ExpiresAt:       expiresAt,
	})
	if err != nil {
		t.Fatalf("InsertInvite consume: %v", err)
	}
	rows, err = st.Writer().ConsumeInvite(ctx, sqlcgen.ConsumeInviteParams{
		ConsumedAt:       steppedBackNow,
		ConsumedByPeerID: sql.NullInt64{Int64: peerRow.ID, Valid: true},
		ID:               invConsume.ID,
		ExpiresAt:        steppedBackNow,
	})
	if err != nil || rows != 1 {
		t.Fatalf("ConsumeInvite(steppedBackNow) = (rows=%d, err=%v), want (1, nil)", rows, err)
	}
	gotInvConsume, err := st.Reader().GetInviteByPublicID(ctx, invConsume.PublicID)
	if err != nil {
		t.Fatalf("GetInviteByPublicID consume: %v", err)
	}
	if !gotInvConsume.ConsumedAt.Valid || gotInvConsume.ConsumedAt.Int64 != createdAt {
		t.Fatalf("invite consumed_at = %+v, want %d (clamped to created_at)", gotInvConsume.ConsumedAt, createdAt)
	}

	// 3. RevokeInviteByPublicID clamps revoked_at to created_at when now_ms < created_at.
	invRevokeOne, err := st.Writer().InsertInvite(ctx, sqlcgen.InsertInviteParams{
		PublicID:        "inv-clock-revoke-one",
		TokenHash:       []byte("th-clock-revoke-one"),
		LabelCiphertext: []byte("lc"),
		LabelNonce:      []byte("ln"),
		CreatedAt:       createdAt,
		ExpiresAt:       expiresAt,
	})
	if err != nil {
		t.Fatalf("InsertInvite revoke-one: %v", err)
	}
	rows, err = st.Writer().RevokeInviteByPublicID(ctx, sqlcgen.RevokeInviteByPublicIDParams{
		RevokedAt: steppedBackNow,
		PublicID:  invRevokeOne.PublicID,
		ExpiresAt: steppedBackNow,
	})
	if err != nil || rows != 1 {
		t.Fatalf("RevokeInviteByPublicID(steppedBackNow) = (rows=%d, err=%v), want (1, nil)", rows, err)
	}
	gotInvRevokeOne, err := st.Reader().GetInviteByPublicID(ctx, invRevokeOne.PublicID)
	if err != nil {
		t.Fatalf("GetInviteByPublicID revoke-one: %v", err)
	}
	if !gotInvRevokeOne.RevokedAt.Valid || gotInvRevokeOne.RevokedAt.Int64 != createdAt {
		t.Fatalf("invite revoked_at = %+v, want %d (clamped to created_at)", gotInvRevokeOne.RevokedAt, createdAt)
	}

	// 4. RevokePendingInvites clamps revoked_at to created_at when now_ms < created_at.
	invRevokeAll, err := st.Writer().InsertInvite(ctx, sqlcgen.InsertInviteParams{
		PublicID:        "inv-clock-revoke-all",
		TokenHash:       []byte("th-clock-revoke-all"),
		LabelCiphertext: []byte("lc"),
		LabelNonce:      []byte("ln"),
		CreatedAt:       createdAt,
		ExpiresAt:       expiresAt,
	})
	if err != nil {
		t.Fatalf("InsertInvite revoke-all: %v", err)
	}
	rows, err = st.Writer().RevokePendingInvites(ctx, sqlcgen.RevokePendingInvitesParams{
		RevokedAt: steppedBackNow,
		ExpiresAt: steppedBackNow,
	})
	if err != nil || rows != 1 {
		t.Fatalf("RevokePendingInvites(steppedBackNow) = (rows=%d, err=%v), want (1, nil)", rows, err)
	}
	gotInvRevokeAll, err := st.Reader().GetInviteByPublicID(ctx, invRevokeAll.PublicID)
	if err != nil {
		t.Fatalf("GetInviteByPublicID revoke-all: %v", err)
	}
	if !gotInvRevokeAll.RevokedAt.Valid || gotInvRevokeAll.RevokedAt.Int64 != createdAt {
		t.Fatalf("invite revoked_at (pending) = %+v, want %d (clamped to created_at)", gotInvRevokeAll.RevokedAt, createdAt)
	}
}
