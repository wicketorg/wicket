package store

import (
	"bytes"
	"database/sql"
	"io/fs"
	"path/filepath"
	"testing"
	"uuid"

	"github.com/pressly/goose/v3"

	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestMigration00009To00010CleanUpgradeAndDownUp(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "tier1-migrate.db")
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

	if _, err = provider.UpTo(ctx, 9); err != nil {
		t.Fatalf("UpTo(9): %v", err)
	}

	now := int64(1_700_000_000_000)

	// Seed a peer for FK references.
	res, err := db.ExecContext(ctx,
		`INSERT INTO peers (public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, display_name_ciphertext, display_name_nonce, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		uuid.NewV7().String(), []byte("ct"), []byte("nonce"), []byte("idx"), []byte("dn"), []byte("dn-n"), now, now,
	)
	if err != nil {
		t.Fatalf("seed peer: %v", err)
	}
	peerID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("peer LastInsertId: %v", err)
	}

	// 1. owner_key_vault with partial PRF columns (must be normalized to all-NULL).
	if _, err = db.ExecContext(ctx,
		`INSERT INTO owner_key_vault (id, identity_binding_proto, prf_wrapped_master_key, prf_salt, prf_credential_id, updated_at)
		 VALUES (1, ?, ?, NULL, NULL, ?)`,
		[]byte("binding"), []byte("wrapped-only"), now,
	); err != nil {
		t.Fatalf("seed owner_key_vault: %v", err)
	}

	// 2. owner_prekeys: valid signed, dirty signed, valid onetime, invalid onetime (empty opk_sig).
	validSig := bytes.Repeat([]byte{0x42}, 64)
	if _, err = db.ExecContext(ctx,
		`INSERT INTO owner_prekeys (key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig)
		 VALUES ('signed', 7, ?, ?, ?, ?)`,
		[]byte("spk"), now, now, []byte("stray"),
	); err != nil {
		t.Fatalf("seed dirty signed prekey: %v", err)
	}
	if _, err = db.ExecContext(ctx,
		`INSERT INTO owner_prekeys (key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig)
		 VALUES ('onetime', 10, ?, NULL, ?, ?)`,
		[]byte("opk-valid"), now, validSig,
	); err != nil {
		t.Fatalf("seed valid opk: %v", err)
	}
	if _, err = db.ExecContext(ctx,
		`INSERT INTO owner_prekeys (key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig)
		 VALUES ('onetime', 11, ?, NULL, ?, x'')`,
		[]byte("opk-legacy-no-sig"), now,
	); err != nil {
		t.Fatalf("seed legacy opk: %v", err)
	}

	// 3. conversations: dirty DM with group columns, dirty active group with empty own_role, dirty left group with own_role='admin'.
	dmRes, err := db.ExecContext(ctx,
		`INSERT INTO conversations (public_id, kind, own_role, left_at, base_snapshot_hash, encrypted_name, created_at, updated_at)
		 VALUES ('dm-dirty', 'dm', 'member', ?, 'stale-hash', ?, ?, ?)`,
		now, []byte("bad-name"), now, now,
	)
	if err != nil {
		t.Fatalf("seed dirty dm: %v", err)
	}
	dmID, _ := dmRes.LastInsertId()

	if _, err = db.ExecContext(ctx,
		`INSERT INTO conversations (public_id, kind, own_role, left_at, created_at, updated_at)
		 VALUES ('grp-active-empty-role', 'group', '', NULL, ?, ?)`,
		now, now,
	); err != nil {
		t.Fatalf("seed dirty active group: %v", err)
	}
	if _, err = db.ExecContext(ctx,
		`INSERT INTO conversations (public_id, kind, own_role, left_at, created_at, updated_at)
		 VALUES ('grp-left-with-role', 'group', 'admin', ?, ?, ?)`,
		now, now, now,
	); err != nil {
		t.Fatalf("seed dirty left group: %v", err)
	}

	// 4. messages: partial transit/vault/envelope + valid outgoing.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO messages (public_id, conversation_id, direction, status, transit_header, vault_nonce, signed_envelope_ciphertext, created_at, updated_at)
		 VALUES ('msg-partial', ?, 'outgoing', 'pending', ?, ?, ?, ?, ?)`,
		dmID, []byte("hdr-only"), []byte("vnonce-only"), []byte("env-only"), now, now,
	); err != nil {
		t.Fatalf("seed dirty message: %v", err)
	}

	// 5. pending_sender_key_distributions: acked_at < created_at.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO pending_sender_key_distributions (distribution_id, group_id, sender_peer_id, sender_key_id, payload_proto, created_at, acked_at)
		 VALUES ('dist-skew', 'grp-1', ?, 'sk-1', ?, ?, ?)`,
		peerID, []byte("payload"), now, now-5000,
	); err != nil {
		t.Fatalf("seed skewed pending sk dist: %v", err)
	}

	// Upgrade 00009 -> 00010.
	if _, err = provider.UpTo(ctx, 10); err != nil {
		t.Fatalf("UpTo(10): %v", err)
	}

	// Verify normalized rows.
	var prfWrap, prfSalt, prfCred []byte
	if err = db.QueryRowContext(ctx,
		`SELECT prf_wrapped_master_key, prf_salt, prf_credential_id FROM owner_key_vault WHERE id = 1`,
	).Scan(&prfWrap, &prfSalt, &prfCred); err != nil {
		t.Fatalf("query owner_key_vault: %v", err)
	}
	if prfWrap != nil || prfSalt != nil || prfCred != nil {
		t.Fatalf("expected normalized NULL PRF columns, got %v %v %v", prfWrap, prfSalt, prfCred)
	}

	var opkCount int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM owner_prekeys WHERE key_type = 'onetime'`).Scan(&opkCount); err != nil {
		t.Fatalf("count onetime prekeys: %v", err)
	}
	if opkCount != 1 {
		t.Fatalf("onetime prekey count after 00010 = %d, want 1", opkCount)
	}

	var dmRole string
	var dmLeftAt sql.NullInt64
	if err = db.QueryRowContext(ctx, `SELECT own_role, left_at FROM conversations WHERE public_id = 'dm-dirty'`).Scan(&dmRole, &dmLeftAt); err != nil {
		t.Fatalf("query dm-dirty: %v", err)
	}
	if dmRole != "" || dmLeftAt.Valid {
		t.Fatalf("dm-dirty = (role=%q left_at=%+v), want ('', invalid)", dmRole, dmLeftAt)
	}

	var activeRole string
	if err = db.QueryRowContext(ctx, `SELECT own_role FROM conversations WHERE public_id = 'grp-active-empty-role'`).Scan(&activeRole); err != nil {
		t.Fatalf("query grp-active-empty-role: %v", err)
	}
	if activeRole != "member" {
		t.Fatalf("grp-active-empty-role own_role = %q, want member", activeRole)
	}

	var leftRole string
	if err = db.QueryRowContext(ctx, `SELECT own_role FROM conversations WHERE public_id = 'grp-left-with-role'`).Scan(&leftRole); err != nil {
		t.Fatalf("query grp-left-with-role: %v", err)
	}
	if leftRole != "" {
		t.Fatalf("grp-left-with-role own_role = %q, want empty", leftRole)
	}

	var ackedAt int64
	if err = db.QueryRowContext(ctx, `SELECT acked_at FROM pending_sender_key_distributions WHERE distribution_id = 'dist-skew'`).Scan(&ackedAt); err != nil {
		t.Fatalf("query dist-skew: %v", err)
	}
	if ackedAt != now {
		t.Fatalf("dist-skew acked_at = %d, want %d", ackedAt, now)
	}

	// Verify Down -> Up reversibility.
	if _, err = provider.DownTo(ctx, 9); err != nil {
		t.Fatalf("DownTo(9): %v", err)
	}
	if _, err = provider.UpTo(ctx, 10); err != nil {
		t.Fatalf("re-UpTo(10): %v", err)
	}
	ver, err := provider.GetDBVersion(ctx)
	if err != nil {
		t.Fatalf("GetDBVersion: %v", err)
	}
	if ver != 10 {
		t.Fatalf("schema version = %d, want 10", ver)
	}
}

func TestTier1CheckConstraintsRejectImpossibleStates(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st := openTestStore(t)
	now := int64(1_700_000_000_000)

	// Seed a valid peer and DM conversation for FK references.
	p, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     []byte("ct"),
		BaseUrlNonce:          []byte("nonce"),
		BaseUrlBlindIndex:     []byte("idx-tier1"),
		DisplayNameCiphertext: []byte("dn"),
		DisplayNameNonce:      []byte("dn-n"),
		CreatedAt:             now,
		UpdatedAt:             now,
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}
	dmConv, err := st.Writer().InsertConversation(ctx, sqlcgen.InsertConversationParams{
		PublicID:  uuid.NewV7().String(),
		Kind:      "dm",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("InsertConversation(dm): %v", err)
	}

	// 1. owner_key_vault PRF all-or-nothing CHECK.
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO owner_key_vault (id, identity_binding_proto, prf_wrapped_master_key, prf_salt, prf_credential_id, updated_at)
		 VALUES (1, ?, ?, NULL, NULL, ?)`,
		[]byte("b"), []byte("w"), now,
	); err == nil {
		t.Fatal("expected CHECK failure for partial owner_key_vault PRF columns")
	}
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO owner_key_vault (id, identity_binding_proto, prf_wrapped_master_key, prf_salt, prf_credential_id, updated_at)
		 VALUES (1, ?, x'', x'', x'', ?)`,
		[]byte("b"), now,
	); err == nil {
		t.Fatal("expected CHECK failure for zero-length owner_key_vault PRF columns")
	}

	// 2. owner_prekeys key_type / prekey_id / consumed_at / opk_sig CHECKs.
	validSig := bytes.Repeat([]byte{0x11}, 64)
	prekeyCases := []struct {
		name string
		sql  string
		args []any
	}{
		{
			name: "signed with nonzero prekey_id",
			sql:  `INSERT INTO owner_prekeys (key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig) VALUES ('signed', 1, ?, NULL, ?, x'')`,
			args: []any{[]byte("spk"), now},
		},
		{
			name: "signed with consumed_at",
			sql:  `INSERT INTO owner_prekeys (key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig) VALUES ('signed', 0, ?, ?, ?, x'')`,
			args: []any{[]byte("spk"), now, now},
		},
		{
			name: "signed with opk_sig",
			sql:  `INSERT INTO owner_prekeys (key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig) VALUES ('signed', 0, ?, NULL, ?, ?)`,
			args: []any{[]byte("spk"), now, validSig},
		},
		{
			name: "onetime with zero prekey_id",
			sql:  `INSERT INTO owner_prekeys (key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig) VALUES ('onetime', 0, ?, NULL, ?, ?)`,
			args: []any{[]byte("opk"), now, validSig},
		},
		{
			name: "onetime with short opk_sig",
			sql:  `INSERT INTO owner_prekeys (key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig) VALUES ('onetime', 1, ?, NULL, ?, ?)`,
			args: []any{[]byte("opk"), now, []byte("short")},
		},
	}
	for _, tc := range prekeyCases {
		if _, err = st.writer.ExecContext(ctx, tc.sql, tc.args...); err == nil {
			t.Fatalf("owner_prekeys %s: expected CHECK failure", tc.name)
		}
	}

	// 3. conversations kind / own_role / left_at / group-only CHECKs.
	convCases := []struct {
		name string
		sql  string
		args []any
	}{
		{
			name: "active group with empty own_role",
			sql:  `INSERT INTO conversations (public_id, kind, own_role, left_at, created_at, updated_at) VALUES (?, 'group', '', NULL, ?, ?)`,
			args: []any{uuid.NewV7().String(), now, now},
		},
		{
			name: "left group with non-empty own_role",
			sql:  `INSERT INTO conversations (public_id, kind, own_role, left_at, created_at, updated_at) VALUES (?, 'group', 'member', ?, ?, ?)`,
			args: []any{uuid.NewV7().String(), now, now, now},
		},
		{
			name: "dm with own_role",
			sql:  `INSERT INTO conversations (public_id, kind, own_role, created_at, updated_at) VALUES (?, 'dm', 'owner', ?, ?)`,
			args: []any{uuid.NewV7().String(), now, now},
		},
		{
			name: "dm with left_at",
			sql:  `INSERT INTO conversations (public_id, kind, left_at, created_at, updated_at) VALUES (?, 'dm', ?, ?, ?)`,
			args: []any{uuid.NewV7().String(), now, now, now},
		},
		{
			name: "dm with encrypted_name",
			sql:  `INSERT INTO conversations (public_id, kind, encrypted_name, created_at, updated_at) VALUES (?, 'dm', ?, ?, ?)`,
			args: []any{uuid.NewV7().String(), []byte("name"), now, now},
		},
		{
			name: "group with partial base_snapshot",
			sql:  `INSERT INTO conversations (public_id, kind, own_role, base_snapshot_ciphertext, created_at, updated_at) VALUES (?, 'group', 'owner', ?, ?, ?)`,
			args: []any{uuid.NewV7().String(), []byte("ct"), now, now},
		},
	}
	for _, tc := range convCases {
		if _, err = st.writer.ExecContext(ctx, tc.sql, tc.args...); err == nil {
			t.Fatalf("conversations %s: expected CHECK failure", tc.name)
		}
	}

	// 4. messages tuple & all-or-nothing E2EE column group CHECKs.
	msgCases := []struct {
		name string
		sql  string
		args []any
	}{
		{
			name: "outgoing with received status",
			sql:  `INSERT INTO messages (public_id, conversation_id, direction, status, created_at, updated_at) VALUES (?, ?, 'outgoing', 'received', ?, ?)`,
			args: []any{uuid.NewV7().String(), dmConv.ID, now, now},
		},
		{
			name: "incoming with pending status",
			sql:  `INSERT INTO messages (public_id, conversation_id, direction, status, created_at, updated_at) VALUES (?, ?, 'incoming', 'pending', ?, ?)`,
			args: []any{uuid.NewV7().String(), dmConv.ID, now, now},
		},
		{
			name: "outgoing system message",
			sql:  `INSERT INTO messages (public_id, conversation_id, direction, status, is_system, created_at, updated_at) VALUES (?, ?, 'outgoing', 'sent', 1, ?, ?)`,
			args: []any{uuid.NewV7().String(), dmConv.ID, now, now},
		},
		{
			name: "system message with sender_peer_id",
			sql:  `INSERT INTO messages (public_id, conversation_id, sender_peer_id, direction, status, is_system, created_at, updated_at) VALUES (?, ?, ?, 'incoming', 'received', 1, ?, ?)`,
			args: []any{uuid.NewV7().String(), dmConv.ID, p.ID, now, now},
		},
		{
			name: "system message with vault ciphertext",
			sql:  `INSERT INTO messages (public_id, conversation_id, direction, status, is_system, vault_nonce, vault_ciphertext, created_at, updated_at) VALUES (?, ?, 'incoming', 'received', 1, ?, ?, ?, ?)`,
			args: []any{uuid.NewV7().String(), dmConv.ID, []byte("n"), []byte("c"), now, now},
		},
		{
			name: "partial transit columns",
			sql:  `INSERT INTO messages (public_id, conversation_id, direction, status, transit_header, created_at, updated_at) VALUES (?, ?, 'outgoing', 'pending', ?, ?, ?)`,
			args: []any{uuid.NewV7().String(), dmConv.ID, []byte("h"), now, now},
		},
		{
			name: "partial vault columns",
			sql:  `INSERT INTO messages (public_id, conversation_id, direction, status, vault_nonce, created_at, updated_at) VALUES (?, ?, 'outgoing', 'pending', ?, ?, ?)`,
			args: []any{uuid.NewV7().String(), dmConv.ID, []byte("n"), now, now},
		},
		{
			name: "partial signed_envelope columns",
			sql:  `INSERT INTO messages (public_id, conversation_id, direction, status, signed_envelope_ciphertext, created_at, updated_at) VALUES (?, ?, 'incoming', 'received', ?, ?, ?)`,
			args: []any{uuid.NewV7().String(), dmConv.ID, []byte("e"), now, now},
		},
	}
	for _, tc := range msgCases {
		if _, err = st.writer.ExecContext(ctx, tc.sql, tc.args...); err == nil {
			t.Fatalf("messages %s: expected CHECK failure", tc.name)
		}
	}

	// 5. pending_sender_key_distributions acked_at < created_at CHECK.
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO pending_sender_key_distributions (distribution_id, group_id, sender_peer_id, sender_key_id, payload_proto, created_at, acked_at)
		 VALUES ('dist-bad-ack', 'grp-1', ?, 'sk-1', ?, ?, ?)`,
		p.ID, []byte("p"), now, now-1,
	); err == nil {
		t.Fatal("expected CHECK failure for pending_sender_key_distributions acked_at < created_at")
	}
}
