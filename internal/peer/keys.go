package peer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// ServerKeyState represents the lifecycle state of a local server signing key.
type ServerKeyState uint8

const (
	ServerKeyActive ServerKeyState = iota + 1
	ServerKeyGrace
	ServerKeyExpired
)

// ClassifyServerKey classifies a local server_keys row at nowMs.
func ClassifyServerKey(k sqlcgen.ServerKey, nowMs int64) ServerKeyState {
	if k.IsActive != 0 && !k.RetiredAt.Valid {
		return ServerKeyActive
	}
	if k.RetiredAt.Valid && k.RetiredAt.Int64+peercrypto.KeyRotationGracePeriod.Milliseconds() >= nowMs {
		return ServerKeyGrace
	}
	return ServerKeyExpired
}

// EnsureServerKeys idempotently ensures an active mldsa65-ed25519-v1 signing
// keypair exists in server_keys and returns it with its decrypted private key.
func EnsureServerKeys(
	ctx context.Context,
	st *store.Store,
	reg *peercrypto.Registry,
	now func() time.Time,
) (store.ServerKey, error) {
	if st == nil {
		return store.ServerKey{}, errors.New("store is required")
	}
	if reg == nil {
		reg = peercrypto.DefaultRegistry()
	}
	if now == nil {
		now = time.Now
	}

	// Check outside the write transaction first so crypto runs outside BEGIN IMMEDIATE.
	existing, lookupErr := st.Reader().GetActiveServerKeyBySuite(ctx, peercrypto.SuiteIDMLDSA65Ed25519V1)
	if lookupErr == nil {
		return st.DecryptServerKey(existing)
	}
	if !errors.Is(lookupErr, sql.ErrNoRows) {
		return store.ServerKey{}, fmt.Errorf("lookup active server key: %w", lookupErr)
	}

	suite, suiteErr := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if suiteErr != nil {
		return store.ServerKey{}, fmt.Errorf("resolve default signing suite: %w", suiteErr)
	}
	pub, priv, genErr := suite.GenerateKey()
	if genErr != nil {
		return store.ServerKey{}, fmt.Errorf("generate server keypair: %w", genErr)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)
	privCT, privNonce, encErr := st.EncryptServerPrivateKey(keyID, priv)
	if encErr != nil {
		return store.ServerKey{}, fmt.Errorf("encrypt server private key: %w", encErr)
	}
	createdAt := now().UnixMilli()

	var insertedRow sqlcgen.ServerKey
	var alreadyExisted bool
	err := st.WithTx(ctx, func(q *sqlcgen.Queries) error {
		cur, txLookupErr := q.GetActiveServerKeyBySuite(ctx, peercrypto.SuiteIDMLDSA65Ed25519V1)
		if txLookupErr == nil {
			insertedRow = cur
			alreadyExisted = true
			return nil
		}
		if !errors.Is(txLookupErr, sql.ErrNoRows) {
			return fmt.Errorf("lookup active server key: %w", txLookupErr)
		}

		inserted, insertErr := q.InsertServerKey(ctx, sqlcgen.InsertServerKeyParams{
			SuiteID:              suite.ID(),
			KeyID:                keyID,
			PublicKey:            pub,
			PrivateKeyCiphertext: privCT,
			PrivateKeyNonce:      privNonce,
			IsActive:             1,
			CreatedAt:            createdAt,
		})
		if insertErr != nil {
			return fmt.Errorf("persist server keypair: %w", insertErr)
		}
		insertedRow = inserted
		return nil
	})
	if err != nil {
		return store.ServerKey{}, err
	}
	if alreadyExisted {
		return st.DecryptServerKey(insertedRow)
	}
	return store.ServerKey{
		ID:         insertedRow.ID,
		SuiteID:    insertedRow.SuiteID,
		KeyID:      insertedRow.KeyID,
		PublicKey:  insertedRow.PublicKey,
		PrivateKey: priv,
		IsActive:   insertedRow.IsActive,
		CreatedAt:  insertedRow.CreatedAt,
	}, nil
}
