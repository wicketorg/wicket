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

// EnsureServerKeys idempotently ensures an active mldsa65-ed25519-v1 signing
// keypair exists in server_keys and returns it.
func EnsureServerKeys(
	ctx context.Context,
	st *store.Store,
	reg *peercrypto.Registry,
	now func() time.Time,
) (sqlcgen.ServerKey, error) {
	if st == nil {
		return sqlcgen.ServerKey{}, errors.New("store is required")
	}
	if reg == nil {
		reg = peercrypto.DefaultRegistry()
	}
	if now == nil {
		now = time.Now
	}

	var key sqlcgen.ServerKey
	err := st.WithTx(ctx, func(q *sqlcgen.Queries) error {
		existing, lookupErr := q.GetActiveServerKeyBySuite(ctx, peercrypto.SuiteIDMLDSA65Ed25519V1)
		if lookupErr == nil {
			key = existing
			return nil
		}
		if !errors.Is(lookupErr, sql.ErrNoRows) {
			return fmt.Errorf("lookup active server key: %w", lookupErr)
		}

		suite, suiteErr := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
		if suiteErr != nil {
			return fmt.Errorf("resolve default signing suite: %w", suiteErr)
		}

		pub, priv, genErr := suite.GenerateKey()
		if genErr != nil {
			return fmt.Errorf("generate server keypair: %w", genErr)
		}

		inserted, insertErr := q.InsertServerKey(ctx, sqlcgen.InsertServerKeyParams{
			SuiteID:    suite.ID(),
			KeyID:      peercrypto.KeyID(suite.ID(), pub),
			PublicKey:  pub,
			PrivateKey: priv,
			IsActive:   1,
			CreatedAt:  now().UnixMilli(),
		})
		if insertErr != nil {
			return fmt.Errorf("persist server keypair: %w", insertErr)
		}
		key = inserted
		return nil
	})
	if err != nil {
		return sqlcgen.ServerKey{}, err
	}
	return key, nil
}
