package store

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

// withAskRunner swaps the runner for a catalogue id for one test.
func withAskRunner(t *testing.T, id string, run askRunner) {
	t.Helper()
	old, ok := askRunners[id]
	if !ok {
		t.Fatalf("no runner %s", id)
	}
	askRunners[id] = run
	t.Cleanup(func() { askRunners[id] = old })
}

// askTx is the read-only tx RunAskQuery opened for this runner.
func askTx(ctx context.Context) pgx.Tx {
	tx, _ := ctx.Value(askTxKey{}).(pgx.Tx)
	return tx
}
