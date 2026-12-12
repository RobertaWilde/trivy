package resilientscan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileStoreRoundTripAndDeepCopy(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)
	units := testUnits(2)
	state := NewState("run-store", "fingerprint", units, time.Now())
	state.Units[units[0].ID] = UnitState{
		Unit:     units[0],
		Status:   UnitCompleted,
		Findings: []Finding{testFinding(units[0])},
	}
	require.NoError(t, store.Save(context.Background(), state))

	loaded, err := store.Load(context.Background(), "run-store")
	require.NoError(t, err)
	require.Len(t, loaded.Units[units[0].ID].Findings, 1)
	loaded.Units[units[0].ID].Findings[0].ID = "mutated"
	loadedAgain, err := store.Load(context.Background(), "run-store")
	require.NoError(t, err)
	assert.Equal(t, "CVE-a", loadedAgain.Units[units[0].ID].Findings[0].ID)
}

func TestFileStoreRejectsCorruptCheckpoint(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "run-corrupt.json"), []byte("{not-json"), 0o600))

	_, err = store.Load(context.Background(), "run-corrupt")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
}

func TestInvalidRunID(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	require.NoError(t, err)
	for _, runID := range []string{"", "../escape", "a/b", ".hidden", string(make([]byte, 129))} {
		_, err := store.RunPath(runID)
		require.Error(t, err, "run ID %q should be rejected", runID)
	}
}

func TestMemoryStoreDeepCopy(t *testing.T) {
	store := NewMemoryStore()
	units := testUnits(1)
	state := NewState("run-memory", "fp", units, time.Now())
	require.NoError(t, store.Save(context.Background(), state))
	loaded, err := store.Load(context.Background(), "run-memory")
	require.NoError(t, err)
	loaded.Units[units[0].ID] = UnitState{Unit: units[0], Status: UnitCompleted}

	loadedAgain, err := store.Load(context.Background(), "run-memory")
	require.NoError(t, err)
	assert.Equal(t, UnitPending, loadedAgain.Units[units[0].ID].Status)
}
