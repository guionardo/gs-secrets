package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ironpark/keychain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOSKeyProviderIntegration exercises the built-in provider against the
// host's real credential store. It is opt-in because it touches the user's
// keychain and because plain `go test` intentionally cannot access it.
func TestOSKeyProviderIntegration(t *testing.T) {
	if os.Getenv("GS_SECRETS_KEYCHAIN_INTEGRATION") != "1" {
		t.Skip("set GS_SECRETS_KEYCHAIN_INTEGRATION=1 to test the real OS credential store")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := keychain.System(ctx, keychain.WithAllowInTests(), keychain.WithTimeout(10*time.Second))
	require.NoError(t, err, "real OS credential store unavailable")

	suffix := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())
	service := "gs-secrets-ci-test-" + suffix
	account := "vault"
	importedAccount := "vault-imported"
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		_ = store.Delete(cleanupCtx, service, account)
		_ = store.Delete(cleanupCtx, service, account+".bak")
		_ = store.Delete(cleanupCtx, service, importedAccount)
	})

	provider, err := newOSKeyProvider(store, service, account)
	require.NoError(t, err)

	_, err = provider.Load()
	assert.ErrorIs(t, err, ErrMasterKeyMissing)
	_, err = store.Get(context.Background(), service, account)
	assert.ErrorIs(t, err, keychain.ErrNotFound, "Load must not create an entry")

	vaultFile := filepath.Join(t.TempDir(), ".store")
	s, err := New(vaultFile, WithKeyProvider(provider))
	require.NoError(t, err)
	require.NoError(t, s.Set("key", "value", 0))
	_, err = os.Stat(filepath.Join(filepath.Dir(vaultFile), ".gs-secrets.key"))
	assert.True(t, os.IsNotExist(err), "OS key provider must not create a key file")

	value, ok := s.Get("key")
	assert.True(t, ok)
	assert.Equal(t, "value", value)

	originalKey, err := provider.Load()
	require.NoError(t, err)
	require.Len(t, originalKey, keySize)

	require.NoError(t, s.Rekey())
	rotatedKey, err := provider.Load()
	require.NoError(t, err)
	assert.NotEqual(t, originalKey, rotatedKey)
	require.Len(t, rotatedKey, keySize)
	_, err = store.Get(context.Background(), service, account+".bak")
	assert.ErrorIs(t, err, keychain.ErrNotFound, "rotation backup must be removed after success")

	reopened, err := New(vaultFile, WithKeyProvider(provider))
	require.NoError(t, err)
	value, ok = reopened.Get("key")
	assert.True(t, ok)
	assert.Equal(t, "value", value)

	applyErr := errors.New("apply failed")
	newKey, err := provider.Rotate(func([]byte) error { return applyErr })
	assert.Nil(t, newKey)
	assert.ErrorIs(t, err, applyErr)
	afterFailedKey, err := provider.Load()
	require.NoError(t, err)
	assert.Equal(t, rotatedKey, afterFailedKey, "failed rotation must restore the previous key")

	value, ok = reopened.Get("key")
	assert.True(t, ok)
	assert.Equal(t, "value", value)
	_, err = store.Get(context.Background(), service, account+".bak")
	assert.ErrorIs(t, err, keychain.ErrNotFound, "failed rotation must clean up its backup")

	// Export the key and import it into a fresh credential-store entry,
	// simulating migration to another machine or store item.
	exportPath := filepath.Join(t.TempDir(), "recovery.key")
	require.NoError(t, ExportKey(provider, vaultFile, exportPath))
	exported, err := os.ReadFile(exportPath) // #nosec G304 -- test temp export path
	require.NoError(t, err)
	assert.Equal(t, rotatedKey, exported)

	importedProvider, err := newOSKeyProvider(store, service, importedAccount)
	require.NoError(t, err)
	require.NoError(t, ImportKey(importedProvider, vaultFile, exportPath))

	migrated, err := New(vaultFile, WithKeyProvider(importedProvider))
	require.NoError(t, err)
	value, ok = migrated.Get("key")
	assert.True(t, ok)
	assert.Equal(t, "value", value)
}
