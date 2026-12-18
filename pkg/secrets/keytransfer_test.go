package secrets_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/guionardo/gs-secrets/pkg/secrets"
)

func newTransferTestVault(t *testing.T) (vaultFile, keyFile string, key []byte) {
	t.Helper()
	dir := t.TempDir()
	vaultFile = filepath.Join(dir, ".store")
	keyFile = filepath.Join(dir, ".gs-secrets.key")
	s, err := secrets.New(vaultFile)
	require.NoError(t, err)
	require.NoError(t, s.Set("k", "v", 0))
	key, err = os.ReadFile(keyFile) // #nosec G304 -- test temp key file
	require.NoError(t, err)
	require.Len(t, key, 32)
	return vaultFile, keyFile, key
}

func TestExportKeyWritesRawKeyAndRefusesOverwrite(t *testing.T) {
	vaultFile, keyFile, key := newTransferTestVault(t)
	provider := secrets.NewFileKeyProvider(keyFile)
	exportPath := filepath.Join(t.TempDir(), "nested", "recovery.key")

	require.NoError(t, secrets.ExportKey(provider, vaultFile, exportPath))

	exported, err := os.ReadFile(exportPath) // #nosec G304 -- test temp export file
	require.NoError(t, err)
	assert.Equal(t, key, exported)

	info, err := os.Stat(exportPath)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Zero(t, info.Mode().Perm()&0o077, "exported key file must not be group/world accessible")
	}

	err = secrets.ExportKey(provider, vaultFile, exportPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to overwrite existing key file")
	assert.NotContains(t, err.Error(), string(key))

	unchanged, err := os.ReadFile(exportPath) // #nosec G304 -- test temp export file
	require.NoError(t, err)
	assert.Equal(t, key, unchanged)
}

func TestExportKeyFailsWhenProviderKeyMissing(t *testing.T) {
	vaultFile, _, _ := newTransferTestVault(t)
	emptyProvider := secrets.NewFileKeyProvider(filepath.Join(t.TempDir(), "missing.key"))
	exportPath := filepath.Join(t.TempDir(), "recovery.key")

	err := secrets.ExportKey(emptyProvider, vaultFile, exportPath)
	require.ErrorIs(t, err, secrets.ErrMasterKeyMissing)
	_, statErr := os.Stat(exportPath)
	assert.True(t, os.IsNotExist(statErr), "failed export must not create a key file")
}

func TestExportKeyRejectsKeyThatDoesNotDecryptVault(t *testing.T) {
	vaultFile, _, _ := newTransferTestVault(t)
	_, otherKeyFile, _ := newTransferTestVault(t)
	exportPath := filepath.Join(t.TempDir(), "recovery.key")

	err := secrets.ExportKey(secrets.NewFileKeyProvider(otherKeyFile), vaultFile, exportPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not decrypt vault")
	_, statErr := os.Stat(exportPath)
	assert.True(t, os.IsNotExist(statErr), "failed verification must not create a key file")
}

func TestImportKeyRecoversVault(t *testing.T) {
	vaultFile, keyFile, key := newTransferTestVault(t)
	provider := secrets.NewFileKeyProvider(keyFile)
	backupPath := filepath.Join(t.TempDir(), "recovery.key")
	require.NoError(t, secrets.ExportKey(provider, vaultFile, backupPath))

	require.NoError(t, os.Remove(keyFile))
	_, err := secrets.New(vaultFile)
	require.ErrorIs(t, err, secrets.ErrMasterKeyMissing)

	_, err = provider.Load()
	require.ErrorIs(t, err, secrets.ErrMasterKeyMissing)
	require.NoError(t, secrets.ImportKey(provider, vaultFile, backupPath))

	restored, err := os.ReadFile(keyFile) // #nosec G304 -- test temp key file
	require.NoError(t, err)
	assert.Equal(t, key, restored)

	s, err := secrets.New(vaultFile)
	require.NoError(t, err)
	value, ok := s.Get("k")
	assert.True(t, ok)
	assert.Equal(t, "v", value)

	err = secrets.ImportKey(provider, vaultFile, backupPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to overwrite")
}

func TestImportKeyRejectsWrongOrMalformedKey(t *testing.T) {
	vaultFile, _, _ := newTransferTestVault(t)
	_, _, otherKey := newTransferTestVault(t)
	targetKeyFile := filepath.Join(t.TempDir(), "target.key")
	target := secrets.NewFileKeyProvider(targetKeyFile)

	otherBackup := filepath.Join(t.TempDir(), "other.key")
	require.NoError(t, os.WriteFile(otherBackup, otherKey, 0o600))
	err := secrets.ImportKey(target, vaultFile, otherBackup)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not decrypt vault")
	assert.NotContains(t, err.Error(), string(otherKey))
	_, err = target.Load()
	assert.ErrorIs(t, err, secrets.ErrMasterKeyMissing, "wrong key must not be stored")

	malformed := filepath.Join(t.TempDir(), "short.key")
	require.NoError(t, os.WriteFile(malformed, []byte("too-short"), 0o600))
	err = secrets.ImportKey(target, vaultFile, malformed)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expected 32 bytes")
	assert.NotContains(t, err.Error(), "too-short")
	_, err = target.Load()
	assert.ErrorIs(t, err, secrets.ErrMasterKeyMissing)
}

func TestImportKeyPreProvisionsMissingVault(t *testing.T) {
	_, _, key := newTransferTestVault(t)
	keyPath := filepath.Join(t.TempDir(), "preprovision.key")
	require.NoError(t, os.WriteFile(keyPath, key, 0o600))

	targetKeyFile := filepath.Join(t.TempDir(), "target.key")
	target := secrets.NewFileKeyProvider(targetKeyFile)
	vaultFile := filepath.Join(t.TempDir(), ".store")
	require.NoError(t, secrets.ImportKey(target, vaultFile, keyPath))

	loaded, err := target.Load()
	require.NoError(t, err)
	assert.Equal(t, key, loaded)

	s, err := secrets.New(vaultFile, secrets.WithKeyProvider(target))
	require.NoError(t, err)
	require.NoError(t, s.Set("pre", "provisioned", 0))
	value, ok := s.Get("pre")
	assert.True(t, ok)
	assert.Equal(t, "provisioned", value)
}
