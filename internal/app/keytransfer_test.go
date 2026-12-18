package app_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/guionardo/gs-secrets/internal/app"
)

func TestCLIExportImportRecoversVault(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	backup := filepath.Join(dir, "recovery.key")
	require.NoError(t, runErr(t, append(newArgs(dir), "--set", "k=v")))

	key, err := os.ReadFile(keyFile) // #nosec G304 -- test temp key file
	require.NoError(t, err)

	stdout, stderr, err := runApp(t, "", append(newArgs(dir), "--export-key", backup, "--verbose")...)
	require.NoError(t, err)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "master key exported: "+backup)
	assert.NotContains(t, stderr, string(key))

	exported, err := os.ReadFile(backup) // #nosec G304 -- test temp backup file
	require.NoError(t, err)
	assert.Equal(t, key, exported)
	info, err := os.Stat(backup)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Zero(t, info.Mode().Perm()&0o077, "exported key file must be private")
	}

	// Losing the key file makes the vault unreadable until the backup is imported.
	require.NoError(t, os.Remove(keyFile))
	err = runErr(t, append(newArgs(dir), "--get", "k"))
	require.Error(t, err)

	stdout, stderr, err = runApp(t, "", append(newArgs(dir), "--import-key", backup)...)
	require.NoError(t, err)
	assert.Empty(t, stdout)
	assert.Empty(t, stderr)

	restored, err := os.ReadFile(keyFile) // #nosec G304 -- test temp key file
	require.NoError(t, err)
	assert.Equal(t, key, restored)

	stdout, _, err = runApp(t, "", append(newArgs(dir), "--get", "k")...)
	require.NoError(t, err)
	assert.Equal(t, "v\n", stdout)

	err = runErr(t, append(newArgs(dir), "--import-key", backup))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to overwrite")

	err = runErr(t, append(newArgs(dir), "--export-key", backup))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to overwrite existing key file")
}

func TestCLIExportUsesDefaultKeyFileLocation(t *testing.T) {
	dir := t.TempDir()
	base := []string{"--store", filepath.Join(dir, ".store")}
	backup := filepath.Join(t.TempDir(), "recovery.key")
	require.NoError(t, runErr(t, append(append([]string{}, base...), "--set", "k=v")))

	require.NoError(t, runErr(t, append(append([]string{}, base...), "--export-key", backup)))

	key, err := os.ReadFile(filepath.Join(dir, ".gs-secrets.key")) // #nosec G304 -- test temp key file
	require.NoError(t, err)
	exported, err := os.ReadFile(backup) // #nosec G304 -- test temp backup file
	require.NoError(t, err)
	assert.Equal(t, key, exported)
}

func TestCLIExportMissingVaultKeyDoesNotCreateKeyFile(t *testing.T) {
	dir := t.TempDir()
	base := []string{"--store", filepath.Join(dir, ".store")}
	backup := filepath.Join(dir, "recovery.key")

	err := runErr(t, append(append([]string{}, base...), "--export-key", backup))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "master key is missing")
	_, statErr := os.Stat(filepath.Join(dir, ".gs-secrets.key"))
	assert.True(t, os.IsNotExist(statErr))
	_, statErr = os.Stat(backup)
	assert.True(t, os.IsNotExist(statErr))
}

func TestCLIKeyTransferMultipleCommandsRejected(t *testing.T) {
	dir := t.TempDir()
	err := runErr(t, []string{
		"--store", filepath.Join(dir, ".store"),
		"--export-key", filepath.Join(dir, "a.key"),
		"--import-key", filepath.Join(dir, "b.key"),
	})
	require.ErrorIs(t, err, app.ErrMultipleCommands)
}
