package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/guionardo/gs-secrets/pkg/secrets"
)

func TestRunExportImportKeyWithOSProvider(t *testing.T) {
	dir := t.TempDir()
	original := newOSKeyProvider
	t.Cleanup(func() { newOSKeyProvider = original })

	first := &memoryProvider{}
	newOSKeyProvider = func(service, account string, timeout time.Duration) (secrets.KeyProvider, error) {
		return first, nil
	}
	common := []string{
		"--store", filepath.Join(dir, ".store"),
		"--key-provider", "os",
		"--key-account", "acct-1",
		"--key-service", "svc-1",
	}
	run := func(args ...string) (string, string, error) {
		t.Helper()
		var out, errOut bytes.Buffer
		err := Run(append(append([]string{}, common...), args...), strings.NewReader(""), &out, &errOut)
		return out.String(), errOut.String(), err
	}

	_, _, err := run("--set", "k=v")
	require.NoError(t, err)
	require.Len(t, first.key, 32)
	originalKey := append([]byte(nil), first.key...)

	backup := filepath.Join(dir, "recovery.key")
	stdout, stderr, err := run("--export-key", backup)
	require.NoError(t, err)
	assert.Empty(t, stdout)
	assert.Empty(t, stderr)
	exported, err := os.ReadFile(backup) // #nosec G304 -- test temp backup file
	require.NoError(t, err)
	assert.Equal(t, originalKey, exported)

	// A fresh provider can import the recovery key and open the same vault.
	second := &memoryProvider{}
	newOSKeyProvider = func(service, account string, timeout time.Duration) (secrets.KeyProvider, error) {
		return second, nil
	}
	stdout, stderr, err = run("--import-key", backup)
	require.NoError(t, err)
	assert.Empty(t, stdout)
	assert.Empty(t, stderr)
	assert.Equal(t, originalKey, second.key)

	stdout, _, err = run("--get", "k")
	require.NoError(t, err)
	assert.Equal(t, "v\n", stdout)
}
