package secrets

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ironpark/keychain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hookKeychainStore wraps keychain.Memory with optional failure hooks so tests
// can exercise OS key provider error and rollback paths without touching the
// real credential store.
type hookKeychainStore struct {
	mem        *keychain.Memory
	getHook    func(service, account string) error
	setHook    func(service, account string) error
	deleteHook func(service, account string) error
}

func newHookKeychainStore() *hookKeychainStore {
	return &hookKeychainStore{mem: keychain.NewMemory()}
}

func (s *hookKeychainStore) Name() string { return s.mem.Name() }

func (s *hookKeychainStore) Get(ctx context.Context, service, account string) (string, error) {
	if s.getHook != nil {
		if err := s.getHook(service, account); err != nil {
			return "", err
		}
	}
	return s.mem.Get(ctx, service, account)
}

func (s *hookKeychainStore) Set(ctx context.Context, service, account, value string) error {
	if s.setHook != nil {
		if err := s.setHook(service, account); err != nil {
			return err
		}
	}
	return s.mem.Set(ctx, service, account, value)
}

func (s *hookKeychainStore) Delete(ctx context.Context, service, account string) error {
	if s.deleteHook != nil {
		if err := s.deleteHook(service, account); err != nil {
			return err
		}
	}
	return s.mem.Delete(ctx, service, account)
}

func testKey(seed byte) []byte {
	return bytes.Repeat([]byte{seed}, 32)
}

func newTestOSKeyProvider(t *testing.T) (*OSKeyProvider, *hookKeychainStore) {
	t.Helper()
	store := newHookKeychainStore()
	p, err := newOSKeyProvider(store, "gs-secrets-test", "vault")
	require.NoError(t, err)
	return p, store
}

func TestNewOSKeyProviderRejectsInvalidIdentifiers(t *testing.T) {
	tests := []struct {
		name    string
		service string
		account string
		want    string
	}{
		{"empty service", "", "vault", "service"},
		{"empty account", "gs-secrets-test", "", "account"},
		{"nul service", "gs\x00secrets", "vault", "service"},
		{"nul account", "gs-secrets-test", "vault\x00", "account"},
		{"invalid utf8 service", "gs\xffsecrets", "vault", "service"},
		{"invalid utf8 account", "gs-secrets-test", "vault\xff", "account"},
		{"colon service", "gs:secrets", "vault", "':'"},
		{"colon account", "gs-secrets-test", "vault:one", "':'"},
		{"reserved backup account", "gs-secrets-test", "vault.bak", ".bak"},
		{"reserved backup account uppercase", "gs-secrets-test", "vault.BAK", ".bak"},
		{"reserved backup account alone", "gs-secrets-test", ".bak", ".bak"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewOSKeyProvider(tc.service, tc.account)
			require.Error(t, err)
			assert.Nil(t, p)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestNewOSKeyProviderWithNilStoreFails(t *testing.T) {
	p, err := newOSKeyProvider(nil, "gs-secrets-test", "vault")
	require.Error(t, err)
	assert.Nil(t, p)
}

func TestNewOSKeyProviderUnavailableIsExplicit(t *testing.T) {
	// Under go test the keychain library refuses to touch the real OS store;
	// the constructor must surface that instead of falling back to a file.
	p, err := NewOSKeyProvider("gs-secrets-test", "vault")
	require.Error(t, err)
	assert.Nil(t, p)
	assert.ErrorIs(t, err, keychain.ErrUnavailable)
}

func TestNewOSKeyProviderTimeout(t *testing.T) {
	original := openOSKeychain
	t.Cleanup(func() { openOSKeychain = original })
	var got time.Duration
	openOSKeychain = func(_ context.Context, timeout time.Duration) (keychain.Store, error) {
		got = timeout
		return keychain.NewMemory(), nil
	}

	_, err := NewOSKeyProvider("gs-secrets-test", "vault")
	require.NoError(t, err)
	assert.Equal(t, keychain.DefaultTimeout, got, "omitting the option should keep the library default")

	_, err = NewOSKeyProvider("gs-secrets-test", "vault", WithOSKeyTimeout(1500*time.Millisecond))
	require.NoError(t, err)
	assert.Equal(t, 1500*time.Millisecond, got)
}

func TestNewOSKeyProviderRejectsNonPositiveTimeout(t *testing.T) {
	original := openOSKeychain
	t.Cleanup(func() { openOSKeychain = original })
	opened := false
	openOSKeychain = func(context.Context, time.Duration) (keychain.Store, error) {
		opened = true
		return keychain.NewMemory(), nil
	}

	for _, timeout := range []time.Duration{0, -time.Second} {
		p, err := NewOSKeyProvider("gs-secrets-test", "vault", WithOSKeyTimeout(timeout))
		require.Error(t, err)
		assert.Nil(t, p)
		assert.Contains(t, err.Error(), "timeout")
		assert.False(t, opened, "invalid timeout must not open the keychain")
	}
}

func TestOSKeyProviderMissingKeyDoesNotCreate(t *testing.T) {
	p, store := newTestOSKeyProvider(t)

	_, err := p.Load()
	assert.ErrorIs(t, err, ErrMasterKeyMissing)
	assert.Empty(t, store.mem.Entries())
}

func TestOSKeyProviderStoreAndLoad(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	key := testKey(0xAB)

	require.NoError(t, p.Store(key))
	loaded, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, key, loaded)
	assert.Equal(t, []keychain.Entry{{Service: "gs-secrets-test", Account: "vault"}}, store.mem.Entries())
}

func TestOSKeyProviderStoreReplacesExistingKey(t *testing.T) {
	p, _ := newTestOSKeyProvider(t)
	oldKey := testKey(0x11)
	require.NoError(t, p.Store(oldKey))
	newKey := testKey(0x22)

	require.NoError(t, p.Store(newKey))
	loaded, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, newKey, loaded)
}

func TestOSKeyProviderStoreRejectsWrongKeyLength(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	original := testKey(0x11)
	require.NoError(t, p.Store(original))

	for _, length := range []int{0, 31, 33} {
		err := p.Store(bytes.Repeat([]byte{0x22}, length))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "expected 32 bytes")
	}
	loaded, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, original, loaded)
	assert.Len(t, store.mem.Entries(), 1)
}

func TestOSKeyProviderLoadRejectsWrongKeyLength(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	err := store.mem.Set(context.Background(), "gs-secrets-test", "vault", string(testKey(0x33)[:31]))
	require.NoError(t, err)

	_, err = p.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expected 32 bytes")
	_, err = p.Load()
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrMasterKeyMissing)
}

func TestOSKeyProviderErrorsAreExplicit(t *testing.T) {
	lockedErr := errors.New("keychain locked")
	deniedErr := errors.New("keychain denied")
	secretKey := bytes.Repeat([]byte("S"), 32)

	t.Run("load failure", func(t *testing.T) {
		p, store := newTestOSKeyProvider(t)
		store.getHook = func(string, string) error { return lockedErr }

		_, err := p.Load()
		require.Error(t, err)
		assert.ErrorIs(t, err, lockedErr)
		assert.NotErrorIs(t, err, ErrMasterKeyMissing)
	})

	t.Run("store failure", func(t *testing.T) {
		p, store := newTestOSKeyProvider(t)
		store.setHook = func(string, string) error { return deniedErr }

		err := p.Store(secretKey)
		require.Error(t, err)
		assert.ErrorIs(t, err, deniedErr)
		assert.NotContains(t, err.Error(), string(secretKey))
	})
}

func TestOSKeyProviderWithStore(t *testing.T) {
	dir := t.TempDir()
	vaultFile := filepath.Join(dir, ".store")
	mem := keychain.NewMemory()
	p, err := newOSKeyProvider(mem, "gs-secrets-test", "vault")
	require.NoError(t, err)

	s, err := New(vaultFile, WithKeyProvider(p))
	require.NoError(t, err)
	require.NoError(t, s.Set("k", "v", 0))
	require.Len(t, mem.Entries(), 1)

	_, err = os.Stat(filepath.Join(dir, ".gs-secrets.key"))
	assert.True(t, os.IsNotExist(err), "OS key provider must not create the default key file")

	reopened, err := New(vaultFile, WithKeyProvider(p))
	require.NoError(t, err)
	value, ok := reopened.Get("k")
	assert.True(t, ok)
	assert.Equal(t, "v", value)

	// A different keychain account must not get a newly generated key for an
	// existing vault.
	otherMem := keychain.NewMemory()
	other, err := newOSKeyProvider(otherMem, "gs-secrets-test", "other-vault")
	require.NoError(t, err)
	_, err = New(vaultFile, WithKeyProvider(other))
	assert.ErrorIs(t, err, ErrMasterKeyMissing)
	assert.Empty(t, otherMem.Entries())
	assert.Len(t, mem.Entries(), 1)
}

func TestOSKeyProviderRotate(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	oldKey := testKey(0x11)
	require.NoError(t, p.Store(oldKey))

	applied := false
	newKey, err := p.Rotate(func(key []byte) error {
		applied = true
		assert.Len(t, key, 32)
		assert.NotEqual(t, oldKey, key)
		return nil
	})
	require.NoError(t, err)
	assert.True(t, applied)
	assert.Len(t, newKey, 32)
	assert.NotEqual(t, oldKey, newKey)

	loaded, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, newKey, loaded)
	assert.Equal(t, []keychain.Entry{{Service: "gs-secrets-test", Account: "vault"}}, store.mem.Entries(),
		"rotation backup should be removed after success")
}

func TestOSKeyProviderRotateMissingKeyDoesNotCreate(t *testing.T) {
	p, store := newTestOSKeyProvider(t)

	newKey, err := p.Rotate(func([]byte) error {
		t.Fatal("apply must not run without a stored key")
		return nil
	})
	assert.Nil(t, newKey)
	assert.ErrorIs(t, err, ErrMasterKeyMissing)
	assert.Empty(t, store.mem.Entries())
}

func TestOSKeyProviderRotateBackupFailureKeepsOldKey(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	oldKey := testKey(0x11)
	require.NoError(t, p.Store(oldKey))
	backupErr := errors.New("keychain locked")
	store.setHook = func(_ string, account string) error {
		if account == "vault.bak" {
			return backupErr
		}
		return nil
	}

	newKey, err := p.Rotate(func([]byte) error {
		t.Fatal("apply must not run when the backup cannot be stored")
		return nil
	})
	assert.Nil(t, newKey)
	assert.ErrorIs(t, err, backupErr)

	loaded, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, oldKey, loaded)
	assert.Equal(t, []keychain.Entry{{Service: "gs-secrets-test", Account: "vault"}}, store.mem.Entries())
}

func TestOSKeyProviderRotatePrimaryWriteFailureKeepsOldKey(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	oldKey := testKey(0x11)
	require.NoError(t, p.Store(oldKey))
	writeErr := errors.New("keychain denied")
	store.setHook = func(_ string, account string) error {
		if account == "vault" {
			return writeErr
		}
		return nil
	}

	newKey, err := p.Rotate(func([]byte) error {
		t.Fatal("apply must not run when the new key cannot be stored")
		return nil
	})
	assert.Nil(t, newKey)
	assert.ErrorIs(t, err, writeErr)

	store.setHook = nil
	loaded, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, oldKey, loaded)
	assert.Equal(t, []keychain.Entry{{Service: "gs-secrets-test", Account: "vault"}}, store.mem.Entries(),
		"failed rotation should clean up its backup")
}

func TestOSKeyProviderRotateApplyFailureRestoresOldKey(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	oldKey := testKey(0x11)
	require.NoError(t, p.Store(oldKey))
	applyErr := errors.New("vault write failed")

	newKey, err := p.Rotate(func([]byte) error { return applyErr })
	assert.Nil(t, newKey)
	assert.ErrorIs(t, err, applyErr)

	loaded, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, oldKey, loaded)
	assert.Equal(t, []keychain.Entry{{Service: "gs-secrets-test", Account: "vault"}}, store.mem.Entries())
}

func TestOSKeyProviderRotateRestoreFailureKeepsBackupForRecovery(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	oldKey := testKey(0x11)
	require.NoError(t, p.Store(oldKey))
	applyErr := errors.New("vault write failed")
	restoreErr := errors.New("keychain locked")
	primaryWrites := 0
	store.setHook = func(_ string, account string) error {
		if account != "vault" {
			return nil
		}
		primaryWrites++
		if primaryWrites == 2 {
			return restoreErr
		}
		return nil
	}

	newKey, err := p.Rotate(func([]byte) error { return applyErr })
	assert.Nil(t, newKey)
	require.Error(t, err)
	assert.ErrorIs(t, err, applyErr)
	assert.ErrorIs(t, err, restoreErr)
	assert.Contains(t, err.Error(), "backup")

	store.setHook = nil
	backup, err := store.mem.Get(context.Background(), "gs-secrets-test", "vault.bak")
	require.NoError(t, err)
	assert.Equal(t, oldKey, []byte(backup))

	require.NoError(t, p.RestoreBackup())
	loaded, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, oldKey, loaded)
	assert.Equal(t, []keychain.Entry{{Service: "gs-secrets-test", Account: "vault"}}, store.mem.Entries())

	// Restoring again has no backup left to use.
	require.Error(t, p.RestoreBackup())
}

func TestOSKeyProviderRecoveryHint(t *testing.T) {
	p, store := newTestOSKeyProvider(t)
	oldKey := testKey(0x11)
	require.NoError(t, p.Store(oldKey))
	vaultFile := filepath.Join(t.TempDir(), ".store")
	s, err := New(vaultFile, WithKeyProvider(p))
	require.NoError(t, err)
	require.NoError(t, s.Set("k", "v", 0))

	// Simulate an interrupted rekey: the primary key is wrong and the backup
	// entry still holds the old key.
	require.NoError(t, p.Store(testKey(0x22)))
	require.NoError(t, store.mem.Set(context.Background(), "gs-secrets-test", "vault.bak", string(oldKey)))

	s2, err := New(vaultFile, WithKeyProvider(p))
	require.NoError(t, err)
	_, _, err = s2.GetE("k")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "RestoreBackup")
	assert.True(t, strings.Contains(err.Error(), "interrupted rekey"))
}
