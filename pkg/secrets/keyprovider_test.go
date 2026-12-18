package secrets_test

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/guionardo/gs-secrets/pkg/secrets"
)

// memoryKeyProvider is an in-memory KeyProvider used to verify provider
// selection and rotation behavior.
type memoryKeyProvider struct {
	key       []byte
	rotateKey []byte // optional override for the key generated during Rotate
	loadErr   error
	storeErr  error
	rotateErr error
	loads     int
	stores    int
	rotates   int
}

func (p *memoryKeyProvider) Load() ([]byte, error) {
	p.loads++
	if p.loadErr != nil {
		return nil, p.loadErr
	}
	if p.key == nil {
		return nil, secrets.ErrMasterKeyMissing
	}
	return append([]byte(nil), p.key...), nil
}

func (p *memoryKeyProvider) Store(key []byte) error {
	p.stores++
	if p.storeErr != nil {
		return p.storeErr
	}
	p.key = append([]byte(nil), key...)
	return nil
}

func (p *memoryKeyProvider) Rotate(apply func(newKey []byte) error) ([]byte, error) {
	p.rotates++
	if p.rotateErr != nil {
		return nil, p.rotateErr
	}
	if p.key == nil {
		return nil, secrets.ErrMasterKeyMissing
	}
	oldKey := append([]byte(nil), p.key...)
	newKey := p.rotateKey
	if newKey == nil {
		newKey = make([]byte, 32)
		if _, err := rand.Read(newKey); err != nil {
			return nil, err
		}
	}
	p.key = append([]byte(nil), newKey...)
	if err := apply(newKey); err != nil {
		p.key = oldKey
		return nil, err
	}
	return newKey, nil
}

func TestWithKeyProviderIsSelected(t *testing.T) {
	dir := t.TempDir()
	vaultFile := filepath.Join(dir, ".store")
	p := &memoryKeyProvider{}

	s, err := secrets.New(vaultFile, secrets.WithKeyProvider(p))
	require.NoError(t, err)
	assert.Equal(t, 1, p.stores, "new vault should store one generated key")
	require.Len(t, p.key, 32)

	_, err = os.Stat(filepath.Join(dir, ".gs-secrets.key"))
	assert.True(t, os.IsNotExist(err), "custom provider must not create the default key file")

	require.NoError(t, s.Set("k", "v", 0))
	value, ok := s.Get("k")
	assert.True(t, ok)
	assert.Equal(t, "v", value)

	// Reopening with the same provider loads the stored key instead of
	// generating a new one.
	s2, err := secrets.New(vaultFile, secrets.WithKeyProvider(p))
	require.NoError(t, err)
	assert.Equal(t, 1, p.stores)
	value, ok = s2.Get("k")
	assert.True(t, ok)
	assert.Equal(t, "v", value)
}

func TestKeyProviderExistingVaultMissingKeyDoesNotGenerate(t *testing.T) {
	dir := t.TempDir()
	vaultFile := filepath.Join(dir, ".store")
	first := &memoryKeyProvider{}
	s, err := secrets.New(vaultFile, secrets.WithKeyProvider(first))
	require.NoError(t, err)
	require.NoError(t, s.Set("k", "v", 0))

	empty := &memoryKeyProvider{}
	_, err = secrets.New(vaultFile, secrets.WithKeyProvider(empty))
	assert.ErrorIs(t, err, secrets.ErrMasterKeyMissing)
	assert.Zero(t, empty.stores, "must not generate a key for an existing vault")
}

func TestKeyProviderLoadFailureIsExplicit(t *testing.T) {
	p := &memoryKeyProvider{loadErr: errors.New("keychain locked")}
	_, err := secrets.New(filepath.Join(t.TempDir(), ".store"), secrets.WithKeyProvider(p))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keychain locked")
	assert.Zero(t, p.stores)
}

func TestKeyProviderStoreFailureIsExplicit(t *testing.T) {
	p := &memoryKeyProvider{storeErr: errors.New("keychain unavailable")}
	_, err := secrets.New(filepath.Join(t.TempDir(), ".store"), secrets.WithKeyProvider(p))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keychain unavailable")
	assert.Equal(t, 1, p.stores)
}

func TestKeyProviderRejectsWrongKeyLength(t *testing.T) {
	p := &memoryKeyProvider{key: []byte("too short")}
	_, err := secrets.New(filepath.Join(t.TempDir(), ".store"), secrets.WithKeyProvider(p))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expected 32 bytes")
	assert.Zero(t, p.stores)
}

func TestWithNilKeyProviderFailsExplicitly(t *testing.T) {
	_, err := secrets.New(filepath.Join(t.TempDir(), ".store"), secrets.WithKeyProvider(nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key provider is nil")
}

func TestKeyProviderRotation(t *testing.T) {
	p := &memoryKeyProvider{}
	s, err := secrets.New(filepath.Join(t.TempDir(), ".store"), secrets.WithKeyProvider(p))
	require.NoError(t, err)
	require.NoError(t, s.Set("k", "v", 0))
	oldKey := append([]byte(nil), p.key...)

	require.NoError(t, s.Rekey())
	assert.Equal(t, 1, p.rotates)
	assert.NotEqual(t, oldKey, p.key)

	value, ok := s.Get("k")
	assert.True(t, ok)
	assert.Equal(t, "v", value)
}

func TestKeyProviderRekeyFailureKeepsOldKey(t *testing.T) {
	p := &memoryKeyProvider{}
	s, err := secrets.New(filepath.Join(t.TempDir(), ".store"), secrets.WithKeyProvider(p))
	require.NoError(t, err)
	require.NoError(t, s.Set("k", "v", 0))
	oldKey := append([]byte(nil), p.key...)

	p.rotateErr = errors.New("backend unavailable")
	err = s.Rekey()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "backend unavailable")
	assert.Equal(t, oldKey, p.key)

	value, ok := s.Get("k")
	assert.True(t, ok)
	assert.Equal(t, "v", value)
}

func TestKeyProviderRekeyApplyFailureRestoresOldKey(t *testing.T) {
	dir := t.TempDir()
	p := &memoryKeyProvider{}
	s, err := secrets.New(filepath.Join(dir, ".store"), secrets.WithKeyProvider(p))
	require.NoError(t, err)
	require.NoError(t, s.Set("k", "v", 0))
	oldKey := append([]byte(nil), p.key...)

	// A 17-byte key is rejected by AES, making the vault re-encryption fail
	// inside Rotate's apply callback.
	p.rotateKey = make([]byte, 17)
	err = s.Rekey()
	require.Error(t, err)
	assert.Equal(t, oldKey, p.key, "provider must restore the previous key")

	value, ok := s.Get("k")
	assert.True(t, ok)
	assert.Equal(t, "v", value)
}

func TestKeyProviderKeyRemovedWhileOpen(t *testing.T) {
	p := &memoryKeyProvider{}
	s, err := secrets.New(filepath.Join(t.TempDir(), ".store"), secrets.WithKeyProvider(p))
	require.NoError(t, err)
	require.NoError(t, s.Set("k", "v", 0))

	p.key = nil
	_, _, err = s.GetE("k")
	assert.ErrorIs(t, err, secrets.ErrMasterKeyMissing)
}
