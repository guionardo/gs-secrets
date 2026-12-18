package app

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/guionardo/gs-secrets/pkg/secrets"
)

// memoryProvider is an in-memory KeyProvider used to exercise CLI provider
// selection without touching the real OS credential store.
type memoryProvider struct {
	key []byte
}

func (p *memoryProvider) Load() ([]byte, error) {
	if p.key == nil {
		return nil, secrets.ErrMasterKeyMissing
	}
	return append([]byte(nil), p.key...), nil
}

func (p *memoryProvider) Store(key []byte) error {
	p.key = append([]byte(nil), key...)
	return nil
}

func (p *memoryProvider) Rotate(apply func(newKey []byte) error) ([]byte, error) {
	if p.key == nil {
		return nil, secrets.ErrMasterKeyMissing
	}
	oldKey := append([]byte(nil), p.key...)
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		return nil, err
	}
	p.key = newKey
	if err := apply(newKey); err != nil {
		p.key = oldKey
		return nil, err
	}
	return newKey, nil
}

func TestRunWithOSKeyProvider(t *testing.T) {
	dir := t.TempDir()
	provider := &memoryProvider{}
	original := newOSKeyProvider
	t.Cleanup(func() { newOSKeyProvider = original })

	var gotService, gotAccount string
	var gotTimeout time.Duration
	newOSKeyProvider = func(service, account string, timeout time.Duration) (secrets.KeyProvider, error) {
		gotService, gotAccount, gotTimeout = service, account, timeout
		return provider, nil
	}

	common := []string{"--store", filepath.Join(dir, ".store"), "--key-provider", "os", "--key-account", "acct-1", "--key-service", "svc-1"}
	var out, errOut bytes.Buffer
	err := Run(append(append([]string{}, common...), "--set", "k=v"), strings.NewReader(""), &out, &errOut)
	require.NoError(t, err)
	assert.Equal(t, "svc-1", gotService)
	assert.Equal(t, "acct-1", gotAccount)
	assert.Zero(t, gotTimeout, "omitting --key-timeout should use the provider default")
	_, statErr := os.Stat(filepath.Join(dir, ".gs-secrets.key"))
	assert.True(t, os.IsNotExist(statErr), "OS key provider must not create the default key file")

	out.Reset()
	errOut.Reset()
	err = Run(append(append([]string{}, common...), "--get", "k"), strings.NewReader(""), &out, &errOut)
	require.NoError(t, err)
	assert.Equal(t, "v\n", out.String())
}

func TestRunWithOSKeyProviderFailureDoesNotFallBack(t *testing.T) {
	dir := t.TempDir()
	providerErr := errors.New("credential store unavailable")
	original := newOSKeyProvider
	t.Cleanup(func() { newOSKeyProvider = original })
	newOSKeyProvider = func(string, string, time.Duration) (secrets.KeyProvider, error) {
		return nil, providerErr
	}

	var out, errOut bytes.Buffer
	args := []string{"--store", filepath.Join(dir, ".store"), "--set", "k=v", "--key-provider", "os", "--key-account", "acct"}
	err := Run(args, strings.NewReader(""), &out, &errOut)
	require.ErrorIs(t, err, providerErr)

	_, statErr := os.Stat(filepath.Join(dir, ".store"))
	assert.True(t, os.IsNotExist(statErr), "failed provider must not create a vault")
	_, statErr = os.Stat(filepath.Join(dir, ".gs-secrets.key"))
	assert.True(t, os.IsNotExist(statErr), "failed provider must not fall back to a key file")
}

func TestRunWithOSKeyProviderTimeout(t *testing.T) {
	dir := t.TempDir()
	provider := &memoryProvider{}
	original := newOSKeyProvider
	t.Cleanup(func() { newOSKeyProvider = original })

	var gotTimeout time.Duration
	newOSKeyProvider = func(service, account string, timeout time.Duration) (secrets.KeyProvider, error) {
		gotTimeout = timeout
		return provider, nil
	}

	var out, errOut bytes.Buffer
	args := []string{
		"--store", filepath.Join(dir, ".store"),
		"--set", "k=v",
		"--key-provider", "os",
		"--key-account", "acct",
		"--key-timeout", "3s",
	}
	require.NoError(t, Run(args, strings.NewReader(""), &out, &errOut))
	assert.Equal(t, 3*time.Second, gotTimeout)
}
