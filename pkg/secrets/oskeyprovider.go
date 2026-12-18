package secrets

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ironpark/keychain"
)

// OSKeyProviderOption configures NewOSKeyProvider.
type OSKeyProviderOption func(*osKeyProviderConfig)

type osKeyProviderConfig struct {
	timeout time.Duration
}

// WithOSKeyTimeout sets the per-operation timeout for OS credential-store
// calls, including the startup availability probe. The timeout must be
// positive; omitting this option keeps the keychain library default (20s).
func WithOSKeyTimeout(timeout time.Duration) OSKeyProviderOption {
	return func(c *osKeyProviderConfig) {
		c.timeout = timeout
	}
}

// openOSKeychain is a package variable so tests can observe the configured
// timeout without touching the real OS credential store.
var openOSKeychain = func(ctx context.Context, timeout time.Duration) (keychain.Store, error) {
	return keychain.System(ctx, keychain.WithTimeout(timeout))
}

// OSKeyProvider is a KeyProvider backed by the operating system's credential
// store: macOS Keychain, Windows Credential Manager, or the freedesktop
// Secret Service on Linux/BSD. It stores the 32-byte master key as a raw
// keychain secret under a caller-chosen (service, account) pair.
//
// The provider never falls back to a key file. NewOSKeyProvider fails when no
// OS credential store is reachable. During rotation, the previous key is kept
// under the account "<account>.bak" until the re-encryption succeeds.
type OSKeyProvider struct {
	store   keychain.Store
	service string
	account string
}

// NewOSKeyProvider returns a KeyProvider backed by the host OS credential
// store for service and account. It probes the store and returns an error
// when none is available; it never falls back to a file provider. Options
// configure the keychain operation timeout (see WithOSKeyTimeout).
func NewOSKeyProvider(service, account string, opts ...OSKeyProviderOption) (*OSKeyProvider, error) {
	if err := validateOSKeyIdentifiers(service, account); err != nil {
		return nil, err
	}
	cfg := osKeyProviderConfig{timeout: keychain.DefaultTimeout}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.timeout <= 0 {
		return nil, errors.New("OS key provider: timeout must be positive")
	}
	store, err := openOSKeychain(context.Background(), cfg.timeout)
	if err != nil {
		return nil, fmt.Errorf("open OS key provider: %w", err)
	}
	return newOSKeyProvider(store, service, account)
}

// newOSKeyProvider builds a provider over an existing keychain implementation,
// allowing tests to inject an in-memory store.
func newOSKeyProvider(store keychain.Store, service, account string) (*OSKeyProvider, error) {
	if err := validateOSKeyIdentifiers(service, account); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, errors.New("OS key provider: keychain store is nil")
	}
	return &OSKeyProvider{store: store, service: service, account: account}, nil
}

// osKeyBackupSuffix is appended to the account name for rotation backups and
// is rejected as a user-chosen account suffix to avoid overwriting another
// vault's key.
const osKeyBackupSuffix = ".bak"

func validateOSKeyIdentifiers(service, account string) error {
	if service == "" {
		return errors.New("OS key provider: service must not be empty")
	}
	if strings.IndexByte(service, 0) >= 0 || !utf8.ValidString(service) {
		return errors.New("OS key provider: service must be valid UTF-8 without NUL bytes")
	}
	if strings.ContainsRune(service, ':') {
		return errors.New(`OS key provider: service must not contain ':' (Windows maps service and account to "service:account")`)
	}
	if account == "" {
		return errors.New("OS key provider: account must not be empty")
	}
	if strings.IndexByte(account, 0) >= 0 || !utf8.ValidString(account) {
		return errors.New("OS key provider: account must be valid UTF-8 without NUL bytes")
	}
	if strings.ContainsRune(account, ':') {
		return errors.New(`OS key provider: account must not contain ':' (Windows maps service and account to "service:account")`)
	}
	if len(account) >= len(osKeyBackupSuffix) &&
		strings.EqualFold(account[len(account)-len(osKeyBackupSuffix):], osKeyBackupSuffix) {
		return errors.New(`OS key provider: account must not end in ".bak" (reserved for rotation backups)`)
	}
	return nil
}

func (p *OSKeyProvider) backupAccount() string {
	return p.account + osKeyBackupSuffix
}

// Load reads the master key from the OS credential store. A missing entry
// returns ErrMasterKeyMissing; it never creates or stores a key.
func (p *OSKeyProvider) Load() ([]byte, error) {
	value, err := p.store.Get(context.Background(), p.service, p.account)
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) {
			return nil, ErrMasterKeyMissing
		}
		return nil, fmt.Errorf("OS key provider load: %w", err)
	}
	key := []byte(value)
	if len(key) != keySize {
		clear(key)
		return nil, fmt.Errorf("OS key provider %s/%s: expected %d bytes, got %d",
			p.service, p.account, keySize, len(key))
	}
	return key, nil
}

// Store writes key to the OS credential store, replacing any stored key.
func (p *OSKeyProvider) Store(key []byte) error {
	if len(key) != keySize {
		return fmt.Errorf("OS key provider %s/%s: expected %d bytes, got %d",
			p.service, p.account, keySize, len(key))
	}
	if err := p.storeKey(p.account, key); err != nil {
		return fmt.Errorf("OS key provider store: %w", err)
	}
	return nil
}

func (p *OSKeyProvider) storeKey(account string, key []byte) error {
	return p.store.Set(context.Background(), p.service, account, string(key))
}

// Rotate generates and stores a fresh master key, runs apply with it, and
// restores the previous key if apply fails. The previous key is kept under
// "<account>.bak" until the rotation completes. On success the backup is
// removed and the new key is returned.
func (p *OSKeyProvider) Rotate(apply func(newKey []byte) error) ([]byte, error) {
	oldKey, err := p.Load()
	if err != nil {
		return nil, err
	}
	defer clear(oldKey)

	newKey, err := newRandomKey()
	if err != nil {
		return nil, fmt.Errorf("generate new master key: %w", err)
	}
	backupAccount := p.backupAccount()

	if err := p.storeKey(backupAccount, oldKey); err != nil {
		clear(newKey)
		return nil, fmt.Errorf("backup old master key in OS key provider: %w", err)
	}
	if err := p.storeKey(p.account, newKey); err != nil {
		clear(newKey)
		_ = p.deleteKey(backupAccount)
		return nil, fmt.Errorf("write new master key in OS key provider: %w", err)
	}
	if err := apply(newKey); err != nil {
		clear(newKey)
		if restoreErr := p.storeKey(p.account, oldKey); restoreErr != nil {
			return nil, fmt.Errorf("re-encrypt vault: %w; restore old master key: %w (backup kept in account %q)",
				err, restoreErr, backupAccount)
		}
		_ = p.deleteKey(backupAccount)
		return nil, fmt.Errorf("re-encrypt vault: %w", err)
	}
	_ = p.deleteKey(backupAccount)
	return newKey, nil
}

func (p *OSKeyProvider) deleteKey(account string) error {
	err := p.store.Delete(context.Background(), p.service, account)
	if errors.Is(err, keychain.ErrNotFound) {
		return nil
	}
	return err
}

// RestoreBackup restores the previous master key saved during an interrupted
// rotation from "<account>.bak" and removes the backup entry.
func (p *OSKeyProvider) RestoreBackup() error {
	backupAccount := p.backupAccount()
	value, err := p.store.Get(context.Background(), p.service, backupAccount)
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) {
			return fmt.Errorf("OS key provider restore: no backup entry %s/%s", p.service, backupAccount)
		}
		return fmt.Errorf("OS key provider restore: read backup: %w", err)
	}
	backupKey := []byte(value)
	defer clear(backupKey)
	if len(backupKey) != keySize {
		return fmt.Errorf("OS key provider restore: backup %s/%s: expected %d bytes, got %d",
			p.service, backupAccount, keySize, len(backupKey))
	}
	if err := p.storeKey(p.account, backupKey); err != nil {
		return fmt.Errorf("OS key provider restore: write master key: %w", err)
	}
	if err := p.deleteKey(backupAccount); err != nil {
		return fmt.Errorf("OS key provider restore: remove backup: %w", err)
	}
	return nil
}

// recoveryHint augments a decryption failure with recovery guidance when a
// rekey backup entry is still present.
func (p *OSKeyProvider) recoveryHint(err error) error {
	backupAccount := p.backupAccount()
	if _, getErr := p.store.Get(context.Background(), p.service, backupAccount); getErr == nil {
		return fmt.Errorf("%w: an interrupted rekey may have replaced the key; restore the previous key with OSKeyProvider.RestoreBackup (%s/%s)",
			err, p.service, backupAccount)
	}
	return err
}
