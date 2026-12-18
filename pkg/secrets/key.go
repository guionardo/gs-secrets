package secrets

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// keySize is the AES-256 master key length in bytes.
const keySize = 32

// KeyProvider persists and protects the 32-byte AES-256 master key used to
// encrypt a vault. The default provider stores the key in a file (see
// WithKeyFile); WithKeyProvider selects a different backend.
//
// Implementations must never log key material or include it in errors, must
// persist keys atomically, and must leave the previous key usable when a
// rotation does not complete.
type KeyProvider interface {
	// Load returns the stored master key, or ErrMasterKeyMissing when no key
	// is stored. It must never generate or store a key.
	Load() ([]byte, error)
	// Store atomically persists key, replacing any previously stored key.
	Store(key []byte) error
	// Rotate generates a fresh master key, persists it, and calls apply with
	// it. If apply fails, Rotate restores the previous key and returns the
	// error; otherwise it finalizes the rotation and returns the new key.
	Rotate(apply func(newKey []byte) error) ([]byte, error)
}

// fileKeyProvider is the built-in KeyProvider: a 32-byte key file with
// enforced private permissions and a .bak backup during rotation.
type fileKeyProvider struct {
	path string
}

func newFileKeyProvider(path string) *fileKeyProvider {
	return &fileKeyProvider{path: path}
}

// NewFileKeyProvider returns the built-in file-backed KeyProvider storing the
// raw 32-byte master key at path with owner-only permissions. It is the
// provider used by default and can be passed to ExportKey, ImportKey, or
// WithKeyProvider.
func NewFileKeyProvider(path string) KeyProvider {
	return newFileKeyProvider(path)
}

// Load reads the key from the key file and hardens its permissions. A missing
// key file returns ErrMasterKeyMissing; it never generates a new key.
func (p *fileKeyProvider) Load() ([]byte, error) {
	content, err := os.ReadFile(p.path) // #nosec G304 -- path comes from --keyfile flag or the default config dir
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrMasterKeyMissing
		}
		return nil, fmt.Errorf("read key file: %w", err)
	}
	if len(content) != keySize {
		return nil, fmt.Errorf("key file %s: expected %d bytes, got %d", p.path, keySize, len(content))
	}
	if err := hardenFile(p.path); err != nil {
		return nil, err
	}
	return content, nil
}

// Store writes key atomically to the key file, creating and hardening its
// directory if needed, then hardens the file itself.
func (p *fileKeyProvider) Store(key []byte) error {
	if len(key) != keySize {
		return fmt.Errorf("key file %s: expected %d bytes, got %d", p.path, keySize, len(key))
	}
	if err := ensureDir(filepath.Dir(p.path)); err != nil {
		return err
	}
	if err := writeFileAtomic(p.path, key); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	return hardenFile(p.path)
}

// Rotate keeps the previous key as <key file>.bak until apply succeeds, so an
// interrupted rotation can be recovered by restoring the backup. On apply
// failure the old key is restored automatically.
func (p *fileKeyProvider) Rotate(apply func(newKey []byte) error) ([]byte, error) {
	oldKey, err := p.Load()
	if err != nil {
		return nil, err
	}
	defer clear(oldKey)
	newKey, err := newRandomKey()
	if err != nil {
		return nil, fmt.Errorf("generate new master key: %w", err)
	}
	// Stage 1: persist the backup of the old key, then replace the key file.
	if err := writeFileAtomic(p.path+".bak", oldKey); err != nil {
		return nil, fmt.Errorf("backup old master key: %w", err)
	}
	if err := hardenFile(p.path + ".bak"); err != nil {
		return nil, fmt.Errorf("harden key backup: %w", err)
	}
	if err := writeFileAtomic(p.path, newKey); err != nil {
		return nil, fmt.Errorf("write new master key: %w", err)
	}
	// Stage 2: run the vault re-encryption. On failure, restore the old key
	// so the old vault stays readable.
	if err := apply(newKey); err != nil {
		_ = writeFileAtomic(p.path, oldKey)
		return nil, fmt.Errorf("re-encrypt vault: %w", err)
	}
	// Stage 3: rotation is complete; drop the backup.
	_ = os.Remove(p.path + ".bak")
	return newKey, nil
}

// recoveryHint augments a decryption failure with a recovery pointer when a
// rekey backup exists, since an interrupted rekey is the usual cause.
func (p *fileKeyProvider) recoveryHint(err error) error {
	if _, statErr := os.Stat(p.path + ".bak"); statErr == nil {
		return fmt.Errorf("%w: an interrupted rekey may have replaced the key; restore the backup with: mv %s %s",
			err, p.path+".bak", p.path)
	}
	return err
}

// newRandomKey generates a fresh 32-byte master key from crypto/rand.
//
// Key bytes are zeroed when they are replaced (see Rekey) rather than when
// they become unreachable: runtime.AddCleanup cannot reference the
// allocation being cleaned up — "if ptr is reachable from cleanup or arg,
// ptr will never be collected" — so a garbage-collection-based wipe is
// impossible, and wiping dead memory via a raw address could corrupt a
// different allocation that reused the block.
func newRandomKey() ([]byte, error) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}
