// Package secrets implements an encrypted, file-backed secret vault.
//
// The vault is a JSON map of secrets encrypted with AES-256-GCM, prefixed
// with a small format header (see format.go). The encryption key is a
// random 32-byte master key persisted by a KeyProvider: by default a separate
// key file beside the vault, or the OS credential store via
// NewOSKeyProvider. Security relies on the provider and OS permissions: anyone
// who can access the stored key can decrypt the vault. On Unix the key and
// vault files are forced to mode 0600; on Windows a restrictive DACL is
// enforced instead (see perms_*.go).
//
// This is a public library: other projects can import it and manage their
// own vaults. A vault is created with New, which generates the master key
// on first use, and each operation reloads the vault file, so concurrent
// processes see each other's writes.
//
// Example:
//
//	s, err := secrets.New("/path/to/vault/.store")
//	if err != nil {
//		log.Fatal(err)
//	}
//	if err := s.Set("api_key", "secret", 24*time.Hour); err != nil {
//		log.Fatal(err)
//	}
//	value, ok := s.Get("api_key")
//	if !ok {
//		log.Fatal("secret not found or expired")
//	}
//	fmt.Println(value)
//
// The vault file format is versioned ("GSSEC" header) and the master key can
// be rotated with Rekey; see SECURITY.md in the repository root for the
// threat model.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Sentinel errors returned by Store methods.
var (
	// ErrEmptyKey is returned by Set when the key is empty or only whitespace.
	ErrEmptyKey = errors.New("key cannot be empty")
	// ErrCiphertextTooShort is returned when a vault blob is smaller than the
	// GCM nonce size and cannot be a valid encryption result.
	ErrCiphertextTooShort = errors.New("ciphertext too short")
	// ErrMasterKeyMissing is returned when the vault exists but the selected
	// key provider has no master key. The vault is unrecoverable without it.
	ErrMasterKeyMissing = errors.New("vault exists but master key is missing")
	// ErrNoVault is returned by Rekey when the vault file does not exist yet.
	ErrNoVault = errors.New("no vault found; nothing to rekey")
)

// Secret is a single stored value with an optional expiration time.
type Secret struct {
	Value      string `json:"v"`
	ValidUntil int64  `json:"u"` // Unix millisecond timestamp; 0 means never expires
}

// Store is a thread-safe, encrypted secret vault backed by a single file.
// Access is also serialized across processes with an advisory file lock on
// <vault file>.lock (see lock.go).
type Store struct {
	mu          sync.RWMutex
	storeFile   string
	lockFile    string
	keyFile     string
	keyProvider KeyProvider
	providerSet bool
	key         []byte
	secrets     map[string]Secret
}

// Option configures a Store. Use WithKeyFile to override the default
// key file location, or WithKeyProvider to replace the file provider.
type Option func(*Store)

// WithKeyFile sets the path of the default file-based master key provider.
// The default is <vault dir>/.gs-secrets.key.
func WithKeyFile(keyFile string) Option {
	return func(s *Store) {
		s.keyFile = keyFile
	}
}

// WithKeyProvider selects the KeyProvider that persists the master key
// instead of the default file provider. A nil provider makes New fail.
func WithKeyProvider(provider KeyProvider) Option {
	return func(s *Store) {
		s.keyProvider = provider
		s.providerSet = true
	}
}

// New creates a Store backed by storeFile and loads (or, on first use,
// generates) the master key through the selected KeyProvider. The default
// provider is file-based with key file <vault dir>/.gs-secrets.key unless
// overridden with WithKeyFile or WithKeyProvider.
//
// New fails with ErrMasterKeyMissing when the vault exists but the provider
// has no key, to avoid silently re-keying (and losing access to) existing
// data. Existing vault, key, and directory permissions are hardened on open.
func New(storeFile string, opts ...Option) (*Store, error) {
	s := &Store{
		storeFile: storeFile,
		lockFile:  storeFile + ".lock",
		keyFile:   filepath.Join(filepath.Dir(storeFile), ".gs-secrets.key"),
		secrets:   make(map[string]Secret),
	}
	for _, opt := range opts {
		opt(s)
	}
	if s.providerSet {
		if s.keyProvider == nil {
			return nil, errors.New("key provider is nil")
		}
	} else {
		s.keyProvider = newFileKeyProvider(s.keyFile)
	}
	if err := ensureDir(filepath.Dir(s.storeFile)); err != nil {
		return nil, fmt.Errorf("vault directory: %w", err)
	}
	// Serialize key load/create with vault operations so concurrent first
	// opens share one generated key; an existing vault never gets a new one.
	var key []byte
	if err := s.withFileLock(func() error {
		vaultExists := false
		if _, err := os.Stat(s.storeFile); err == nil {
			vaultExists = true
		}
		var err error
		key, err = s.loadOrCreateKey(vaultExists)
		if err != nil {
			return err
		}
		if vaultExists {
			if err := hardenFile(s.storeFile); err != nil {
				clear(key)
				key = nil
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	s.key = key
	return s, nil
}

// loadOrCreateKey enforces that an existing vault never gets a fresh key: it
// only generates and stores one when no vault exists yet.
func (s *Store) loadOrCreateKey(vaultExists bool) ([]byte, error) {
	key, err := s.keyProvider.Load()
	if err == nil {
		if len(key) != keySize {
			return nil, fmt.Errorf("load master key: expected %d bytes, got %d", keySize, len(key))
		}
		return key, nil
	}
	if !errors.Is(err, ErrMasterKeyMissing) {
		return nil, fmt.Errorf("load master key: %w", err)
	}
	if vaultExists {
		return nil, ErrMasterKeyMissing
	}
	key, err = newRandomKey()
	if err != nil {
		return nil, fmt.Errorf("load master key: generate master key: %w", err)
	}
	if err := s.keyProvider.Store(key); err != nil {
		clear(key)
		return nil, fmt.Errorf("load master key: %w", err)
	}
	return key, nil
}

// VaultFile returns the absolute path of the vault file.
func (s *Store) VaultFile() string {
	return s.storeFile
}

// KeyFile returns the configured path of the file provider's master key
// file. It is not used when a custom KeyProvider is selected.
func (s *Store) KeyFile() string {
	return s.keyFile
}

// LockFile returns the absolute path of the inter-process lock file.
func (s *Store) LockFile() string {
	return s.lockFile
}

// Get returns the value for key and whether it exists. Expired secrets are
// treated as missing and removed from the in-memory copy; the cleanup is
// persisted on the next Set or Delete.
//
// Vault access errors (lock acquisition, read, decrypt, decode) are
// suppressed, so Get cannot distinguish "key missing or expired" from
// "vault unavailable or damaged"; use GetE to surface them.
func (s *Store) Get(key string) (string, bool) {
	value, exists, _ := s.GetE(key)
	return value, exists
}

// GetE is like Get but also reports errors that prevented reading the
// vault: lock acquisition failures, unreadable vault files, decryption or
// decoding failures, and a missing master key file. It returns exists=false
// and err=nil when key is absent or expired. Errors never contain stored
// secret values.
func (s *Store) GetE(key string) (value string, exists bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.withFileLock(func() error {
		if err := s.load(); err != nil {
			return err
		}
		secret, ok := s.secrets[key]
		if !ok {
			return nil
		}
		if secret.expired(time.Now()) {
			delete(s.secrets, key)
			return nil
		}
		value, exists = secret.Value, true
		return nil
	})
	return value, exists, err
}

// Set stores value under key, replacing any existing entry. A positive ttl
// makes the secret expire after ttl; zero or negative ttl means never.
func (s *Store) Set(key, value string, ttl time.Duration) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return ErrEmptyKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		if err := s.load(); err != nil {
			return err
		}
		validUntil := int64(0)
		if ttl > 0 {
			validUntil = time.Now().Add(ttl).UnixMilli()
		}
		s.secrets[key] = Secret{Value: value, ValidUntil: validUntil}
		return s.save()
	})
}

// Delete removes key from the vault. Deleting a missing key is not an error.
func (s *Store) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		if err := s.load(); err != nil {
			return err
		}
		delete(s.secrets, key)
		return s.save()
	})
}

// List returns all stored keys in sorted order. Expired keys are excluded.
func (s *Store) List() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := []string{}
	_ = s.withFileLock(func() error {
		if err := s.load(); err != nil {
			return err
		}
		now := time.Now()
		for k, secret := range s.secrets {
			if secret.expired(now) {
				delete(s.secrets, k)
				continue
			}
			keys = append(keys, k)
		}
		return nil
	})
	slices.Sort(keys)
	return keys
}

// Rekey rotates the master key through the KeyProvider: a fresh random key is
// generated, the vault is re-encrypted with it, and the provider's rotation
// is committed. The file provider keeps the previous key as
// <key file>.bak until the rotation completes, so an interrupted rekey can
// be recovered by restoring the backup.
//
// On failure before the vault is re-encrypted, the old key is restored
// automatically.
func (s *Store) Rekey() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		if _, err := os.Stat(s.storeFile); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return ErrNoVault
			}
			return fmt.Errorf("stat vault: %w", err)
		}
		if err := s.load(); err != nil {
			return fmt.Errorf("read vault before rekey: %w", err)
		}
		oldKey := s.key
		newKey, err := s.keyProvider.Rotate(func(newKey []byte) error {
			s.key = newKey
			return s.save()
		})
		if err != nil {
			s.key = oldKey
			return err
		}
		s.key = newKey
		clear(oldKey)
		return nil
	})
}

// load reads and decrypts the vault file into memory. A missing vault file
// is treated as an empty vault; a missing master key is not, because the
// vault would be unrecoverable. Blobs without the format header are treated
// as the legacy pre-header layout and upgraded on the next save.
func (s *Store) load() error {
	if _, err := os.Stat(s.storeFile); err == nil {
		if _, err := s.keyProvider.Load(); err != nil {
			return err
		}
	}
	content, err := os.ReadFile(s.storeFile) // #nosec G304 -- path comes from --store flag or the default config dir
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			s.secrets = make(map[string]Secret)
			return nil
		}
		return fmt.Errorf("read vault: %w", err)
	}
	plain, err := decodeVault(s.key, content)
	if errors.Is(err, errLegacyVault) {
		// The file predates the format header; the next save rewrites it
		// with the versioned header.
		plain, err = decrypt(s.key, content)
	}
	if err != nil {
		return s.recoveryHint(fmt.Errorf("decrypt vault: %w", err))
	}
	var secrets map[string]Secret
	if err := json.Unmarshal(plain, &secrets); err != nil {
		return fmt.Errorf("decode vault: %w", err)
	}
	if secrets == nil {
		secrets = make(map[string]Secret)
	}
	s.secrets = secrets
	return nil
}

// recoveryHint augments a decryption failure with a recovery pointer when the
// selected provider offers one, since an interrupted rekey is the usual cause.
func (s *Store) recoveryHint(err error) error {
	if h, ok := s.keyProvider.(interface{ recoveryHint(error) error }); ok {
		return h.recoveryHint(err)
	}
	return err
}

// save encrypts and writes the in-memory secrets to the vault file, creating
// the vault directory with private permissions if needed.
func (s *Store) save() error {
	plain, err := json.Marshal(s.secrets)
	if err != nil {
		return fmt.Errorf("encode vault: %w", err)
	}
	blob, err := encodeVault(s.key, plain)
	if err != nil {
		return fmt.Errorf("encrypt vault: %w", err)
	}
	if err := ensureDir(filepath.Dir(s.storeFile)); err != nil {
		return err
	}
	if err := writeFileAtomic(s.storeFile, blob); err != nil {
		return fmt.Errorf("write vault: %w", err)
	}
	return hardenFile(s.storeFile)
}

// expired reports whether the secret has passed its ValidUntil time.
func (s Secret) expired(now time.Time) bool {
	return s.ValidUntil != 0 && s.ValidUntil <= now.UnixMilli()
}

// encrypt seals plaintext with AES-256-GCM under key. The result is
// nonce || ciphertext, with a fresh random 96-bit nonce per call.
func encrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// decrypt opens a nonce || ciphertext blob with AES-256-GCM. It fails on
// any tampering, truncation, or wrong key, because GCM authenticates the
// ciphertext.
func decrypt(key, blob []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, ErrCiphertextTooShort
	}
	nonce, ciphertext := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}
