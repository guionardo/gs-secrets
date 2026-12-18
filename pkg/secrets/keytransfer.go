package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ExportKey writes the provider's master key to path as a raw 32-byte key
// file, compatible with the default key file. It refuses to overwrite an
// existing file and enforces owner-only permissions. When vaultFile exists,
// the key is first verified against that vault so a wrong key cannot be
// exported as a recovery copy. Pass an empty vaultFile to skip verification.
//
// The key material is only written to path; it is never returned, logged, or
// included in error messages.
func ExportKey(provider KeyProvider, vaultFile, path string) error {
	if provider == nil {
		return errors.New("export master key: key provider is nil")
	}
	if path == "" {
		return errors.New("export master key: output path must not be empty")
	}
	key, err := provider.Load()
	if err != nil {
		return fmt.Errorf("export master key: %w", err)
	}
	defer clear(key)
	if len(key) != keySize {
		return fmt.Errorf("export master key: expected %d bytes, got %d", keySize, len(key))
	}
	if err := verifyVaultKey(vaultFile, key); err != nil {
		return fmt.Errorf("export master key: %w", err)
	}
	if err := writeKeyFileExclusive(path, key); err != nil {
		return fmt.Errorf("export master key: %w", err)
	}
	return nil
}

// ImportKey stores the raw 32-byte key from keyPath in provider. It refuses
// to replace a key already stored by provider; use Rotate/Rekey to change a
// valid key, or remove a wrong stored key from the provider before retrying.
// When vaultFile exists, the imported key is verified against that vault
// before anything is stored, so a wrong or tampered key file cannot replace
// a usable provider key. A missing vaultFile allows pre-provisioning a key
// before the vault is created.
//
// Errors never include the imported key material.
func ImportKey(provider KeyProvider, vaultFile, keyPath string) error {
	if provider == nil {
		return errors.New("import master key: key provider is nil")
	}
	if keyPath == "" {
		return errors.New("import master key: key file path must not be empty")
	}
	existing, err := provider.Load()
	switch {
	case err == nil:
		clear(existing)
		return errors.New("import master key: selected provider already has a master key; refusing to overwrite (use Rekey to rotate, or remove the stored key first if it is wrong)")
	case !errors.Is(err, ErrMasterKeyMissing):
		return fmt.Errorf("import master key: check existing key: %w", err)
	}
	key, err := os.ReadFile(keyPath) // #nosec G304 -- key path is chosen explicitly by the caller
	if err != nil {
		return fmt.Errorf("import master key: read key file: %w", err)
	}
	defer clear(key)
	if len(key) != keySize {
		return fmt.Errorf("import master key: key file %s: expected %d bytes, got %d", keyPath, keySize, len(key))
	}
	if err := verifyVaultKey(vaultFile, key); err != nil {
		return fmt.Errorf("import master key: %w", err)
	}
	if err := provider.Store(key); err != nil {
		return fmt.Errorf("import master key: %w", err)
	}
	return nil
}

// verifyVaultKey checks that key decrypts vaultFile. A missing vault is
// accepted so keys can be exported/imported during pre-provisioning.
func verifyVaultKey(vaultFile string, key []byte) error {
	if vaultFile == "" {
		return nil
	}
	content, err := os.ReadFile(vaultFile) // #nosec G304 -- vault path is chosen explicitly by the caller
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read vault: %w", err)
	}
	plain, err := decodeVault(key, content)
	if errors.Is(err, errLegacyVault) {
		plain, err = decrypt(key, content)
	}
	if err != nil {
		return fmt.Errorf("key does not decrypt vault: %w", err)
	}
	defer clear(plain)
	var secrets map[string]Secret
	if err := json.Unmarshal(plain, &secrets); err != nil {
		return fmt.Errorf("decode vault: %w", err)
	}
	return nil
}

// writeKeyFileExclusive creates path with O_EXCL so an existing key backup
// can never be clobbered, restricts permissions before writing key material,
// and fsyncs the result.
func writeKeyFileExclusive(path string, key []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- export path is chosen explicitly by the caller
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing key file %s", path)
		}
		return fmt.Errorf("create key file: %w", err)
	}
	created := true
	defer func() {
		if created {
			_ = os.Remove(path)
		}
	}()
	if err := restrictFilePermissions(path); err != nil {
		_ = f.Close()
		return fmt.Errorf("harden key file: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		return fmt.Errorf("write key file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close key file: %w", err)
	}
	if err := hardenFile(path); err != nil {
		return err
	}
	created = false
	syncDir(dir)
	return nil
}
