//go:build unix

package secrets

import (
	"fmt"
	"os"
	"syscall"
)

// restrictFilePermissions makes path readable and writable only by its
// owner (mode 0600 for files, 0700 for directories).
func restrictFilePermissions(path string) error {
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil && info.IsDir() { // #nosec G703 -- path is the explicit vault/key path being hardened
		mode = 0o700
	}
	return os.Chmod(path, mode) // #nosec G703 -- path is the explicit vault/key path being hardened
}

// verifyFilePermissions reports an error unless path is private to its
// owner. On Unix the mode bits are authoritative after restrictFilePermissions.
func verifyFilePermissions(path string) error {
	info, err := os.Stat(path) // #nosec G703 -- path is the explicit vault/key path being verified
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	expected := os.FileMode(0o600)
	if info.IsDir() {
		expected = 0o700
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has permissions %04o; expected %04o", path, info.Mode().Perm(), expected)
	}
	return nil
}

// syncDir flushes the directory entry of a renamed file to disk, making an
// atomic rename durable across a crash.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil { // #nosec G304 G703 -- dir is the parent of a store path chosen by the user
		_ = d.Sync()
		_ = d.Close()
	}
}

// lockFile takes an exclusive advisory lock (flock) on f.
func lockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}

// unlockFile releases the advisory lock taken by lockFile.
func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
