# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0] - 2026-12-18

### Added

- **Pluggable master-key providers** in `pkg/secrets`: the `KeyProvider`
  interface (`Load`, `Store`, transactional `Rotate`) with the existing file
  provider as the default, and `WithKeyProvider` to select a custom backend.
  Default behavior, key file format, `WithKeyFile`, locking, and rotation
  backup/recovery are unchanged. An existing vault whose provider has no key
  still fails with `ErrMasterKeyMissing` instead of generating a new key.
- **Built-in OS credential-store key provider**:
  `secrets.NewOSKeyProvider(service, account)` and the CLI flags
  `--key-provider os`, `--key-account NAME`, `--key-service NAME` (default
  `gs-secrets`) store the master key in macOS Keychain, Windows Credential
  Manager, or Linux/BSD Secret Service using a pure-Go keychain binding
  (`CGO_ENABLED=0`). Unavailable stores fail explicitly with no file fallback;
  rotation keeps `<account>.bak` for recovery via `RestoreBackup()`; the
  default remains the file provider. Use a unique `(service, account)` pair
  per vault: sharing a pair shares the master key, and rotating one vault makes
  the other undecryptable. `:` in either identifier is rejected (Windows maps
  the pair to `<service>:<account>`), and `.bak` account suffixes
  (case-insensitive) are reserved for rotation backups.
- **Explicit master-key export/import** for backup, disaster recovery, and
  provider/machine migration: `secrets.ExportKey` / `secrets.ImportKey`,
  `secrets.NewFileKeyProvider`, and CLI `--export-key FILE` /
  `--import-key FILE`. Exports write the raw 32-byte key file with
  owner-only permissions via exclusive create (refusing overwrite, never
  printing key material); imports refuse to replace an existing provider key
  and verify the key decrypts the vault before storing. Provider selection
  remains explicit per invocation; after migrating, the old key file or OS
  credential-store entry must be removed separately.
- **Configurable OS keychain timeout** (#4): `NewOSKeyProvider` accepts
  `WithOSKeyTimeout(duration)` (must be positive; default 20s) and the CLI
  adds `--key-timeout DURATION` for `--key-provider os`. The timeout bounds
  both the startup probe and every keychain operation. The per-load provider
  check remains intentional so stored-key removal or provider failures are
  not hidden by caching; rationale is documented in `SECURITY.md` and
  `docs/API.md`.

### Changed

- **Breaking: Go library package renamed** from `pkg/store` to `pkg/secrets`
  (`github.com/guionardo/gs-secrets/pkg/secrets`). Update the import path;
  exported names (`Store`, `New`, `WithKeyFile`, `DefaultStoreFile`,
  errors) and all behavior are unchanged. Vault format, key file, and CLI
  behavior are unaffected.

### Fixed

- **Concurrent first open could create mismatched master keys** (#3).
  `New` checked for the vault and loaded/generated the key before taking the
  vault lock, so two processes opening a missing vault concurrently could
  both generate and store different keys; one Store would then encrypt with
  a key the provider no longer held and the vault became unreadable. `New`
  now performs the vault-existence check, key load/create, and permission
  hardening under the vault lock.

## [0.5.1] - 2026-10-03

### Fixed

- **Process crash when the garbage collector ran the key-memory cleanup**
  (`unsafe.Slice` on a nil pointer in `pkg/store`). The wipe-on-GC approach
  via `runtime.AddCleanup` could not work in Go — a cleanup cannot reference
  the allocation it would wipe, so the registered cleanup received a nil
  pointer and crashed whenever it ran. Key bytes are now zeroed explicitly
  when the master key is rotated (`--rekey`).

## [0.5.0] - 2026-10-03

### Added

- **`Store.GetE(key)`** in `pkg/store`: like `Get` (`value, exists, err`)
  but surfaces vault access errors (lock acquisition, unreadable vault,
  decrypt/decode failures, missing master key file) instead of suppressing
  them, so clients can distinguish "credential not configured" from
  "vault unavailable or damaged". `Get` is now implemented on top of `GetE`
  and keeps its documented behavior; errors never contain stored values.

## [0.4.0] - 2026-10-03

### Added

- **npm package `@guionardo/gs-secrets`**: installs a zero-dependency shim
  that downloads the platform binary from the matching GitHub release on
  first use (SHA-256 verified, cached; no `postinstall`, so it works with
  pnpm/yarn/`--ignore-scripts`). Published automatically by the release
  workflow (`NPM_TOKEN` secret; prereleases use the `next` dist-tag).
- **Binary-only release archives**: installers extract exactly the
  executable; README/LICENSE are no longer bundled inside the archives.

### Changed

- GitHub Actions upgraded to Node 24 builds (`actions/checkout@v7`,
  `actions/setup-go@v7`), removing the "Node.js 20 is deprecated"
  annotations.

## [0.3.0] - 2026-10-03

### Added

- **Secret input without process-argument exposure**: `--set key` reads the
  value from stdin, `--set key --prompt` reads it from a masked terminal
  prompt (`golang.org/x/term`). Error messages no longer echo `--set`
  arguments (they could contain values).
- **Inter-process serialization**: every store operation takes an advisory
  exclusive lock on `<vault file>.lock` (flock on Unix, LockFileEx on
  Windows), so concurrent processes cannot corrupt the vault or lose
  updates.
- **Integration contract documentation** (`docs/API.md`): public API
  versioning policy, vault format compatibility, stdout/stderr contract for
  automation, safe stdin capture (with Node.js example), concurrency and
  key-lifecycle behavior, and per-platform permission enforcement.
- **Integration tests**: a Go process writes through `pkg/store` and the CLI
  binary reads (and vice versa, including stdin-fed values), asserting
  stdout purity and that secret values never reach stderr.
- **Platform test matrix in CI**: tests now run on ubuntu, macOS, and
  Windows runners, exercising the Unix mode enforcement and the Windows DACL
  code paths.

### Changed

- `app.Run` now takes the input stream explicitly (`Run(args, stdin, stdout,
  stderr)`).

## [0.2.0] - 2026-10-03

### Security

- **Replace the machine-ID-derived master key with a random 32-byte key
  file.** The previous key was derived from the machine serial number /
  machine-id, which is not secret; anyone who could read the machine ID
  could decrypt the vault. The vault now uses a fresh random key in
  `.gs-secrets.key` next to the vault, and refuses to open when the vault
  exists but the key file is missing.
- **Permissions are now enforced, not requested.** On Unix, vault and key
  files are chmod'ed to `0600` (directories `0700`) and verified on every
  open, failing loudly when that is not possible. On Windows, where POSIX
  modes are ignored by the OS, a user-restricted DACL (current user, SYSTEM,
  Administrators, protected from inheritance) is enforced and verified via
  `golang.org/x/sys/windows`.
- **Atomic writes**: vault and key files are written via temp file + fsync +
  rename, so a crash never leaves a truncated or corrupted file.
- **Key memory hygiene**: key bytes are zeroed when they become unreachable
  in process memory (`runtime.AddCleanup`).
- **Vault format header** (`GSSEC` magic + version + cipher id): foreign or
  corrupted blobs fail loudly; v0.1.0 files without the header are still
  readable and upgraded on the next write.

### Added

- `--rekey` command: rotates the master key in place, re-encrypting the
  vault. The previous key is kept as `.gs-secrets.key.bak` until the
  rotation completes, and decryption failures hint at restoring it after an
  interrupted rekey.
- `--list` command: sorted list of stored keys (never values).
- `--delete key` command: explicit deletion replaces the hidden
  `--set key=` convention.
- `--version` flag backed by build-time version injection.
- `--keyfile PATH` flag to override the master key file location.
- Makefile targets (`build`, `test`, `vet`, `lint`, `fmt`, `vulncheck`,
  `snapshot`, `release`, `clean`), golangci-lint configuration, and GitHub
  Actions workflows for CI (`ci.yml`) and automated versioned releases
  (`release.yml`).
- **Release pipeline moved to [GoReleaser](https://goreleaser.com)**:
  pushing a `v*` tag now cross-compiles archives for linux, darwin (macOS)
  and windows on amd64 and arm64 (tar.gz, zip for windows), generates
  `checksums.txt` and release notes, and publishes the GitHub release —
  configured in `.goreleaser.yml`, locally testable via `make snapshot`.
- **Windows installer script** (`install.ps1`): downloads the release
  archive for the machine architecture, verifies the SHA-256 checksum,
  extracts `gs-secrets.exe` into `%LOCALAPPDATA%\gs-secrets\bin` and adds it
  to the user PATH:
  `irm https://raw.githubusercontent.com/guionardo/gs-secrets/main/install.ps1 | iex`
- **`pkg/store` is now a public library**: moved out of `internal/` so other
  projects and repositories can import it (`github.com/guionardo/gs-secrets/pkg/store`).
  The `Store`, `Secret`, `New`, `WithKeyFile`, `Get`, `Set`, `Delete`,
  `List`, and `Rekey` APIs are exported, documented, and covered by a
  runnable example.
- Documentation: README, CONTRIBUTING, SECURITY policy, and this changelog.

### Changed

- **Encryption upgraded from AES-CTR to AES-256-GCM.** The ciphertext is
  now authenticated: any tampering is detected and rejected instead of
  silently returning corrupted secrets.
- **Refactored the CLI into a testable `app.Run`** with the entry point
  moved to `cmd/gs-secrets/main.go`; `main` no longer mutates global state
  or calls `os.Exit` in library code.
- **`--get` now prints the secret value** by default (previously it printed
  nothing unless `--verbose` was set).
- **Verbose and diagnostic messages go to stderr**, keeping stdout (or
  `--output FILE`) free for the secret value.
- TTL expiry now has millisecond precision.
- The `github.com/guionardo/go` dependency was removed; the only external
  dependency is `golang.org/x/sys` (Windows DACL enforcement, Windows only).

## [0.1.0] - 2026-10-03

### Added

- Initial release: `--set key=value [--ttl]` and `--get key` over an
  encrypted file vault, with machine-ID-derived key and AES-CTR encryption.

[0.6.0]: https://github.com/guionardo/gs-secrets/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/guionardo/gs-secrets/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/guionardo/gs-secrets/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/guionardo/gs-secrets/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/guionardo/gs-secrets/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/guionardo/gs-secrets/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/guionardo/gs-secrets/releases/tag/v0.1.0