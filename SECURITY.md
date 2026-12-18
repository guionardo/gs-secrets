# Security Policy

## Threat model

`gs-secrets` is a poor-man's secret vault: **confidentiality rests on the
selected key provider and the operating system's file/account permissions**,
not on a password or a remote key-management service. The default file
provider stores the 32-byte master key in `.gs-secrets.key` beside the vault.
The built-in OS provider (`NewOSKeyProvider` / `--key-provider os`) keeps the
key in macOS Keychain, Windows Credential Manager, or the Linux/BSD Secret
Service instead. Neither protects against a process running as the same OS
identity if that process can access the provider's key store.

What the vault protects against:

- A reader who can see the vault file but **not** the key (e.g. an accidental
  `cat ~/.config/gs-secrets/.store`, a backup that captured only the vault
  directory with the file provider, a shared-directory listing). The vault is
  AES-256-GCM encrypted; without the 32-byte key it cannot be decrypted. With
  the OS provider, the key is not in the vault directory at all.
- **Tampering**: GCM authenticates the ciphertext. Any modification of the
  vault file is detected and the read fails instead of returning corrupted
  secrets.
- **Accidental world-readable files**: permissions are enforced, not just
  requested. On Unix, existing vault/key files are chmod'ed to `0600` (and
  the directory to `0700`); if that cannot be guaranteed, the tool refuses
  to run. On Windows, where POSIX modes are ignored by the OS, a
  user-restricted DACL is enforced instead (see below).

What it does **not** protect against:

- Anyone who can read the key file (`.gs-secrets.key`) — or the whole config
  directory when using the default file provider. The key file is random and
  stored in plaintext by design; copying both files decrypts everything.
- With the OS provider, another process or user session that can access the
  same OS credential-store item (including malware running as your user).
  Availability depends on the platform: locked/denied keychains and headless
  Linux sessions without a running Secret Service daemon fail explicitly; the
  provider never falls back to an unprotected key file. Vaults are bound to
  the provider and `(service, account)` that stored their key; moving to
  another provider or machine requires an explicit `--export-key` /
  `--import-key` (or `ExportKey` / `ImportKey`) step, and a missing key fails
  with `ErrMasterKeyMissing`.
- Malware running as your user, which can read the key through whichever
  provider is selected and read both the vault and key.
- Physical theft of the machine while unlocked.
- An exported raw key file (`--export-key` / `ExportKey`): it is the same
  32-byte key as `.gs-secrets.key` and is protected only by file permissions
  and wherever you store it. It is not passphrase-encrypted.
- Key loss: without the key file (file provider), credential-store entry (OS
  provider), or an exported recovery key, the vault is **unrecoverable**. Back
  up the file-provider key file together with the vault, or export a recovery
  key with `--export-key`; use `--import-key` to restore or migrate. The OS
  credential store is not included in vault-directory backups, so export a key
  before losing or resetting that store.

## Files and permissions

| Path (default) | Protection | Content |
| --- | --- | --- |
| `<user config dir>/gs-secrets/` | Unix `0700`; Windows DACL | Vault directory |
| `<user config dir>/gs-secrets/.store` | Unix `0600`; Windows DACL | Encrypted vault |
| `<user config dir>/gs-secrets/.gs-secrets.key` | Unix `0600`; Windows DACL | 32-byte AES-256 master key (default file provider only) |

With `--key-provider os` / `NewOSKeyProvider(service, account)`, no
`.gs-secrets.key` file is created. The master key is a generic-password /
generic-credential / Secret Service item under `(service, account)` and is
protected by the OS credential store and the user's logged-in account
(macOS Keychain item ACL, Windows DPAPI-backed Credential Manager, or the
Secret Service collection). During rotation a backup item with account
`<account>.bak` is kept until the vault is re-encrypted. Each OS
credential-store call, including the startup probe, is bounded by a
per-operation timeout: 20s by default, or the positive value passed with
`WithOSKeyTimeout` / `--key-timeout`. The provider is intentionally checked
on every vault load so a removed store entry or provider failure surfaces
immediately; caching the loaded key would hide that failure, and any real
availability check on the OS store still has to call it.

Each `(service, account)` pair is a single per-user credential-store entry and
is not tied to a vault path. Use a unique pair per vault: two vaults sharing a
pair share the master key, and rotating one replaces that entry so the other
becomes undecryptable. Account names ending in `.bak` (case-insensitive) are
reserved for rotation backups, and `:` is rejected in both identifiers
because Windows maps the pair to `<service>:<account>`.

`--export-key FILE` (or `ExportKey`) writes the raw 32-byte key to the
user-chosen file with the same owner-only permissions (`0600` / user DACL),
using exclusive create so an existing path is never overwritten. It never
prints key material. Treat that file like `.gs-secrets.key`; delete it (and
the old key file or credential-store entry) after migration.

### Windows note

Go's `os` package ignores POSIX permission bits on Windows, so modes like
`0600` alone would not restrict access. `gs-secrets` therefore replaces the
DACL of the vault, key, and directory files with one that grants access only
to the current user, SYSTEM, and Administrators, and marks it protected so
it no longer inherits from the parent directory. Files are verified against
this policy on every open.

The vault refuses to open with a newly generated key when the vault exists
but the selected provider has no key (missing key file or missing OS
credential-store item), so key loss surfaces as an error instead of silently
encrypting data under a fresh, useless key.

## Encryption details

- Algorithm: AES-256-GCM (AEAD) from `crypto/aes` + `crypto/cipher`.
- Nonce: fresh random 96-bit nonce per encryption, `crypto/rand`.
- Layout on disk: `GSSEC` magic, format version, cipher-suite id, then
  `nonce || ciphertext`. Files written by v0.1.0 (no header) are still
  readable and are upgraded to the header format on the next write.
- Key: 32 random bytes from `crypto/rand`, generated on first use and
  persisted by the selected key provider (file by default, or OS credential
  store). Key bytes are zeroed in memory when the master key is rotated
  (`--rekey`), subject to Go runtime copies.
  A garbage-collection-based wipe is not possible in Go: a cleanup cannot
  reference the allocation it would wipe, and wiping dead memory via a raw
  address could corrupt a different allocation that reused the block.

## Crash safety and key rotation

- Vault and key files are written atomically (temp file + fsync + rename),
  so an interrupted write never leaves a truncated file.
- Operations are serialized across processes with an advisory exclusive
  lock on `<vault file>.lock` (private, like the vault), so concurrent
  readers/writers never corrupt the vault or lose updates. `New` takes the
  same lock while checking for a vault and loading or generating the master
  key, so concurrent first opens share one key.
- `gs-secrets --rekey` rotates the master key: the vault is re-encrypted
  with a fresh key and the key is replaced in the selected provider.
  - File provider: the previous key is kept as `.gs-secrets.key.bak` until
    the rotation completes. If a rekey is interrupted (e.g. power loss between
    the key-file swap and the vault rewrite), restore the backup manually:

    ```sh
    mv <vault dir>/.gs-secrets.key.bak <vault dir>/.gs-secrets.key
    ```

  - OS provider: the previous key is kept under account `<account>.bak`
    until the rotation completes. If the re-encryption fails, the provider
    restores the old key automatically; if an interruption left the backup
    entry behind, `OSKeyProvider.RestoreBackup()` restores it.

  Decryption errors hint at the recovery step when a backup is present.

## Secret handling in the CLI

- Secret values are **never** passed as process arguments when written via
  `--set key` (stdin) or `--set key --prompt` (masked prompt). The inline
  `--set key=value` form exists only for non-sensitive data.
- Secret values never appear on stderr, in `--verbose` output, or in error
  messages.
- `--export-key` and `--import-key` never print master-key material; errors
  contain paths and lengths only. The raw exported file is protected only by
  its file permissions.
- stdout carries only data (the value, key list, version); consumers can
  capture it directly. See [docs/API.md](docs/API.md) for the full
  automation contract.

## Backup procedure

With the default file provider, back up the key file **together with** the
vault file, on media with equivalent access protection:

| Path (default) | Required? |
| --- | --- |
| `<user config dir>/gs-secrets/.gs-secrets.key` | Required — without it the vault is unrecoverable |
| `<user config dir>/gs-secrets/.store` | Required — holds the secrets |
| `<user config dir>/gs-secrets/.store.lock` | No — recreated on demand |

With the OS provider, no key file exists by default; the key is held in the
OS credential store and is not included in a vault-directory backup. Export a
recovery key explicitly and store it separately from the vault with equivalent
access protection (the export is raw, not passphrase-encrypted):

```sh
gs-secrets --export-key /secure/offline/vault.key --key-provider os --key-account work-vault
# Restore/migrate into a provider (refuses to overwrite an existing key):
gs-secrets --import-key /secure/offline/vault.key --key-provider os --key-account work-vault
```

Losing the key file, credential-store entry, and any exported recovery key
means losing the vault. `--rekey` rewrites the vault with a new master key, so
a previously exported recovery key only decrypts vault backups made before the
rotation; export a fresh recovery key after rotating. If `--import-key`
refuses because the provider already holds a key, either it is the wrong key
(remove the key file or credential-store entry manually, then retry) or the
key is valid for the vault (use `--rekey` to rotate). After migrating
providers, remove the old key file or credential-store entry.

## Reporting a vulnerability

This is a personal tool; report issues via the
[GitHub issue tracker](https://github.com/guionardo/gs-secrets/issues). Do
not include secret material or live keys in reports.