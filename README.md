# gs-secrets

[![Go Version](https://img.shields.io/github/go-mod/go-version/guionardo/gs-secrets)](https://go.dev/)
[![License](https://img.shields.io/github/license/guionardo/gs-secrets)](./LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/guionardo/gs-secrets/ci.yml?branch=main)](https://github.com/guionardo/gs-secrets/actions)

Poor-man's secret vault: a single-file CLI to store and retrieve API keys,
passwords, and other secrets in an AES-256-GCM encrypted local vault.

No cloud, no daemon, no cgo. Secrets expire on demand with a TTL; the master
key can live in a key file or, optionally, in the OS credential store.

## Demo

```console
$ gs-secrets --set github_token=ghp_xxxxxxxx --ttl 24h
$ gs-secrets --get github_token
ghp_xxxxxxxx
$ gs-secrets --list
github_token
$ gs-secrets --delete github_token
```

## Getting Started

### Install from source

```bash
go install github.com/guionardo/gs-secrets/cmd/gs-secrets@latest
```

### Install from a release

**Windows (PowerShell)** — downloads the right binary for your architecture,
verifies its SHA-256 checksum, and adds it to your user PATH:

```powershell
irm https://raw.githubusercontent.com/guionardo/gs-secrets/main/install.ps1 | iex
```

Open a new terminal afterwards, then `gs-secrets --version`.

**Node.js / npm** — installs a zero-dependency shim that downloads the
platform binary on first use (checksum-verified, cached, no `postinstall`
script, works with pnpm/yarn/`--ignore-scripts`):

```bash
npm install -g @guionardo/gs-secrets
# or without installing:
npx @guionardo/gs-secrets --version
```

**Linux / macOS / manual** — download the binary for your platform from the
[releases page](https://github.com/guionardo/gs-secrets/releases) and verify
its checksum against `checksums.txt` attached to the release.

### Build from source

```bash
git clone https://github.com/guionardo/gs-secrets.git
cd gs-secrets
make build          # produces bin/gs-secrets with the current git version
make test           # run the test suite with the race detector
```

## Usage

```
gs-secrets --set key=value [--ttl DURATION] [--store PATH] [--keyfile PATH]
gs-secrets --set key [--prompt] [--ttl DURATION] [--store PATH] [--keyfile PATH]
gs-secrets --get key [--output FILE] [--store PATH] [--keyfile PATH]
gs-secrets --delete key [--store PATH] [--keyfile PATH]
gs-secrets --list [--store PATH] [--keyfile PATH]
gs-secrets --rekey [--store PATH] [--keyfile PATH]
gs-secrets --export-key FILE [--store PATH] [provider flags]
gs-secrets --import-key FILE [--store PATH] [provider flags]
gs-secrets --version
```

Use `--key-provider os --key-account ACCOUNT` (optionally `--key-service
SERVICE`, default `gs-secrets`, and `--key-timeout DURATION`, default `20s`)
to keep the master key in the OS credential store — macOS Keychain, Windows
Credential Manager, or Linux/BSD Secret Service — instead of a key file. The
OS store is probed on startup and there is no silent fallback to a file.
Provider selection is explicit per invocation.

Each `(service, account)` pair is one per-user credential-store entry. Use a
unique account for every vault: two vaults sharing a pair share the master
key, and rotating one vault (`--rekey`) replaces that entry so the other vault
can no longer be decrypted. Account names ending in `.bak` (case-insensitive)
are reserved for rotation backups, and `:` is rejected in both identifiers
because Windows maps the pair to `<service>:<account>`.

For recovery or migration, `--export-key FILE` writes the raw 32-byte master
key to a new file (atomic create, `0600`/user-DACL, never stdout, refuses to
overwrite). `--import-key FILE` stores that key in the selected provider,
refusing to replace an existing key; when the vault exists, the key is verified
against it first. To switch an existing vault between providers, export from
the old provider, import into the new one, verify access, then securely remove
the old key file or OS credential-store entry. The exported key file is only
as safe as its file permissions. `--rekey` rewrites the vault with a new key,
so previously exported recovery keys only decrypt pre-rotation vault backups;
export a fresh recovery key after rotating. If `--import-key` refuses because
the provider already holds a key, remove that key file or credential-store
entry manually if it is wrong, or use `--rekey` if it is valid.

**Never pass secrets as command-line arguments.** Use `--set key` to feed
the value via stdin, or `--set key --prompt` for a masked terminal prompt.
The inline `--set key=value` form exists only for non-sensitive data — the
value would be visible in the process argument list.

| Flag | Description |
| --- | --- |
| `--set key=value` | Store a secret inline (non-sensitive values only — visible in process args). With `--ttl`, it expires after the given duration. |
| `--set key` | Store a secret reading the value from stdin; the secret never appears in process arguments. |
| `--set key --prompt` | Store a secret from a masked terminal prompt (no echo, no process args). |
| `--get key` | Print the secret value to stdout (or `--output FILE`). |
| `--delete key` | Remove a secret. Deleting a missing key is not an error. |
| `--list` | List stored keys, sorted, never values. |
| `--rekey` | Rotate the master key and re-encrypt the vault (backup of the old key kept as `.bak` until completion). |
| `--export-key FILE` | Export the current master key as a raw 32-byte key file for backup/migration. Refuses to overwrite an existing file; never writes key material to stdout/stderr. |
| `--import-key FILE` | Import a raw 32-byte key file into the selected provider. Refuses to overwrite an existing provider key; verifies the key against the vault when it exists. |
| `--ttl DURATION` | Time to live for `--set`, e.g. `1h`, `30m`, `90s`. `0` (default) means never expires. |
| `--store PATH` | Vault file. Default: `<user config dir>/gs-secrets/.store`. |
| `--keyfile PATH` | Master key file for the default `file` provider. Default: `<vault dir>/.gs-secrets.key`. Cannot be combined with `--key-provider os`. |
| `--key-provider NAME` | Master key backend: `file` (default) or `os` (OS credential store). |
| `--key-service NAME` | OS credential store service name for `--key-provider os`. Default: `gs-secrets`. Must not contain `:`. |
| `--key-account NAME` | OS credential store account name; required with `--key-provider os`. Use a unique name per vault; must not contain `:` or end in `.bak` (case-insensitive, reserved for rotation backups). |
| `--key-timeout DURATION` | Per-operation OS credential-store timeout for `--key-provider os` (e.g. `5s`); must be positive. Default: `20s`. |
| `--output FILE` | Write command output to FILE instead of stdout. |
| `--verbose` | Print progress messages to stderr (never secret values). |
| `--version` | Print the version and exit. |

Exit code is `0` on success and `1` on any error, including a missing secret.

### Examples

```bash
# Store a secret that expires in one hour, without exposing it in process args
printf '%s' "$TOKEN" | gs-secrets --set api_key --ttl 1h

# Masked interactive prompt
gs-secrets --set db_password --prompt

# Use a project-local vault instead of the user-global one
gs-secrets --set db_password=secret --store ./vault/.store

# Pipe a secret into another command without echoing it
gs-secrets --get api_key | curl -H "Authorization: Bearer $(cat)" ...

# Write a secret straight to a file
gs-secrets --get api_key --output /tmp/key

# Keep the master key in the OS credential store (account name is explicit)
gs-secrets --set api_key=secret --key-provider os --key-account work-vault
gs-secrets --get api_key --key-provider os --key-account work-vault

# Export a recovery key (refuses to overwrite) and import it into a new machine
gs-secrets --export-key /secure/backup/vault.key --key-provider os --key-account work-vault
gs-secrets --import-key /secure/backup/vault.key --key-provider os --key-account work-vault
```

For automation contracts (stdout purity, exit codes, safe stdin capture,
Node.js example) see [docs/API.md](docs/API.md).

## Using as a library

The vault is also a public Go library (`pkg/secrets`), importable from other
projects and repositories:

```go
import "github.com/guionardo/gs-secrets/pkg/secrets"

s, err := secrets.New("/path/to/vault/.store") // generates the master key on first use
if err != nil {
    log.Fatal(err)
}
if err := s.Set("api_key", "secret", 24*time.Hour); err != nil {
    log.Fatal(err)
}
value, ok := s.Get("api_key") // ok=false if missing or expired
value, ok, err = s.GetE("api_key") // like Get, but surfaces vault access errors (lock, read, decrypt, decode)
if err := s.Rekey(); err != nil { // rotate the master key
    log.Fatal(err)
}
```

All operations reload the vault file, so multiple processes share it safely.
The master key is persisted by a pluggable `secrets.KeyProvider`: the default
file provider keeps the existing `.gs-secrets.key` behavior, and
`secrets.WithKeyProvider` can plug in a custom backend. For the OS credential
store, construct the built-in provider explicitly:

```go
provider, err := secrets.NewOSKeyProvider("gs-secrets", "work-vault") // default 20s per operation
// Optional: cap each keychain operation, including the startup probe:
// provider, err := secrets.NewOSKeyProvider("gs-secrets", "work-vault", secrets.WithOSKeyTimeout(5*time.Second))
if err != nil {
    log.Fatal(err) // key store unavailable; no fallback to a key file
}
s, err := secrets.New("/path/to/vault/.store", secrets.WithKeyProvider(provider))
```

`provider.RestoreBackup()` recovers the previous key after an interrupted
rotation. Explicit recovery and migration use `secrets.ExportKey` /
`secrets.ImportKey` (or the CLI `--export-key` / `--import-key` flags) with a
provider from `NewOSKeyProvider` or `NewFileKeyProvider`. See
[docs/API.md](docs/API.md) for the provider contract and platform details. The
full threat model in [SECURITY.md](./SECURITY.md) applies to library use too.

## How it works

The vault is a JSON map of secrets encrypted with **AES-256-GCM** and stored
in a single file with a small format header (magic + version + cipher id).
Each secret carries an optional expiration timestamp (millisecond precision).

The default master key is a random 32-byte value kept in its own key file
(`.gs-secrets.key`) next to the vault. Vault and key-file permissions are
**enforced** on every open: `0600` on Unix, a user-restricted DACL on Windows
(where POSIX modes are ignored). With `--key-provider os`, the key lives in
the OS credential store instead and no key file is written; vault permissions
are still enforced. Writes are atomic (temp file + fsync + rename). `--rekey`
rotates the key in place with a recoverable backup (`.gs-secrets.key.bak` for
the file provider, or an `<account>.bak` credential-store entry for the OS
provider). See [SECURITY.md](./SECURITY.md) for the full threat model — in
short: **the vault is only as safe as the key provider and OS account
permissions**. The key is generated on first use and stays in the selected
provider unless you explicitly export it for backup or migration.

## Features

- Set, get, delete, and list secrets with a tiny flag-based CLI
- AES-256-GCM authenticated encryption (tampering is detected and rejected)
- Per-secret TTL with millisecond precision
- Random master key generated on first use; file provider by default, optional OS credential-store provider (macOS Keychain, Windows Credential Manager, Linux/BSD Secret Service)
- Explicit raw key export/import for backup, disaster recovery, and provider/machine migration (refuses overwrite; never printed to stdout)
- Default paths follow the OS user config directory
- Pure Go (`CGO_ENABLED=0`); optional OS key store via small pure-Go bindings, no CLI subprocesses for key storage
- Thread-safe store, race-detector clean

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the development workflow, lint
and test commands, and the PR process. Known risks and follow-up work are
tracked in [docs/BACKLOG.md](./docs/BACKLOG.md).

## License

[MIT](./LICENSE)