# Backlog

Tracked risks and follow-up work for `gs-secrets`. Last updated: 2026-12-18.

## Key providers and compatibility (from issue #1)

| ID | Risk / gap | Impact | Status | Next step |
| --- | --- | --- | --- | --- |
| KP-01 | **Default protection is unchanged**: the default provider still stores the 32-byte master key in plaintext in `.gs-secrets.key`. The issue's original goal — better protection against file copies, incomplete/overbroad backups, and offline access to the vault directory — is not achieved yet. | Medium | Open | Add OS-backed providers in separate changes (Windows Credential Manager/DPAPI, macOS Keychain, Linux Secret Service/libsecret or another documented backend). |
| KP-02 | **No recovery/export path** for non-file providers or machine-to-machine migration. Losing the provider item (e.g. keychain reset) loses the vault; moving a vault between machines has no supported key export/import. | High | Open | Design an explicit, audited export/import or recovery command that never prints key material by default and preserves permissions. |
| KP-03 | **Unavailable key store behavior is provider-dependent**. Failures are explicit, but there is no documented availability/fallback contract for locked or unavailable platform key stores. | Medium | Open | Document per-provider failure modes and add tests; decide whether a fallback provider is allowed or must be an explicit user choice. |
| KP-04 | **Provider is consulted on every vault load**. This preserves missing-key detection after open, but a future keychain provider may prompt or be slow if it does not cache. | Medium | Open | Let providers cache safely or add a lightweight availability check without returning key material. |
| KP-05 | **Custom provider trust is not enforceable**. The interface contract says providers must not log or leak key material and must write atomically, but third-party implementations can violate it. | Medium | Open | Keep the contract documented; review/audit bundled providers; consider conformance tests for custom providers. |
| KP-06 | **Rotation recovery is file-provider-specific**. Only the built-in file provider exposes a recovery hint; external providers cannot implement the unexported hook, and there is no standard backup/rollback recovery workflow. | Low | Open | Define an optional exported recovery/status interface if external providers need guided recovery. |
| KP-07 | **Same-OS-identity processes remain out of scope**. Any process running as the same user may access the vault through the selected provider's key store. | Accepted | Documented | Keep the limitation explicit in `SECURITY.md` and in provider docs; do not claim otherwise. |
| KP-08 | **First-open key creation is not serialized by the vault lock**. `New` loads or generates the key before any inter-process lock is taken (pre-existing behavior). Two processes opening a brand-new vault concurrently could race to create/store different keys. | Low–Medium | Open | Take the vault lock around key load/create in `New`, or have providers guarantee atomic create-if-absent. |
| KP-09 | **Import-path rename is a breaking change**. Consumers using `github.com/guionardo/gs-secrets/pkg/store` must update to `pkg/secrets`; no compatibility alias package is provided. | Medium | Mitigated for next release | Noted in `CHANGELOG.md`; release notes must call out the rename. Re-evaluate if downstream demand for an alias appears. |
| KP-10 | **Mid-session provider failures now surface on every load**. Previously `load` only stat'ed the key file and could continue with the in-memory key; now any `KeyProvider.Load` error fails the operation. This is deliberate explicit-failure behavior but may surprise callers. | Low | Accepted | Document in provider contract and release notes; revisit if providers need degraded/cached operation. |
| KP-11 | **Key material in memory cannot be fully wiped in Go**. Old key bytes are cleared on rotation where possible, but runtime/GC copies may remain. | Accepted | Documented | Keep the limitation in `SECURITY.md`; do not claim memory-zeroing guarantees beyond explicit clears. |

## Maintained risks

- Reference source for the threat model: [`SECURITY.md`](../SECURITY.md).
- Provider API contract: [`docs/API.md`](./API.md).
