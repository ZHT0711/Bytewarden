# Bytewarden threat model — development preview

Last updated: 2026-12-06. This is an implementation-owned starting model, **not an independent audit**. Release acceptance is tracked in [PRODUCT-READINESS.md](PRODUCT-READINESS.md). [SECURITY.md](../SECURITY.md) describes reporting and support limits.

## Assets and adversaries

Protect master passwords, vault/account/organization keys, session and remembered-2FA tokens, persistent PIN envelopes, item secrets/TOTP, browser fill data, exports and decrypted attachments. Metadata such as names, usernames, URLs, credential IDs and account email is privacy-sensitive even when not a cryptographic secret.

Consider malicious webpages/frames, forged browser RPC, delayed/reordered work, other local users, stolen disks/profile copies, failed/locked keyrings, corrupt files, interrupted writes, network redirection, compromised dependencies and compromised build/update channels. A fully compromised same-user OS/browser/desktop process can read inputs/memory and impersonate native IPC; Bytewarden cannot promise isolation from it. OS access controls and code signing reduce particular risks, not this entire threat.

## Trust boundaries and current enforcement

| Boundary | Current implementation / regression mapping | Remaining validation |
| --- | --- | --- |
| Browser page → extension | `background.js` uses browser-provided tab/frame/origin; `content.js` rechecks origin, rejects opaque frames, requires trusted interaction and HTTP/cross-origin consent. `test-extension-security.mjs` exercises delayed results and fill failure. | Installed-browser real-page fill/save/update, reconnect and restart on supported browsers; mock browser APIs are not full integration. |
| Extension → native bridge → vault | Native manifests allow pinned extension IDs; Windows pipes reject remote clients and Unix sockets check same UID. Browser commands have an allowlist; permission/reprompt checks remain in the Rust core. | Same-user native process is within the OS trust boundary, not authenticated as benign just by UID. Threat-specific IPC review and native installed tests remain required. |
| Async authorization → secret delivery | `browser_access_scope`, `finish_browser_approval`, and bridge/account invalidation bind results to account, client generation, bridge generation and the individual approval input entity. Late cancelled approvals must not satisfy newer ones. `browser_bridge_security_tests.rs` covers replacement, lock, account/epoch changes and integration restart. | Real disconnect/transport timing, OS biometric prompts and all async RPC families need end-to-end review. Do not generalize the approval tests to the entire bridge. |
| Persisted record → OS key | Windows DPAPI uses account-bound entropy. Unix AES-GCM `BWU1` uses account-bound derivation/AAD; existing local keys are descriptor-validated with no-follow, owner/mode/size/link-count checks. Reads never create master keys; existing protected records prevent replacement creation during a keyring outage. Failed decryption does not delete a recoverable record. `unix_cache_security_tests.rs` covers outages, mixed legacy keys and unsafe files. | Linux native Secret Service and macOS runtime tests; time-bounded subprocess behavior; explicit key-source status, authenticated source binding and intentional migration remain open. |
| PIN → persisted unlock envelope | `ffi/pin.rs` uses an Argon2-derived secret bound to account/server/key material, verifies the master password at enrollment and enforces an application attempt limit. | An attacker holding the file key plus copied persistent PIN envelope can guess a weak PIN offline; the application attempt limit is not an offline defense. Prefer session-only PIN/require master password after restart pending stronger OS-backed protection. |
| Server/network → vault writes | Official SDK crypto, no Identity redirects, bounded self-hosted address handling and uncertain-write reconciliation are implemented. Pending-write/revocation cache tests exercise fail-closed behavior. | Real representative servers, double-client conflicts, process crashes, revocation/key rotation, cancellation and recovery require fault-injected integration evidence. |
| Export/download → user filesystem | Exports are sensitive files; JSON/CSV scopes differ, and decrypted attachments are plaintext destination files. | Encrypted export restoration into a separate profile/account, supported field fidelity and filesystem failure behavior remain release gates. Exports omit attachment contents, organization vaults and trash. |
| Source → artifact → update | Firefox publication checks current main tip, committed manifest version, clean source and exact payload transformation; desktop packaging runs regressions on both Firefox and Chromium payloads. `test-extension-release.py` includes stale-source/resource, permission and version negative cases. | Actual signing identities, AMO update/review, Windows signing, macOS notarization, reproducible artifact/attestation verification and safe rollback remain external/implementation gates. |

## Unix recovery and compatibility rules

- The on-disk `BWU1` record format is unchanged in this patch; there is no automatic key migration or re-encryption during reads.
- An existing safe `.master.key` remains the selected write key even if Secret Service later appears. Legacy mixed-key records can be read by authenticated trial of the existing file/keyring keys, without creating either key. Mixed historical profiles still require an explicit migration design; this is not authenticated per-record source binding.
- If a key is unavailable, records stay unreadable but preserved. Restore the original key/keyring, or explicitly resync/re-enroll using normal authenticated flows. Do not delete the whole profile/key to repair one record.
- New empty Unix profiles may still use a 0600 file key when Secret Service is unavailable. This is a **weaker fallback**, not an OS keyring, and is not suitable for claiming strong persistent-PIN protection against profile theft. This patch prevents a *previously protected existing profile* from generating a replacement key during an outage; it does not eliminate the new-profile fallback.
- Full profile backups must preserve keys and all relevant record families securely. A normal vault export is not a full application-profile backup. Never commit these files or attach them to issues.

## Secret lifetime and privacy limits

Lock/account change clears displayed secrets and pending approval input; Rust sensitive buffers and abandoned card/identity payload strings are zeroized on drop. This reduces residual copies but cannot guarantee erasure of every allocator, SDK, OS, browser/JS, GPU or serialization copy. A webpage receiving an approved fill can read that value; HTTP consent is not transport encryption. Website icon requests disclose hostnames to the configured icon service. Clipboard ownership cleanup cannot be guaranteed after forced termination or OS denial.

## Explicit release blockers

Independent review; verified private vulnerability reporting; unresolved legacy FIDO advisory reachability/mitigation; native keyring/source/PIN guarantees; fault and full restore drills; installed daily browser flow; GPUI IME/accessibility/native lifecycle tests; sustained whole-product resource measurements and matched controls; trusted source-bound release/update/migration verification. None is closed merely by adding this document or passing a synthetic suite.
