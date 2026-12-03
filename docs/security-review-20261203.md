# Security changes and verification — 2026-12-03

The GPUI desktop client remains a preview. This review covers self-hosted address handling, keyboard navigation, authentication redirects, extension/native messaging, domain matching, and selected dependencies. It is not a certification or a claim that all vulnerabilities have been eliminated.

## Implemented

- Add `https://` when a self-hosted address has no scheme, preserving ports and deployment paths. Normalize on blur, keyboard traversal, and login submission. Keep existing rejection of remote plaintext HTTP, credentials in URLs, and invalid server endpoints.
- Mark input focus handles as Tab stops. Test forward/backward navigation, hidden fields in cloud login, and verification-only input traversal.
- Disable automatic redirects in the SDK Identity client. Local HTTP regression fixtures cover 301/302/303/307/308 without forwarding authentication bodies to the redirect target.
- Bind extension fill and save requests to the browser-provided tab, frame, and URL. Recheck the destination origin in the content script before touching the form. Discard pending responses on lock/account changes.
- Restrict native RPC from content scripts. Route sensitive clipboard writes through the desktop clipboard implementation; report failures rather than falling back to an unmanaged browser clipboard.
- Reuse the Bitwarden passkey SDK's embedded public suffix list, including private suffixes, to prevent matching distinct tenants such as `alice.github.io` and `bob.github.io`.
- Upgrade `curve25519-dalek` to 5.1.0, `rqrr` to 0.11.0, `lru` to 0.18.5, `taffy` to 0.9.2, and its `grid` dependency to 1.0.1 where applicable.
- Add the extension security regressions to Windows and Linux CI.

No periodic security scan, new resident scanner, or background polling was introduced by these changes. This is an implementation observation; a controlled CPU/memory comparison has not yet been completed.

## Local verification

On Windows x64 with the locked dependencies:

- GPUI tests: **191 passed**, 3 explicitly ignored.
- Core tests: **138 passed**, 5 explicitly ignored; the separate native-login integration test was also ignored because its fixture server was not running.
- Extension security regressions: **9 passed**, including origin/frame binding and late responses after account switches.
- Both Rust workspaces: formatting checks and Clippy with `-D warnings` passed.
- `node --check` passed for background, content, and popup scripts.
- Extension packaging/signature self-test passed. The generated Chromium ID matched the pinned public key.
- Optimized Windows executable built successfully; SHA-256: `5689ADA172793D2D9B97C02560495054C75138E7E04DDA58A70A786A59F2CC77`.

These results do not exercise a real cloud account, all browser versions, or Linux/macOS runtime behavior. Local LSP coverage was unavailable for Rust; successful compiler/tests/Clippy provide the verification above.

Local detailed logs and the OSV responses are under the ignored `work/security-20261203-*` paths.

## Remaining dependency findings

The final OSV scan queried **933** unique crates.io package/version pairs across both lockfiles, with no query errors. There are still **17 package/version matches**; this count includes maintenance notices and dependencies enabled only for other targets or test features, so it must not be interpreted as 17 exploitable production flaws.

- `crypto-bigint 0.5.5`: `RUSTSEC-2026-0387`, timing behavior in some operations intended to be constant-time. It is present through `p256 0.13.2` / `elliptic-curve 0.13.8` in the upstream FIDO/passkey dependency chain. The advertised fixed major version cannot replace 0.5.5 without migrating its dependents. This remains unresolved.
- `git2 0.20.4`: `RUSTSEC-2026-0183` / `RUSTSEC-2026-0184`. Confirmed in the Windows tree when `test-support` is enabled, through `gpui_util`; absent from the normal Windows release tree. This does not remove the test-tooling exposure.
- Maintenance notices remain for async-std, chrono, instant, paste, pin-utils, proc-macro-error2, rustls-pemfile, rustybuzz, ttf-parser, and some Linux D-Bus dependencies. They require upstream tracking rather than blind major-version substitutions.

## Official references for continued review

- [Bitwarden browser autofill guidance](https://bitwarden.com/help/auto-fill-browser/): warn before filling an HTTPS login on HTTP or filling untrusted frames; page-load autofill is off by default.
- Bitwarden clients source reviewed at revision [`534caad1dccfb86b767feb99165e7378b3ad4f36`](https://github.com/bitwarden/clients/commit/534caad1dccfb86b767feb99165e7378b3ad4f36), especially `apps/browser/src/autofill/services/autofill.service.ts` and `insert-autofill-content.service.ts`.

The references describe upstream behavior. They do not imply all upstream protections have already been implemented in this preview.
