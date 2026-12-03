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
- Extension security regressions: **14 passed**, including origin/frame binding, late responses after account switches, HTTP consent, opaque sandbox rejection, and refusing to report a fill when no eligible control was written.
- Both Rust workspaces: formatting checks and Clippy with `-D warnings` passed.
- An additional attempt to run the ignored isolated Windows clipboard transaction test was blocked by OS error 5 when creating its private window station. It did not touch the user's clipboard and is not counted as a passed test.
- `node --check` passed for background, content, and popup scripts.
- Extension packaging/signature self-test passed. The generated Chromium ID matched the pinned public key.
- Playwright with real DOM and native confirmation dialogs verified HTTPS fill, HTTP cancellation/acceptance, and opaque sandbox rejection. It also verified that synthetic badge/item clicks send no fill request while a trusted mouse click still works. The extension runtime was mocked and all credentials were synthetic; there were no page errors.
- Initial optimized Windows executable built successfully; SHA-256: `5689ADA172793D2D9B97C02560495054C75138E7E04DDA58A70A786A59F2CC77`.
- Final optimized native build at implementation revision `615f61d0ac88f69ab57d1bd3d218213a62a7a3f6` passed the same Windows tests, formatting, and strict Clippy checks and was installed successfully. Desktop and native-host SHA-256: `0F1710B687F8176FAB7F3EBF21E776CCE51ADF5E0BF6E4AE1CDC2F725D686E68`. The app window responded, package registration remained valid, and a real native-host `get_status` RPC returned a locked session with the account-binding field present. Packaged and installed extension script hashes match the final source. Existing browser extension contexts still require a reload.

These results do not exercise a real cloud account, all browser versions, or Linux/macOS runtime behavior. Local LSP coverage was unavailable for Rust; successful compiler/tests/Clippy provide the verification above.

Local detailed logs and the OSV responses are under the ignored `work/security-20261203-*` paths.

## Remaining dependency findings

The final OSV scan queried **932** unique crates.io package/version pairs across both lockfiles, with no query errors. There are still **17 package/version matches**; this count includes maintenance notices and dependencies enabled only for other targets or test features, so it must not be interpreted as 17 exploitable production flaws.

- `crypto-bigint 0.5.5`: `RUSTSEC-2026-0387`, timing behavior in some operations intended to be constant-time. It is present through `p256 0.13.2` / `elliptic-curve 0.13.8` in the upstream FIDO/passkey dependency chain. The advertised fixed major version cannot replace 0.5.5 without migrating its dependents. This remains unresolved.
- `git2 0.20.4`: `RUSTSEC-2026-0183` / `RUSTSEC-2026-0184`. Confirmed in the Windows tree when `test-support` is enabled, through `gpui_util`; absent from the normal Windows release tree. This does not remove the test-tooling exposure.
- Maintenance notices remain for async-std, chrono, instant, paste, pin-utils, proc-macro-error2, rustls-pemfile, rustybuzz, ttf-parser, and some Linux D-Bus dependencies. They require upstream tracking rather than blind major-version substitutions.

## Official references for continued review

- [Bitwarden browser autofill guidance](https://bitwarden.com/help/auto-fill-browser/): warn before filling an HTTPS login on HTTP or filling untrusted frames; page-load autofill is off by default.
- Bitwarden clients source reviewed at revision [`534caad1dccfb86b767feb99165e7378b3ad4f36`](https://github.com/bitwarden/clients/commit/534caad1dccfb86b767feb99165e7378b3ad4f36), especially `apps/browser/src/autofill/services/autofill.service.ts` and `insert-autofill-content.service.ts`.

The references describe upstream behavior. The additional extension changes now:

- Prompt before filling on any HTTP page. This is intentionally broader than the upstream HTTPS-item downgrade check because the current lightweight item projection does not retain all URI schemes. HTTPS pages do not prompt.
- Reject opaque sandbox origins both in browser-provided sender metadata and in the content script, including when the visible URL appears to match.
- Require trusted user input for inline fill, generation, unlock, launch, and save actions.
- Report fill failure if no eligible control was actually written. Background fill then avoids copying TOTP for a failed destination.

The reviewed official SDK lockfile at revision [`6d00b81c4353b70b75c924d0ab1de3a5277a6faa`](https://github.com/bitwarden/sdk-internal/commit/6d00b81c4353b70b75c924d0ab1de3a5277a6faa) still contains `crypto-bigint 0.5.5`, `elliptic-curve 0.13.8`, and `p256 0.13.2`. Its newer versions coexist with the older FIDO/passkey chain; updating one top-level version would not by itself remove the finding. This is evidence for tracking an upstream migration, not evidence that the advisory is harmless.

## Integration with remote changes

Merged six existing remote commits for native Unix builds, macOS shortcuts/xattrs, and Windows cache-restoration tests. Preserved their target-specific GPUI features, native non-Windows clipboard API, and profile paths. Adapted browser clipboard RPC to the shared `copy_in` API. After the merge, the same **191 GPUI / 138 core** test totals and both strict Clippy checks passed again. The first Linux CI run exposed a Windows-only gate on the SDK desktop key-envelope restore method now used by Unix PIN unlock; widened that gate to native Windows/Unix and made the Windows-only zeroization import conditional. The macOS package job also exposed a redundant Unix-wide `x11-clipboard` dependency that calls Linux `pipe2`; removed it and the unused direct `sha2` dependency. The shared clipboard API already delegates to GPUI's platform-specific implementation. A subsequent Linux run passed all **126** core tests, then strict Clippy caught Windows-only Hello accessors and native passkey entry points compiled without a caller. Restricted those to Windows, retained portable passkey crypto unit tests on Unix, and adopted `as_chunks::<2>()` for fixed-size key decoding. The next Linux run passed core Clippy and reached desktop tests; updated two Windows-specific expectations to check each platform's actual tray defaults and caption regions, retaining the hit-test coordinates/repaint assertions. The CI step runs Clippy even when tests fail and still fails if either check fails. That exposed two additional Unix diagnostics: imports used only by the Windows native-memory probe and a nested conditional in the Unix desktop launcher. Narrowed the imports to Windows tests and combined the launch conditions without changing their behavior. Corrected the caption regression to check Windows Min/Max/Close regions only on Windows; on Unix it checks the shared drag region and that the account button does not start a drag. Both locked/unlocked states and repeated repaint checks remain covered. The preceding assumption that all former Windows caption coordinates were draggable on Unix was incorrect.

The first installed executable's hash above records the initial replacement. A later optimized rebuild includes the merged platform changes; the local `installed.json` records the final installed hash and rollback directory. Extension files must be reloaded by already-running browser contexts before their updated code takes effect.
