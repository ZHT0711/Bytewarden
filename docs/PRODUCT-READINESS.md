# Bytewarden product-readiness work

This is the implementation and acceptance ledger for the user's 2026-12-06 request to improve Bytewarden across **security, reliability, daily usability, total resource use, and trustworthy open-source delivery**. It preserves all five areas from the preceding assessment. Passing one test suite, adding documentation, or making the extension build is not completion of the whole effort.

The active desktop is GPUI with the shared Rust core. WinUI and Tauri evidence is explicitly legacy evidence, not proof of current GPUI behavior. No production credentials or vault data are used in automation. Existing user worktrees and their uncommitted changes are preserved.

## Baseline and evidence rules

- Starting implementation commit: `fd8d775c616db981c53fa8782f772ddb79137770` (Firefox security PR), based on main `ca0515188567873ff4a14fa2d81f9ed8696cf2bf`.
- Initial prepared work was on `feat/product-readiness-20261206`. This first hardening implementation is isolated on `fix/readiness-native-20261206` in an external worktree; original prepared/user worktrees are preserved.
- Every verification records the source commit/tree, actual artifact digest, environment, fixture digest, named checks, and a precise scope. Local logs stay outside Git; durable public results contain no secrets.
- `ignored`, skipped, mocked, blocked, or unresponsive checks are not successful end-to-end verification.
- Build output and short idle sampling do not establish long-term resource usage. UI automation readiness is not a display frame or physical IME latency.
- Existing dependency advisories are evaluated by version, target, features, reachability, and mitigation; notices are not all counted as exploitable vulnerabilities. Upstream presence is not an exemption.
- Final release readiness is unproven until every acceptance item below has matching evidence. Independent review and platform trust/signing require actual external evidence, not self-certification.

## Acceptance ledger

| ID | Required improvement | Acceptance evidence | State |
| --- | --- | --- | --- |
| SEC-01 | Deliver the existing extension fixes and desktop browser-authorization race fixes on one default source line | Source and packaged-extension regressions; desktop late-result/account/lock/approval tests; main and release source match | Pending |
| SEC-02 | Document and enforce the actual threat model, including local OS boundaries, browser/IPC trust, secret lifetime, HTTP consent, and network privacy | Threat-model-to-code/test mapping; a review by someone not responsible for implementation; findings closed or explicitly release-blocking | Pending |
| SEC-03 | Harden cross-platform local protection and persistent PIN behavior without silent downgrades or lost caches | Key-source binding, keyring loss/recovery/migration and file-attack regressions; native Unix/Windows verification; explicit protection status | Pending |
| SEC-04 | Keep a release-aware dependency/security maintenance gate | Both locked Rust graphs reviewed; production/dev/target findings separated; CI scan and time-bounded tracked exceptions; secret push protection | Pending |
| REL-01 | Safely handle uncertain writes, concurrent edits, cancellation, crashes, revocation, key rotation, and corrupt persistence | Fault-injected real SDK/server tests, process-restart recovery, confirmed server counts and no duplicate submissions | Pending |
| REL-02 | Make backup scope unambiguous and verify recovery, including unsupported/lossy data | Encrypted backup restore into a separate account/profile; preserved supported fields; explicit attachment/org/trash limitations; no overwrite or silent loss | Pending |
| UX-01 | Make installation, self-hosted sign-in, extension connection, fill/save/update, reconnect, lock, and reboot a coherent daily flow | Installed supported browser/desktop package, synthetic accounts on representative real server implementations, actual webpage interaction and normal restart | Pending |
| UX-02 | Validate current GPUI input/focus/layout/accessibility and native clipboard lifecycle | Actual native window checks for Chinese IME, keyboard, DPI/narrow layout, accessibility, clipboard contention/replacement/lock/exit in an isolated test environment | Pending |
| PERF-01 | Measure and improve current GPUI and extension latency and scaling | Matching release controls and 100/1,000/10,000 SDK-encrypted entries; actual presented/input evidence, search/edit/sort/lock/reconnect; multi-tab/multi-browser total cost | Pending |
| PERF-02 | Establish sustained idle, startup, and peak-memory behavior for the whole product | Cold/warm startup; foreground/background/tray/locked sustained samples; desktop + native-host + browser delta including GPU; repeated transitions, sync/snapshot/large attachments; matched official comparison | Pending |
| SHIP-01 | Bind audited source, tested payload, signed packages, and default update channel | Clean CI build from exact source; package contents and signatures/attestations verified; Windows signing and macOS Developer ID/notarization where distributed; Firefox signed update tested | Pending |
| SHIP-02 | Verify safe update, migration, and recovery/rollback | Version/source binding, authenticated download, reject invalid update metadata/payload, compatible data migration and recovery without losing user data | Pending |
| OPEN-01 | Make maintenance and support truthful and sustainable | Security/private-report policy, contribution/build guide, changelog, target/support matrix, third-party source/patch notices; clear GPUI versus legacy status; unmeasured performance claims removed | Pending |

## Implementation order

1. Recheck and integrate the existing Firefox and desktop security fixes, preserving original worktrees. Add the missing authorization regressions before publishing.
2. Harden local storage/key handling and failure/recovery paths with negative controls and process/server tests. Add security maintenance and delivery gates alongside the code.
3. Finish and verify the installed daily flow and GPUI native lifecycle/input/accessibility coverage. Fix issues exposed by these tests rather than replacing them with mocked checks.
4. Capture current-product baseline and matched controls; implement evidence-led resource/latency improvements. Measure the complete process set and sustained behavior, not only one algorithm.
5. Produce, verify, and deliver a coherent release/update path and complete independent review. Audit the entire ledger against the actual artifacts and external state.

## Security/performance invariants

- Do not weaken KDF parameters, bypass authentication/reprompt/organization permissions, or retain additional plaintext to meet a resource target.
- Lock, account switch, disconnect, disabling browser integration, approval cancellation/replacement, and shutdown invalidate previously authorized asynchronous results.
- No unknown write is automatically retried as a new write. A rejected local transaction does not imply a rejected server write.
- Clipboard cleanup never removes a later owner's content, and an OS-denied cleanup is reported accurately rather than promised as guaranteed.
- A keyring failure must not create a new unrelated key while reading an existing encrypted record, or silently turn a strong protection choice into weak persistent PIN protection.
- No real user's running unlocked session, browser profile, clipboard, or production vault is touched by automated tests.

## First hardening increment — 2026-12-06

Implemented on top of the complete Firefox 0.2.3 source (`fd8d775`):

- Carry forward the prepared GPUI browser-approval fixes and add bridge-generation invalidation. Results are checked after decryption/authorization; cancelled approval IDs cannot satisfy new prompts. Account view clearing and stopping/re-enabling integration invalidate old access. Six isolated GPUI regression functions are added; their native CI outcome must be recorded before declaring them verified.
- Unix reads no longer create keys; existing protected record families block replacement creation and file-key fallback on an outage. Existing safe file keys are preserved when a keyring appears; legacy mixed records can try existing keys by authenticated decryption without rewriting. Key files use no-follow descriptor validation and no-clobber creation. A failed decrypt no longer deletes recovery data on Windows/Unix. Seven Unix synthetic regression functions are added; native Unix outcome is pending.
- Firefox publication now refuses non-main-tip/dirty source and manifest-version overrides. It verifies packaged bytes and permitted manifest transformations before sending anything to AMO. Desktop Windows/Linux packaging verifies and runs the same regressions on both Firefox and Chromium staged payloads. Eleven publication/payload regression tests cover stale source, old popup resources, added files, permissions, update URL and pinned unpacked key.
- Publish the implementation-owned threat model/reporting limitations and remove unmeasured extension memory/latency and universal-Linux support guarantees. A working private report channel and independent review are still unverified.

Fast local evidence: 11 release-policy tests passed; 27 AMO-staged extension security regressions passed; staged manifest/resource verification passed; Rust formatting passed in the external worktree. These are scoped checks, not installed-browser/native/runtime or sustained performance results. Local LSP probes timed out/unavailable and Python Ruff was not installed; no clean-LSP or Ruff claim is made. Native CI is running on the exact committed source. The first Linux run (`47615308133`, source `a24271c`) rejected a reused, non-Copy AES-GCM `Payload`; the recovery trial now constructs a new borrowed view instead of reusing the moved value. First-run Windows GPUI test and strict-Clippy steps passed, but those steps do not establish Unix correctness or package completion. Corrected source `e4d6d6c2d32adb96d83864bf2cc8a307aa755c65` was rechecked on 2026-12-06: Linux `47615790405`, Windows `47615790451` and four-platform packages `47615790510` all completed successfully. Linux core: 133 passed/5 ignored; Linux GPUI: 189 passed; Windows core debug and release: 138 passed/5 ignored; Windows GPUI: 197 passed/3 ignored. The seven Unix and six browser-approval tests appear by name as passed. Staged Firefox and Chromium each passed 27 security regressions; 11 release-policy tests passed. Both Linux package targets passed the isolated Xvfb survival smoke test; macOS targets compiled/packaged but did not run a window smoke test. Ignored tests and real browser/keyring/device checks remain unverified. Main remains `ca05151`; this increment is not default-line or installed-product completion.

All acceptance rows above remain open: SEC-01 is not complete until the default/release line is integrated and verified; SEC-03 still needs authenticated key-source binding, explicit new-profile fallback/PIN UI policy and native migration/recovery; real servers/browser/device/long-term resource and trusted signing/update gates are not replaced by these changes. No application/profile/vault/clipboard or credentials are changed by this increment.

## Second hardening increment — authenticated Unix source and non-destructive reads

- New Unix writes use `BWU2`, with the format/key-source header authenticated alongside account entropy. Reads use only the selected file or keyring source, even when the other source has identical key bytes. Truncated/unknown headers are rejected before key lookup; authentication failures never switch sources. Existing `BWU1` file, keyring-only and mixed-source records retain read-only compatibility with no key creation or record rewriting.
- Split descriptor-validated file-key reads from source selection. A keyring-bound `BWU2` record is independent of unrelated/unsafe file keys; a file-bound record never queries Secret Service.
- Reject oversized records, record symlinks and unexpected directories without deleting their recovery paths. Unix opens add no-follow/non-blocking flags and descriptor size/type checks.
- Eight new Unix tests cover equal-key source tampering, missing sources, unrelated unsafe files, malformed headers, legacy compatibility and nonce/tag tampering; three recovery-path regressions cover oversized records, directories and Unix symlinks. Add the isolated local-cache suite to all four Unix package runners; these tests use a synthetic keyring and do not verify native service enrollment.
- **Migration/rollback remains a release blocker:** old `BWU1`-only binaries cannot read `BWU2`. This candidate is not installed and no real profile is upgraded. Complete protected-profile backup and separate-profile restoration/rollback must be verified before distribution; reading legacy records never migrates them. File fallback, persistent PIN policy/UI, native keyring timeout/status and explicit intentional migration remain open.

Verification of this increment must use its own exact source, not the earlier `e4d6d6c` green runs. Local release-policy/extension suites passed (11/27); Rust LSP was inconclusive, not clean. Native/source-bound CI outcomes are pending. All acceptance ledger rows remain open.

## External verification

External services, certificate identities, store review, and independent reviewers are checked when needed. Missing availability is not silently converted to an optional requirement. No purchased service, credential sharing, or fabricated approval is used to satisfy a gate. Unfinished external gates remain unfinished while implementation and other verification continue.
