# Security policy

Bytewarden is an independent, early development preview. It has **not undergone a verified independent security audit** and must not be your only client or backup for important credentials. Passing CI is not security certification.

## Reporting a suspected vulnerability

Do not post passwords, vault exports, access/refresh tokens, cookies, private keys, recovery codes, sensitive crash dumps, or a working exploit involving another person's account in a public issue.

Use the repository's **Security → Advisories → Report a vulnerability** private-report option if GitHub offers it: <https://github.com/ZHT0711/Bytewarden/security/advisories>. If that option is unavailable, open a public issue containing **only a request for a private reporting channel**, with no vulnerability details or sensitive data. A verified private contact and response-time commitment are still a release-readiness requirement; this document does not claim either is already configured.

For ordinary non-sensitive bugs, include the source commit/package version, OS/browser version, synthetic reproduction steps, and expected/actual behavior. Do not contact official Bitwarden support about Bytewarden.

## Supported line and disclosure

- GPUI + the shared Rust core + the browser extension are the active development line.
- WinUI and historical Tauri work are legacy/reference implementations, not separately certified full-parity products.
- No stable security-supported version or guaranteed patch SLA is currently declared. A discovered issue affecting a distributed preview must be evaluated for all affected channels, not just fixed in an unpublished branch.
- New Firefox submissions must use the current default source tip and its committed manifest version, and must pass source and packaged-resource regressions before AMO submission. A signature/store approval does not itself establish application security.

## Review and known risks

See [threat model](docs/THREAT-MODEL.md), [readiness ledger](docs/PRODUCT-READINESS.md), and [dependency findings](docs/security-review-20261203.md). In particular, the legacy `crypto-bigint 0.5.5` FIDO dependency chain remains unresolved. Unix file-key fallback and persistent PIN have weaker offline boundaries than an OS-backed keyring. Neither upstream use of a dependency nor an isolated passing test makes an outstanding finding harmless.

## Maintainer release checklist

1. Reproduce with synthetic data and determine affected targets/features/source and distributed versions.
2. Add a regression/negative control; avoid leaking reproduction secrets into logs or test artifacts.
3. Validate both locked Rust workspaces and every shipped extension payload. Evaluate dependency findings by production/dev/target reachability, not just raw counts.
4. Obtain review independent of the implementation. Document any unresolved release blockers; do not describe self-review as an independent audit.
5. Bind tested source to published payload, signing identity and update channel. Test recovery/migration before changing stored key formats. Publish a factual advisory and coordinated update when appropriate.
