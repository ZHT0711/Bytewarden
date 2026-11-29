# Third-party notices

## Bitwarden Rust SDK

This application links the Bitwarden `sdk-internal` Rust crates and their transitive SDK dependencies, pinned to commit `56c7617b23501af70221094cdee59e10b2a9d8d2`. The vendored `bitwarden-core` adds an Identity middleware hook for new-device verification, exposes the wrapped keys returned by password login for in-process unlock, and adds an explicit origin-bound HTTP opt-in for loopback services. The loopback transport disables proxies and automatic redirects while preserving the SDK's TLS policy for other clients. This project uses the SDK under GPL-3.0-only. Tests use the SDK's public synthetic accounts and encrypted fixture keys. See [`LICENSE`](LICENSE) and the pinned upstream [license file](https://github.com/bitwarden/sdk-internal/blob/56c7617b23501af70221094cdee59e10b2a9d8d2/LICENSE_GPL.txt).

## EFF long passphrase word list

The SDK's passphrase generator uses the EFF long word list. The list is authored and maintained by the Electronic Frontier Foundation and is available from [EFF Dice-Generated Passphrases](https://www.eff.org/dice). This application consumes the list through the SDK and does not maintain a separate copy.


## Font Awesome Free

The macOS and Linux GPUI packages embed the unmodified Solid font from Font Awesome Free 6.7.2 by Fonticons, Inc. It is distributed under the SIL Open Font License 1.1. The license accompanies the packages and is available in [LICENSE-Font-Awesome.txt](apps/Bytewarden.Gpui/assets/fonts/LICENSE-Font-Awesome.txt).

## xattr

The vendored [xattr 0.2.3](https://crates.io/crates/xattr/0.2.3) preserves the upstream MIT or Apache-2.0 license. The local change uses the native ENODATA code for absent extended attributes on Linux and Android.
