# Bytewarden Agent & Contributor Guide

This guide covers the repository-wide Rust toolchain policy, local pre-commit guardrails, and CI-aligned verification commands. For WinUI-specific development instructions, see `apps/Bytewarden.WinUI/AGENTS.md`.

## Rust Toolchain

The repository pins its Rust toolchain in `rust-toolchain.toml` (including the `rustfmt` and `clippy` components) so local builds and GitHub Actions workflows use the exact same compiler version.

- Check the active toolchain resolved by `rustup`:

  ```bash
  rustup show active-toolchain
  rustc --version
  ```

- **Upgrading Rust**: Update `channel` in `rust-toolchain.toml` in a dedicated pull request, run the formatting, test, and strict Clippy commands below across both workspaces, and fix any new Clippy lints before merging.

## Pre-Commit Hooks

This repository uses the [`pre-commit`](https://pre-commit.com/) framework (`.pre-commit-config.yaml`) to catch merge conflict markers, trailing whitespace, invalid YAML/JSON, and Rust formatting drift before commits reach CI.

Install and enable the hooks locally:

```bash
pre-commit install
```

Run all configured hooks across the entire repository:

```bash
pre-commit run --all-files
```

The hooks run fast checks only and work on Windows PowerShell, Linux, and macOS. Remote CI checks remain mandatory.

## Local Verification Commands (CI Parity)

Run these commands from the repository root to match `.github/workflows/linux.yml` and `.github/workflows/windows.yml`:

### Core workspace (`bytewarden-core`)

```bash
cargo fmt --all -- --check
cargo test --locked -p bytewarden-core
cargo clippy --locked -p bytewarden-core --all-targets -- -D warnings
```

### GPUI desktop workspace (`apps/Bytewarden.Gpui`)

```bash
cargo fmt --manifest-path apps/Bytewarden.Gpui/Cargo.toml --all -- --check
cargo test --locked --manifest-path apps/Bytewarden.Gpui/Cargo.toml --features test-support
cargo clippy --locked --manifest-path apps/Bytewarden.Gpui/Cargo.toml --all-targets --features test-support -- -D warnings
```

### Browser extensions

```bash
node --check apps/Bytewarden.Extension/background.js
node --check apps/Bytewarden.Extension/content.js
node --check apps/Bytewarden.Extension/popup.js
node --test scripts/test-extension-security.mjs
python3 scripts/test-extension-release.py
```
