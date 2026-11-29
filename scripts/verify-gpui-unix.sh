#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" == Linux && "${1:-}" != --session ]]; then
  exec dbus-run-session -- bash "$0" --session
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
work=$(mktemp -d)
server_pid=
original_keychain=
original_search_list=()
keychain=
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [[ -n "$keychain" ]]; then
    if [[ -n "$original_keychain" ]]; then
      security default-keychain -d user -s "$original_keychain" >/dev/null 2>&1 || true
    fi
    security list-keychains -d user -s "${original_search_list[@]}" >/dev/null 2>&1 || true
    security delete-keychain "$keychain" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export BYTEWARDEN_TEST_AUTH_CACHE="$work/cache"
mkdir -m 700 "$BYTEWARDEN_TEST_AUTH_CACHE"
if [[ "$(uname -s)" == Linux ]]; then
  export HOME="$work/home" XDG_DATA_HOME="$work/data" XDG_RUNTIME_DIR="$work/runtime"
  mkdir -m 700 "$HOME" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR"
  printf '%s' 'synthetic-test-keyring' | gnome-keyring-daemon --unlock --components=secrets >/dev/null
else
  original_keychain=$(security default-keychain -d user | sed -E 's/^[[:space:]]*"(.+)"[[:space:]]*$/\1/')
  keychain_search_list=$(security list-keychains -d user)
  while IFS= read -r entry; do
    [[ -z "$entry" ]] || original_search_list+=("$entry")
  done < <(printf '%s\n' "$keychain_search_list" | sed -E 's/^[[:space:]]*"(.+)"[[:space:]]*$/\1/')
  keychain="$work/bytewarden-test.keychain-db"
  security create-keychain -p synthetic-test-keyring "$keychain"
  security set-keychain-settings "$keychain"
  security unlock-keychain -p synthetic-test-keyring "$keychain"
  security list-keychains -d user -s "$keychain"
  security default-keychain -d user -s "$keychain"
fi

# Use the same pinned public SDK state and loopback server as the Windows suite.
BYTEWARDEN_FIXTURE_OUTPUT="$work/fixture.json" \
  cargo test --locked -p bytewarden-core write_synthetic_ui_fixture -- --ignored
python3 -u tests/fixture_server.py --fixture "$work/fixture.json" --port-file "$work/port" > "$work/server.log" &
server_pid=$!
for _ in {1..80}; do
  [[ -s "$work/port" ]] && break
  if ! kill -0 "$server_pid" 2>/dev/null; then
    cat "$work/server.log"
    exit 1
  fi
  sleep 0.25
done
test -s "$work/port"
export BYTEWARDEN_TEST_FIXTURE_PORT=$(cat "$work/port")
manifest=apps/Bytewarden.Gpui/Cargo.toml
cargo test --locked --release --manifest-path "$manifest" browser_bridge::unix_socket::tests
BYTEWARDEN_TEST_PHASE=seed \
  cargo test --locked --release --manifest-path "$manifest" unix_restart_offline_vault -- --ignored

# The second process must open the cached vault with no server listening.
kill "$server_pid"
wait "$server_pid" 2>/dev/null || true
server_pid=
BYTEWARDEN_TEST_PHASE=offline \
  cargo test --locked --release --manifest-path "$manifest" unix_restart_offline_vault -- --ignored
