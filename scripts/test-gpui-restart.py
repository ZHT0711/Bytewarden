"""Run the GPUI login, restored-session and offline-only tests in separate processes."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    if sys.platform != "win32":
        raise SystemExit("This integration test needs Windows protected storage.")
    with tempfile.TemporaryDirectory(prefix="bytewarden-restart-") as temp:
        root = Path(temp)
        fixture = root / "fixture.json"
        port = root / "port"
        cache = root / "cache"
        cache.mkdir()
        env = dict(os.environ, BYTEWARDEN_PROFILE_DIR=str(root / "profile"),
                   BYTEWARDEN_TEST_DEVELOPER_FIXTURE="1",
                   BYTEWARDEN_FIXTURE_OUTPUT=str(fixture))
        subprocess.run(["cargo", "test", "--locked", "-p", "bytewarden-core", "--lib",
                        "write_synthetic_ui_fixture", "--", "--ignored"],
                       cwd=ROOT, env=env, check=True)
        server = subprocess.Popen([sys.executable, "tests/fixture_server.py", "--fixture",
                                   str(fixture), "--port-file", str(port)], cwd=ROOT)
        try:
            for _ in range(100):
                if port.exists() or server.poll() is not None:
                    break
                time.sleep(0.1)
            env["BYTEWARDEN_TEST_FIXTURE_PORT"] = port.read_text().strip()
            for phase in ("login", "resume", "offline"):
                if phase == "offline":
                    # Clone the synthetic snapshot without its protected session.
                    offline = root / "offline"
                    shutil.copytree(cache, offline, ignore=shutil.ignore_patterns("*.tokens"))
                    cache = offline
                env.update(BYTEWARDEN_TEST_AUTH_CACHE=str(cache), BYTEWARDEN_TEST_AUTH_PHASE=phase)
                print(f"Testing {phase}", flush=True)
                result = subprocess.run([
                    "cargo", "test", "--locked", "--manifest-path", "apps/Bytewarden.Gpui/Cargo.toml",
                    "--features", "test-support", "online_and_offline_login_use_the_gpui_form",
                    "--", "--ignored", "--test-threads=1"], cwd=ROOT, env=env,
                    stdout=subprocess.PIPE, check=False)
                sys.stdout.buffer.write(result.stdout)
                result.check_returncode()
                if b"1 passed" not in result.stdout:
                    raise RuntimeError(f"GPUI {phase} test did not run")
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
