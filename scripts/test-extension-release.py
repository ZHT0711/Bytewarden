#!/usr/bin/env python3
import copy
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("verify-extension-release.py")
spec = importlib.util.spec_from_file_location("release_checks", SCRIPT)
assert spec is not None and spec.loader is not None
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
ROOT = SCRIPT.parent.parent


class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.extension = self.repo / "apps/Bytewarden.Extension"
        shutil.copytree(ROOT / "apps/Bytewarden.Extension", self.extension,
                        ignore=shutil.ignore_patterns("dist", "*.zip", "*.xpi", "*.crx", "__pycache__"))
        self.payload = self.repo / "payload"
        self.payload.mkdir()
        for name in ["background.js", "content.js", "popup.js", "popup.html", "popup.css"]:
            shutil.copyfile(self.extension / name, self.payload / name)
        shutil.copytree(self.extension / "icons", self.payload / "icons")
        self.manifest = json.loads((self.extension / "manifest.json").read_text(encoding="utf-8"))
        self.write_manifest(self.manifest)

    def write_manifest(self, manifest):
        (self.payload / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True,
                                       stderr=subprocess.DEVNULL).strip()

    def init_source(self):
        self.git("init", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Synthetic test")
        self.git("add", "apps")
        self.git("commit", "-m", "synthetic baseline")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")

    def test_current_clean_source_and_exact_version_are_allowed(self):
        self.init_source()
        checks.verify_source(self.repo, self.manifest["version"])

    def test_unintegrated_or_stale_source_is_rejected(self):
        self.init_source()
        self.git("checkout", "-b", "unintegrated")
        self.git("commit", "--allow-empty", "-m", "synthetic change")
        with self.assertRaises(ValueError):
            checks.verify_source(self.repo, self.manifest["version"])

    def test_version_override_is_rejected(self):
        self.init_source()
        with self.assertRaises(ValueError):
            checks.verify_source(self.repo, "999.0")

    def test_dirty_source_is_rejected(self):
        self.init_source()
        (self.extension / "popup.js").write_text("synthetic modified source", encoding="utf-8")
        with self.assertRaises(ValueError):
            checks.verify_source(self.repo, self.manifest["version"])

    def test_amo_payload_matches_source(self):
        checks.verify_payload(self.extension, self.payload, "firefox-amo")

    def test_bad_or_missing_manifest_fails_closed(self):
        for value in ["{", "[]", "null"]:
            (self.payload / "manifest.json").write_text(value, encoding="utf-8")
            with self.assertRaises(ValueError):
                checks.verify_payload(self.extension, self.payload, "firefox-amo")
        (self.payload / "manifest.json").unlink()
        with self.assertRaises(ValueError):
            checks.verify_payload(self.extension, self.payload, "firefox-amo")

    def test_old_popup_resource_is_rejected(self):
        (self.payload / "popup.js").write_text("synthetic old popup", encoding="utf-8")
        with self.assertRaises(ValueError):
            checks.verify_payload(self.extension, self.payload, "firefox-amo")

    def test_extra_payload_file_is_rejected(self):
        (self.payload / "extra.js").write_text("synthetic extra", encoding="utf-8")
        with self.assertRaises(ValueError):
            checks.verify_payload(self.extension, self.payload, "firefox-amo")

    def test_permission_changes_are_rejected(self):
        changed = copy.deepcopy(self.manifest)
        changed["permissions"].append("history")
        self.write_manifest(changed)
        with self.assertRaises(ValueError):
            checks.verify_payload(self.extension, self.payload, "firefox-amo")

    def test_self_hosted_update_url_requires_https(self):
        changed = copy.deepcopy(self.manifest)
        changed["browser_specific_settings"]["gecko"]["update_url"] = "http://example.invalid/updates.json"
        self.write_manifest(changed)
        with self.assertRaises(ValueError):
            checks.verify_payload(self.extension, self.payload, "firefox")
        changed["browser_specific_settings"]["gecko"]["update_url"] = "https://example.invalid/updates.json"
        self.write_manifest(changed)
        checks.verify_payload(self.extension, self.payload, "firefox")

    def test_chromium_transformation_requires_pinned_key(self):
        changed = copy.deepcopy(self.manifest)
        changed.pop("browser_specific_settings", None)
        changed.get("action", {}).pop("theme_icons", None)
        changed["background"] = {"service_worker": "background.js"}
        changed["minimum_chrome_version"] = "116"
        ids = json.loads((self.extension / "extension-ids.json").read_text(encoding="utf-8"))
        changed["key"] = ids["chromiumPublicKey"]
        self.write_manifest(changed)
        checks.verify_payload(self.extension, self.payload, "chromium")
        changed["key"] = "synthetic wrong key"
        self.write_manifest(changed)
        with self.assertRaises(ValueError):
            checks.verify_payload(self.extension, self.payload, "chromium")


if __name__ == "__main__":
    unittest.main()
