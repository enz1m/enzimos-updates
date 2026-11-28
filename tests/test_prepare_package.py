# SPDX-License-Identifier: MIT
"""prepare_package.py: release update material is staged only when given, and only public."""
import hashlib, json, subprocess, sys, tempfile, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
FPR = "316DD17C64DB52ABEFA9B558AA8B1E969F33214C"


def release(directory):
    """A minimal successful Rust release candidate with two ELF bodies."""
    directory.mkdir()
    artifacts, manifest = {}, {}
    for name in ("enzimos-updates", "enzimos-update-worker"):
        body = b"\x7fELF" + name.encode()
        (directory / name).write_bytes(body)
        artifacts[name] = {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
    for name, body in (("artifacts.json", artifacts), ("summary.json", {"result": "PASS"}), ("source-heads.json", {})):
        (directory / name).write_text(json.dumps(body))
    for path in directory.iterdir():
        manifest[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    (directory / "manifest.json").write_text(json.dumps(manifest))


def public(directory, key="-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"):
    directory.mkdir()
    (directory / "root.json").write_text(json.dumps({"signed": {"_type": "root", "version": 1}, "signatures": []}))
    (directory / "package-signer.asc").write_text(key)
    (directory / "package-signer.fingerprint").write_text(FPR + "\n")


def prepare(work, *extra):
    return subprocess.run([sys.executable, "-I", str(HERE / "prepare_package.py"), "--rust-release", str(work / "release"),
                           "--output", str(work / "out"), *extra], capture_output=True, text=True)


class ReleaseMaterial(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.work = Path(self.temporary.name)
        release(self.work / "release")

    def tearDown(self):
        self.temporary.cleanup()

    def test_without_material_rolling_refresh_is_available_without_tuf_enrollment(self):
        self.assertEqual(prepare(self.work).returncode, 0)
        root = self.work / "out/root"
        self.assertEqual((root / "usr/share/enzimos/updates/rolling-supported").read_text(), "1\n")
        self.assertFalse((root / "usr/share/enzimos/updates/updates.json").exists())
        self.assertFalse((root / "usr/lib/systemd/system/multi-user.target.wants").exists())
        timer = root / "usr/lib/systemd/system/timers.target.wants/enzimos-update-refresh.timer"
        self.assertEqual(str(timer.readlink()), "../enzimos-update-refresh.timer")

    def test_candidate_manifest_binds_all_inputs_before_staging(self):
        manifest_path = self.work / "release/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        for name in ("artifacts.json", "source-heads.json", "summary.json", "enzimos-updates"):
            with self.subTest(name=name):
                manifest_path.write_text(json.dumps({k: v for k, v in manifest.items() if k != name}))
                result = prepare(self.work)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("manifest omits required inputs", result.stderr)
                self.assertFalse((self.work / "out").exists())

    def test_release_material_enrolls_and_enables_refresh(self):
        public(self.work / "public")
        result = prepare(self.work, "--release-public", str(self.work / "public"), "--update-url", "https://updates.example.org/")
        self.assertEqual(result.returncode, 0, result.stderr)
        root = self.work / "out/root"
        config = json.loads((root / "usr/share/enzimos/updates/updates.json").read_text())
        self.assertEqual((config["metadata_url"], config["targets_url"], config["lab_http"]),
                         ("https://updates.example.org/metadata/", "https://updates.example.org/targets/", False))
        self.assertEqual((root / "usr/share/enzimos/updates/release-signer.fingerprint").read_text().strip(), FPR)
        units = root / "usr/lib/systemd/system"
        self.assertEqual(str((units / "multi-user.target.wants/enzimos-updates-enroll.service").readlink()), "../enzimos-updates-enroll.service")
        self.assertEqual(str((units / "timers.target.wants/enzimos-update-refresh.timer").readlink()), "../enzimos-update-refresh.timer")
        self.assertTrue((root / "usr/lib/enzimos/enzimos-updates-enroll").stat().st_mode & 0o111)
        self.assertTrue(json.loads((self.work / "out/candidate.json").read_text())["automatic_activation"])

    def test_plain_http_and_private_keys_are_refused(self):
        public(self.work / "public")
        self.assertNotEqual(prepare(self.work, "--release-public", str(self.work / "public"), "--update-url", "http://updates.example.org").returncode, 0)
        for address in ("http://127.0.0.1.example.org", "http://10.0.2.2.evil", "https://user:secret@example.org", "https://example.org/?token=x", "https://example.org/#private", "https://example.org:0"):
            rejected = prepare(self.work, "--release-public", str(self.work / "public"), "--update-url", address, "--lab-http")
            self.assertNotEqual(rejected.returncode, 0, address)
            self.assertFalse((self.work / "out").exists(), address)
        result = prepare(self.work, "--release-public", str(self.work / "public"), "--update-url", "http://10.0.2.2:8080", "--lab-http")
        self.assertEqual(result.returncode, 0, result.stderr)
        public(self.work / "private", key="-----BEGIN PGP PRIVATE KEY BLOCK-----\n")
        refused = subprocess.run([sys.executable, "-I", str(HERE / "prepare_package.py"), "--rust-release", str(self.work / "release"),
                                  "--output", str(self.work / "out3"), "--release-public", str(self.work / "private"),
                                  "--update-url", "https://updates.example.org"], capture_output=True, text=True)
        self.assertNotEqual(refused.returncode, 0)


if __name__ == "__main__":
    unittest.main()
