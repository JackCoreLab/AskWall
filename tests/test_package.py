"""Run from the project root with python -m unittest discover -s tests -p test_package.py."""
import hashlib
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import package


class PackageTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.out = self.root / "发布"
        self.out.mkdir()
        self.enterContext(patch.object(package, "OUT", self.out))
        self.enterContext(patch.object(package, "build", return_value=b"new executable"))

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.out.iterdir() if p.is_file()}

    def test_illustrated_source_and_offline_portable_guides(self):
        stage = self.root / "docs"
        stage.mkdir()
        package.prepare(stage)
        with tarfile.open(stage / package.ARTIFACTS[2]) as source, ZipFile(stage / package.ARTIFACTS[1]) as portable:
            self.assertEqual(portable.read("AskWall/AskWall.exe"), (stage / "AskWall.exe").read_bytes())
            self.assertFalse(any(name.endswith(".png") for name in portable.namelist()))
            for readme, guide in package.GUIDES.items():
                page = source.extractfile(f"AskWall/{readme}").read().decode()
                self.assertIn(f"/releases/download/V{package.VERSION}/AskWall.exe", page)
                self.assertIn("<picture>", page)
                self.assertIn(guide, page)
                self.assertEqual(portable.read(f"AskWall/{readme}"),
                                 source.extractfile(f"AskWall/{guide}").read())

    def test_same_version_replaces_all_files_and_removes_only_old_packages(self):
        self.assertEqual(package.ARTIFACTS, (
            "AskWall.exe", f"{package.NAME}.zip", f"{package.NAME}.tar.gz", f"{package.NAME}.sha256"
        ))
        for name in package.ARTIFACTS:
            (self.out / name).write_bytes(b"previous")
        (self.out / f"{package.NAME}.exe").write_bytes(b"previous executable")
        for ext in ("exe", "zip", "tar.gz", "sha256"):
            (self.out / f"AskWall_V0.0.0.{ext}").write_bytes(b"older")
        keep = {"AskWall_V0.0.0_中文.png", "Other_V0.0.0.exe", "AskWall.ini", "profile.xml"}
        for name in keep:
            (self.out / name).write_bytes(b"keep")
        for run in range(2):
            stage = self.root / str(run)
            stage.mkdir()
            package.prepare(stage)
            package.publish(stage)
            result = self.snapshot()
            self.assertEqual(set(result), set(package.ARTIFACTS) | keep)
            self.assertTrue(all(result[name] == b"keep" for name in keep))
            self.assertEqual(result[package.ARTIFACTS[0]], b"new executable")
            manifest = result[package.ARTIFACTS[-1]].decode("ascii").splitlines()
            self.assertEqual(manifest, [f"{hashlib.sha256(result[n]).hexdigest()}  {n}"
                                        for n in package.ARTIFACTS[:-1]])

    def test_locked_versioned_exe_prevents_partial_rename(self):
        stage = self.root / "stage"
        stage.mkdir()
        old = self.out / f"{package.NAME}.exe"
        old.write_bytes(b"running")
        for name in package.ARTIFACTS[1:]:
            (self.out / name).write_bytes(b"previous")
        before = self.snapshot()
        package.prepare(stage)
        replace = Path.replace

        def locked(path, target):
            if path == old:
                raise PermissionError("locked")
            return replace(path, target)

        with patch.object(Path, "replace", locked), self.assertRaises(PermissionError):
            package.publish(stage)
        self.assertEqual(self.snapshot(), before)

    def test_locked_second_file_restores_first_and_preserves_older_packages(self):
        stage = self.root / "stage"
        stage.mkdir()
        for name in package.ARTIFACTS:
            (self.out / name).write_bytes(b"original")
            (stage / name).write_bytes(b"replacement")
        (self.out / "AskWall_V0.0.0.exe").write_bytes(b"older")
        before = self.snapshot()
        replace = Path.replace

        def locked(path, target):
            if path == stage / package.ARTIFACTS[1]:
                raise PermissionError("locked")
            return replace(path, target)

        with patch.object(Path, "replace", locked), self.assertRaises(PermissionError):
            package.publish(stage)
        self.assertEqual(self.snapshot(), before)

    def test_failed_build_leaves_existing_packages_alone(self):
        (self.out / package.ARTIFACTS[0]).write_bytes(b"original")
        before = self.snapshot()
        with patch.object(package, "build", side_effect=ValueError("build failed")):
            with self.assertRaises(ValueError):
                package.main()
        self.assertEqual(self.snapshot(), before)
