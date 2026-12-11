import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from keygate.git_scan import ScanError, scan_repo


# A harmless marker isolates Git semantics from the separately tested rules.
MARK = b"example-only-marker"


def marker_lines(data):
    for number, line in enumerate(data.split(b"\n"), start=1):
        if MARK in line:
            yield number, "example-marker"


@unittest.skipUnless(shutil.which("git"), "requires Git")
class GitSnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Keygate test")
        self.git("config", "core.autocrlf", "false")
        rule = patch("keygate.git_scan.scan_blob", side_effect=marker_lines)
        self.matcher = rule.start()
        self.addCleanup(rule.stop)

    def git(self, *args, **kwargs):
        return subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True, **kwargs).stdout

    def stage(self, name, data):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.git("add", "--", name)

    def commit(self):
        self.git("commit", "-qm", "test snapshot", "--no-verify")

    def test_unborn_partial_staging_and_binary_blobs(self):
        self.stage("a", b"\0\xff\n" + MARK)
        (self.repo / "a").write_bytes(b"working tree is clean")
        self.stage("b", b"staged clean text")
        (self.repo / "b").write_bytes(MARK)
        self.assertEqual(scan_repo(self.repo), (2, [("a", 2, "example-marker")]))
        self.assertEqual(scan_repo(self.repo, "index"), scan_repo(self.repo))

    def test_renamed_copied_deleted_and_scope(self):
        self.stage("original", MARK)
        self.stage("removed", MARK)
        self.stage("untouched", MARK)
        self.commit()
        self.git("mv", "original", "renamed")
        self.git("rm", "removed")
        self.stage("copy", MARK)
        self.assertEqual(scan_repo(self.repo), (2, [("copy", 1, "example-marker"),
                                                     ("renamed", 1, "example-marker")]))
        self.assertEqual(scan_repo(self.repo, "index")[0], 3)
        self.assertEqual([hit[0] for hit in scan_repo(self.repo, "tree", "HEAD")[1]],
                         ["original", "removed", "untouched"])

    def test_checkout_in_subdirectory_still_scans_whole_index(self):
        self.stage("top", MARK)
        self.stage("directory/inner", b"")
        self.assertEqual(scan_repo(self.repo / "directory"), (2, [("top", 1, "example-marker")]))
        self.assertEqual(scan_repo(self.repo / "directory", "index")[0], 2)

    @unittest.skipIf(os.name == "nt", "POSIX unusual byte paths")
    def test_exact_paths_quotes_tabs_newlines_non_utf8_and_symlink(self):
        name = os.fsdecode(b'-odd/explicit "\n\t\x1b\xff')
        self.stage(name, MARK)
        (self.repo / "link").symlink_to(MARK.decode())
        self.git("add", "--", "link")
        for scope in ("index", "staged"):
            self.assertEqual(set(scan_repo(self.repo, scope)[1]),
                             {(name, 1, "example-marker"), ("link", 1, "example-marker")})

    def test_gitlink_and_missing_revision_fail_closed(self):
        self.stage("file", b"ok")
        self.commit()
        commit = self.git("rev-parse", "HEAD").decode().strip()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{commit},sub")
        for scope in ("staged", "index"):
            with self.assertRaisesRegex(ScanError, "submodule"):
                scan_repo(self.repo, scope)
        self.commit()
        with self.assertRaisesRegex(ScanError, "submodule"):
            scan_repo(self.repo, "tree")
        for ref in ("--help", "absent/private/file", "bad\0rev"):
            with self.assertRaises(ScanError) as caught:
                scan_repo(self.repo, "tree", ref)
            self.assertNotIn(ref, str(caught.exception))

    def test_merge_conflicts_and_not_a_repo(self):
        self.stage("file", b"initial")
        self.commit()
        base = self.git("rev-parse", "HEAD").decode().strip()
        self.git("switch", "-qc", "one")
        self.stage("file", b"new")
        self.commit()
        self.git("switch", "-qc", "two", base)
        self.stage("file", b"another")
        self.commit()
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("merge", "one")
        for scope in ("staged", "index"):
            with self.assertRaisesRegex(ScanError, "conflict"):
                scan_repo(self.repo, scope)
        with TemporaryDirectory() as other:
            with self.assertRaises(ScanError):
                scan_repo(Path(other))

    def test_caller_commit_index_and_no_smudge_or_diff_driver(self):
        self.stage("x", MARK)
        self.stage(".gitattributes", b"x filter=break diff=break\n")
        self.git("config", "filter.break.required", "true")
        self.git("config", "filter.break.smudge", "exit 42")
        self.git("config", "filter.break.clean", "exit 42")
        self.git("config", "diff.break.command", "exit 42")
        self.git("config", "diff.break.textconv", "exit 42")
        self.assertEqual(scan_repo(self.repo)[1], [("x", 1, "example-marker")])
        alternate = self.repo / ".git" / "index-test"
        with patch.dict(os.environ, GIT_INDEX_FILE=str(alternate)):
            self.stage("only-in-alternate-index", b"A")
            self.assertEqual(scan_repo(self.repo), (1, []))
        self.assertEqual(scan_repo(self.repo)[1], [("x", 1, "example-marker")])

    def test_selected_size_entry_and_findings_limits_never_pass(self):
        self.stage("sensitive-path", MARK + b"\n" + MARK)
        for setting, value in (("MAX_BLOB_BYTES", 2), ("MAX_ENTRIES", 0), ("MAX_FINDINGS", 1)):
            with self.subTest(setting=setting), patch("keygate.git_scan." + setting, value):
                with self.assertRaisesRegex(ScanError, "incomplete") as error:
                    scan_repo(self.repo)
                self.assertNotIn("sensitive-path", str(error.exception))

    def test_tree_scan_supports_sha256_and_bare_repository(self):
        with TemporaryDirectory() as tmp:
            hashed = Path(tmp) / "sha"
            start = subprocess.run(["git", "init", "-q", "--object-format=sha256", hashed],
                                   capture_output=True)
            if start.returncode:
                self.skipTest("Git lacks SHA-256 repository support")
            (hashed / "item").write_bytes(MARK)
            self.git("-C", hashed, "add", "item")
            self.assertEqual(scan_repo(hashed), (1, [("item", 1, "example-marker")]))
            self.git("-C", hashed, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                     "commit", "-qm", "sha")
            bare = Path(tmp) / "bare"
            self.git("clone", "-q", "--bare", hashed, bare)
            self.assertEqual(scan_repo(bare, "tree", "HEAD"), (1, [("item", 1, "example-marker")]))
