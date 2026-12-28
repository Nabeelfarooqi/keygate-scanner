"""A deleted secret is still in the repository. These tests check that `history` finds it."""
from contextlib import redirect_stdout
from io import StringIO
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

from keygate.cli import main
from keygate.git_scan import ScanError, scan_history, scan_repo

SECRET = "sk_" + "live_" + "h" * 32  # Built at runtime, so Keygate's own files stay clean.


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name) / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Keygate test")
        self.git("config", "core.autocrlf", "false")

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.repo, check=True,
                              capture_output=True).stdout.decode().strip()

    def commit(self, name, text, message="test snapshot"):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, newline="\n")
        self.git("add", "--", name)
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def run_cli(self, *args):
        out = StringIO()
        with redirect_stdout(out):
            code = main(["--repo", str(self.repo), "history", *args])
        self.assertNotIn(SECRET, out.getvalue())
        return code, out.getvalue()

    def test_finds_a_deleted_secret_and_names_the_commit_that_added_it(self):
        self.commit("readme", "hello\n")
        added = self.commit("src/pay config.js", f"// pay\nconst key = '{SECRET}';\n")
        self.commit("other.txt", "unrelated\n")
        self.git("rm", "-q", "src/pay config.js")
        self.git("commit", "-qm", "Remove key")
        self.assertEqual(scan_repo(self.repo, "tree")[1], [])
        result = scan_history(self.repo)
        self.assertEqual(result.findings, [("src/pay config.js", 2, "stripe-secret", added)])
        self.assertEqual(result.skipped, 0)

    def test_covers_other_branches_stashes_tags_and_merge_edits(self):
        self.commit("a", "base\n")
        self.git("checkout", "-qb", "side")
        side = self.commit("side.env", SECRET + "1\n")
        self.git("checkout", "-q", "main")
        self.commit("a", "main\n")
        self.git("merge", "-q", "--no-commit", "--no-ff", "side")
        (self.repo / "a").write_text(SECRET + "2\n")  # Exists only in the merge commit.
        self.git("add", "a")
        self.git("commit", "-qm", "merge")
        merge = self.git("rev-parse", "HEAD")
        (self.repo / "a").write_text(SECRET + "3\n")
        self.git("stash", "-q")
        found = {(path, commit) for path, _, _, commit in scan_history(self.repo).findings}
        self.assertIn(("side.env", side), found)
        self.assertIn(("a", merge), found)
        self.assertEqual(len(found), 3)

    def test_covers_commit_and_tag_messages(self):
        commit = self.commit("a", "clean\n", message=f"Use the key\n\n{SECRET}")
        self.git("tag", "-am", f"release {SECRET}", "v1")
        findings = scan_history(self.repo).findings
        self.assertIn(("[commit message]", 3, "stripe-secret", commit), findings)
        self.assertEqual([f[0] for f in findings if f[0] != "[commit message]"], ["[tag message]"])

    def test_large_files_are_skipped_but_never_reported_as_a_full_pass(self):
        self.commit("big.bin", "x" * 5000)
        with patch("keygate.git_scan.MAX_BLOB_BYTES", 1000):
            self.assertEqual(scan_history(self.repo).skipped, 1)
            code, out = self.run_cli()
            self.assertEqual(code, 2)
            self.assertIn("INCOMPLETE", out)
            self.commit("key", SECRET)
            code, out = self.run_cli("--json")
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["files_skipped"], 1)

    def test_shallow_and_empty_repositories_are_refused(self):
        with self.assertRaises(ScanError):
            scan_history(self.repo)
        self.commit("key", SECRET)
        self.commit("key", "clean\n")
        copy = self.repo.parent / "shallow"
        self.git("clone", "-q", "--depth=1", self.repo.as_uri(), str(copy))
        with self.assertRaisesRegex(ScanError, "shallow"):
            scan_history(copy)

    def test_command_reports_without_revealing_the_value(self):
        added = self.commit("key", SECRET)
        self.commit("key", "clean\n")
        code, out = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn(added[:10], out)
        self.assertIn("revoke", out)
        code, out = self.run_cli("--json")
        report = json.loads(out)
        self.assertEqual((code, report["scope"], report["decision"]), (1, "history", "blocked"))
        self.assertEqual(report["findings"], [{"path": "key", "line": 1, "rule": "stripe-secret", "commit": added}])

    def test_clean_history_passes(self):
        self.commit("a", "clean\n")
        code, out = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("PASS", out)


if __name__ == "__main__":
    unittest.main()
