"""Exercise the local hook using Git and disposable, never-issued test values."""

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest


CLI = Path(__file__).resolve().parents[1] / "keygate.py"


class RealGitTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="keygate acceptance ")
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name) / "project with spaces"
        self.repo.mkdir()
        # No Git configuration or repository selection inherited from the developer.
        self.env = {name: value for name, value in os.environ.items()
                    if not name.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_TERMINAL_PROMPT="0", PYTHONDONTWRITEBYTECODE="1")
        # Construct both forms at runtime so the scanner's own tracked tree is clean.
        self.private = "sk_" + "live_" + secrets.token_hex(16)
        self.public = "pk_" + "live_" + secrets.token_hex(16)
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Keygate local test")
        self.git("config", "user.email", "keygate-test@example.invalid")
        self.git("commit", "--allow-empty", "-m", "Baseline")

    def invoke(self, args, *, check=True):
        result = subprocess.run(args, cwd=self.repo, env=self.env, timeout=25,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertFalse(self.private.encode() in result.stdout,
                         "A private-shaped test value appeared in command output.")
        if check:
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
        return result

    def git(self, *args, check=True):
        return self.invoke(["git", *args], check=check)

    def cli(self, *args, check=True):
        return self.invoke([sys.executable, str(CLI), *args], check=check)

    def write_file(self, value):
        path = self.repo / "payment config.js"
        path.write_text(value, encoding="utf-8", newline="\n")
        return path.name

    def test_real_commit_blocks_index_preserves_edits_and_then_allows_public_data(self):
        # A separate existing hook is an ownership sentinel; install/uninstall must preserve it.
        sentinel = self.repo / ".git" / "hooks" / "post-merge"
        sentinel.write_bytes(b"#!/bin/sh\nexit 0\n")
        sentinel.chmod(0o755)
        self.cli("install")
        self.cli("install")
        self.cli("status")

        name = self.write_file(f'const apiKey = "{self.private}";\n')
        self.git("add", "--", name)
        clean = (f'const browserKey = "{self.public}";\n'
                 'const serverKey = process.env.STRIPE_SECRET_KEY;\n')
        self.write_file(clean)  # A clean working copy must never hide a staged secret.
        before_head = self.git("rev-parse", "HEAD").stdout
        before_index = self.git("ls-files", "--stage", "-z").stdout
        staged = self.cli("staged", "--json", check=False)
        self.assertEqual(staged.returncode, 1)
        receipt = json.loads(staged.stdout)
        self.assertEqual(receipt["decision"], "blocked")
        self.assertEqual(receipt["finding_count"], 1)
        self.assertEqual(receipt["findings"][0]["path"], name)
        self.assertEqual(receipt["findings"][0]["line"], 1)
        self.assertEqual(self.cli("audit", check=False).returncode, 1)
        blocked = self.git("commit", "-m", "Reject private value", check=False)
        self.assertNotEqual(blocked.returncode, 0, "Git accepted a flagged staged snapshot.")
        self.assertEqual(self.git("rev-parse", "HEAD").stdout, before_head)
        self.assertEqual(self.git("ls-files", "--stage", "-z").stdout, before_index)
        self.assertEqual((self.repo / name).read_text(encoding="utf-8"), clean)

        self.git("add", "--", name)
        self.write_file(f'const pending = "{self.private}";\n')
        self.cli("staged")
        self.cli("audit")
        self.git("commit", "-m", "Allow publishable key and environment reference")
        self.assertNotEqual(self.git("rev-parse", "HEAD").stdout, before_head)
        self.cli("tree", "--revision", "HEAD")
        tracked = self.git("show", f"HEAD:{name}").stdout
        self.assertEqual(tracked.decode(), clean)
        self.assertTrue(self.private in (self.repo / name).read_text(encoding="utf-8"))

        self.cli("uninstall")
        self.cli("uninstall")
        self.assertEqual(sentinel.read_bytes(), b"#!/bin/sh\nexit 0\n")
        self.assertFalse((self.repo / ".git/hooks/pre-commit").exists())

    def test_git_path_limited_commit_checks_the_temporary_index(self):
        name = self.write_file("const server = process.env.STRIPE_SECRET_KEY;\n")
        self.git("add", "--", name)
        self.git("commit", "-m", "Add safe configuration")
        self.cli("install")
        head = self.git("rev-parse", "HEAD").stdout
        self.write_file(f'const server = "{self.private}";\n')
        # The ordinary index remains clean; commit --only uses a different snapshot.
        self.cli("staged")
        attempt = self.git("commit", "--only", "-m", "Would commit working copy", "--", name, check=False)
        self.assertNotEqual(attempt.returncode, 0)
        self.assertEqual(self.git("rev-parse", "HEAD").stdout, head)
        self.cli("audit")

    def test_audit_reads_unchanged_tracked_files_and_tree_reads_committed_revision(self):
        name = self.write_file(f'const server = "{self.private}";\n')
        self.git("add", "--", name)
        self.git("commit", "-m", "Disposable existing exposure")
        self.cli("staged")
        self.assertEqual(self.cli("audit", check=False).returncode, 1)
        self.assertEqual(self.cli("tree", "--revision", "HEAD", check=False).returncode, 1)
        self.write_file("const server = process.env.STRIPE_SECRET_KEY;\n")
        self.git("add", "--", name)
        self.cli("staged")
        self.cli("audit")
        self.assertEqual(self.cli("tree", "--revision", "HEAD", check=False).returncode, 1)

    def test_foreign_hook_and_custom_hook_directory_are_preserved(self):
        foreign = self.repo / ".git" / "hooks" / "pre-commit"
        data = b"#!/bin/sh\n# Existing team hook\nexit 0\n"
        foreign.write_bytes(data)
        foreign.chmod(0o755)
        self.assertNotEqual(self.cli("install", check=False).returncode, 0)
        self.cli("uninstall", check=False)
        self.assertEqual(foreign.read_bytes(), data)
        foreign.unlink()

        self.git("config", "--local", "core.hooksPath", ".team-hooks")
        self.assertNotEqual(self.cli("install", check=False).returncode, 0)
        self.assertEqual(self.git("config", "--local", "--get", "core.hooksPath").stdout.strip(),
                         b".team-hooks")
        self.assertFalse(foreign.exists())
        self.assertFalse((self.repo / ".team-hooks/pre-commit").exists())


if __name__ == "__main__":
    unittest.main()
