"""Hook ownership, executable paths and linked-worktree protection."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from keygate import hooks


class HookTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="keygate hooks ")
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.repo = self.base / "application"
        self.repo.mkdir()
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        clean.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
        env = patch.dict(os.environ, clean, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Local Tester")
        self.git("config", "user.email", "tester@example.invalid")
        self.target = self.repo / ".git/hooks/pre-commit"

    def git(self, *args, ok=True):
        proc = subprocess.run(["git", "-C", str(self.repo), *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        if ok:
            self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
        return proc

    def symlink(self, name, target, directory=False):
        try:
            name.symlink_to(target, target_is_directory=directory)
        except OSError:
            self.skipTest("Creating symbolic links requires local OS support")

    def test_quoted_absolute_scanner_path_and_missing_scanner_blocks_commit(self):
        # Both characters are valid on Windows and need quoting in Git's POSIX shell.
        trusted = self.base / "owner's $security project"
        trusted.mkdir()
        shutil.copy(hooks.ENTRYPOINT, trusted / "keygate.py")
        shutil.copytree(hooks.ENTRYPOINT.parent / "keygate", trusted / "keygate",
                        ignore=shutil.ignore_patterns("__pycache__"))
        with patch.object(hooks, "ENTRYPOINT", trusted / "keygate.py"):
            hooks.install(self.repo)
            self.git("commit", "--allow-empty", "-m", "Clean initial commit")
            head = self.git("rev-parse", "HEAD").stdout
            (trusted / "keygate.py").unlink()
            self.assertNotEqual(self.git("commit", "--allow-empty", "-m", "Unavailable", ok=False).returncode, 0)
            self.assertEqual(self.git("rev-parse", "HEAD").stdout, head)
            hooks.uninstall(self.repo)

    def test_symlink_and_redirects_preserve_target(self):
        elsewhere = self.base / "other-hook"
        elsewhere.write_bytes(b"unrelated owner")
        self.symlink(self.target, elsewhere)
        for action in (hooks.install, hooks.uninstall):
            with self.assertRaises(hooks.HookError):
                action(self.repo)
            self.assertTrue(self.target.is_symlink())
        self.assertEqual(elsewhere.read_bytes(), b"unrelated owner")
        self.target.unlink()
        self.target.parent.rename(self.repo / ".git/old-hooks")
        other_hooks = self.base / "hooks"
        other_hooks.mkdir()
        self.symlink(self.target.parent, other_hooks, directory=True)
        with self.assertRaises(hooks.HookError):
            hooks.install(self.repo)
        self.assertEqual(list(other_hooks.iterdir()), [])

    def test_global_setting_and_edited_hook_are_preserved(self):
        global_config = self.base / "global.config"
        with patch.dict(os.environ, GIT_CONFIG_GLOBAL=str(global_config)):
            self.git("config", "--global", "core.hooksPath", str(self.base / "central hooks"))
            before = global_config.read_bytes()
            with self.assertRaisesRegex(hooks.HookError, "core.hooksPath"):
                hooks.install(self.repo)
            self.assertEqual(global_config.read_bytes(), before)
            self.assertFalse(self.target.exists())
        hooks.install(self.repo)
        content = self.target.read_bytes()
        edited = content.replace(b"staged", b"STAGEd")  # same length as a valid hook
        self.target.write_bytes(edited)
        for action in (hooks.install, hooks.uninstall):
            with self.assertRaises(hooks.HookError):
                action(self.repo)
        self.assertEqual(self.target.read_bytes(), edited)

    def test_scanner_in_sibling_worktree_is_not_trusted(self):
        self.git("commit", "--allow-empty", "-m", "Baseline")
        sibling = self.base / "second working tree"
        self.git("worktree", "add", "--detach", str(sibling))
        self.addCleanup(self.git, "worktree", "remove", "--force", str(sibling))
        executable = sibling / "keygate.py"
        executable.write_text("# protected repository owns this file\n", encoding="utf-8")
        with patch.object(hooks, "ENTRYPOINT", executable):
            with self.assertRaisesRegex(hooks.HookError, "outside"):
                hooks.install(self.repo)
            self.assertFalse(self.target.exists())
        hooks.install(sibling)
        self.assertTrue(self.target.is_file())
        hooks.uninstall(self.repo)

    def test_shadowed_git_environment_is_refused(self):
        with patch.dict(os.environ, GIT_DIR=str(self.repo / ".git")):
            with self.assertRaises(hooks.HookError):
                hooks.install(self.repo)
        self.assertFalse(self.target.exists())
