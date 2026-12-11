"""Manage a repository's own pre-commit hook without changing Git configuration."""
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile

ENTRYPOINT = Path(__file__).resolve().parents[1] / "keygate.py"


class HookError(Exception):
    """An actionable hook management error that does not expose repository content."""


def _git(repo, *args):
    try:
        return subprocess.run(["git", "-C", str(repo), *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        raise HookError("Git could not inspect this repository.") from exc


def _query(repo, *args):
    result = _git(repo, *args)
    if result.returncode:
        raise HookError("Open a Git working tree before managing its pre-commit hook.")
    return result.stdout.rstrip(b"\r\n")


def _redirect(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0)
                                               & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _location(repo):
    if any(os.environ.get(name) for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")):
        raise HookError("Run hook management outside any environment that redirects Git's repository.")
    repo = Path(repo).resolve()
    root = Path(os.fsdecode(_query(repo, "rev-parse", "--show-toplevel"))).resolve()
    hooks_path = _git(root, "config", "--get-all", "core.hooksPath")
    if hooks_path.returncode == 0:
        raise HookError("This repository uses a configured core.hooksPath. Its hooks are managed separately.")
    if hooks_path.returncode != 1:
        raise HookError("Git could not verify the effective hooks configuration.")
    common = Path(os.fsdecode(_query(root, "rev-parse", "--path-format=absolute", "--git-common-dir")))
    hooks = common / "hooks"
    if _redirect(root / ".git") or _redirect(common) or _redirect(hooks):
        raise HookError("The Git metadata or hooks directory is a symbolic link or junction.")
    if not common.is_dir() or (hooks.exists() and not hooks.is_dir()):
        raise HookError("Git's local hooks directory is unavailable.")

    # Git's default hooks directory is shared by linked worktrees. A commit must
    # never execute a scanner or interpreter stored in one of those worktrees.
    paths = _query(root, "worktree", "list", "--porcelain", "-z").split(b"\0")
    trees = [Path(os.fsdecode(value[9:])).resolve() for value in paths if value.startswith(b"worktree ")]
    if root not in trees:
        raise HookError("Git could not confirm which worktrees share this hook.")
    interpreter, scanner = Path(sys.executable).resolve(), ENTRYPOINT.resolve()
    if any(path.is_relative_to(tree) for path in (interpreter, scanner) for tree in trees):
        raise HookError("Install Keygate and Python outside the repository you want to protect.")
    return hooks / "pre-commit", interpreter, scanner


def _hook_bytes(interpreter, scanner):
    if any(ord(ch) < 32 for path in (interpreter, scanner) for ch in str(path)):
        raise HookError("Use a scanner and interpreter path without control characters.")
    # Git for Windows runs POSIX shell hooks, and accepts drive:/path spelling.
    command = f"exec {shlex.quote(interpreter.as_posix())} -I {shlex.quote(scanner.as_posix())} staged"
    return ("#!/bin/sh\n# Managed by Keygate pre-commit v1.\n" + command + "\n").encode("utf-8")


def _owned(path, expected):
    """True for our exact hook, False for no hook, reject all other files."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if _redirect(path) or not stat.S_ISREG(info.st_mode) or info.st_size != len(expected):
        raise HookError("An existing pre-commit hook belongs to another tool or has been edited.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        if not os.path.samestat(info, os.fstat(f.fileno())) or f.read(len(expected) + 1) != expected:
            raise HookError("An existing pre-commit hook belongs to another tool or has been edited.")
    return True


def _update(repo, operation):
    try:
        path, interpreter, scanner = _location(repo)
        expected = _hook_bytes(interpreter, scanner)
        owned = _owned(path, expected)
        if operation == "uninstall":
            if owned:
                path.unlink()
                return "Keygate pre-commit hook removed."
            return "Keygate pre-commit hook is already absent."
        if owned:
            if os.name != "nt" and not os.access(path, os.X_OK):
                raise HookError("The Keygate hook is present but disabled. Uninstall it and install it again.")
            return "Keygate pre-commit hook installed."
        if operation == "status":
            return "Keygate pre-commit hook is absent."
        if not scanner.is_file() or not interpreter.is_file():
            raise HookError("The trusted Keygate entry point or Python interpreter is unavailable.")
        path.parent.mkdir(mode=0o755, exist_ok=True)
        if _redirect(path.parent):
            raise HookError("The hooks directory changed. Inspect the repository before retrying.")
        # Publish the complete executable without an intermediate empty hook and
        # without replacing a competing installer on POSIX or Windows.
        fd, name = tempfile.mkstemp(prefix=".keygate-", dir=path.parent)
        temp = Path(name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(expected)
                f.flush()
                os.fsync(f.fileno())
            temp.chmod(0o755)
            try:
                if os.name == "nt":
                    temp.rename(path)  # Windows rejects an existing destination.
                else:
                    os.link(temp, path)
            except FileExistsError:
                if not _owned(path, expected):
                    raise HookError("The pre-commit hook changed during installation. Retry after inspecting it.")
        finally:
            temp.unlink(missing_ok=True)
        return "Keygate pre-commit hook installed."
    except (OSError, RuntimeError, UnicodeError) as exc:
        raise HookError("Could not manage this repository's pre-commit hook. Check its path and permissions.") from exc


def install(repo: Path) -> str:
    return _update(repo, "install")


def uninstall(repo: Path) -> str:
    return _update(repo, "uninstall")


def status(repo: Path) -> str:
    return _update(repo, "status")
