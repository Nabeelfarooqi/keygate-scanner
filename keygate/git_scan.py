"""Scan committed/staged Git object bytes, independently of working-tree contents."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import NamedTuple

from .rules import scan_blob


MAX_BLOB_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 100_000
MAX_FINDINGS = 10_000
MAX_HISTORY_OBJECTS = 2_000_000
_MAX_FIELD = 64 * 1024
_OID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_BLOBS = {b"100644", b"100755", b"120000"}


class ScanError(Exception):
    """Coverage was incomplete. Messages may be shown to a commit author."""


@contextmanager
def _git(repo, args, *, batch=False):
    git = shutil.which("git")
    if not git:
        raise ScanError("Git is required.")
    # Honor the caller's GIT_INDEX_FILE, including temporary commit indexes. Both
    # metadata and content operations are local; never fetch missing objects.
    env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
           "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "", "GIT_TERMINAL_PROMPT": "0"}
    # The only pathspec used below is a fixed whole-repository selector.
    for key in ("GIT_LITERAL_PATHSPECS", "GIT_ICASE_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_GLOB_PATHSPECS"):
        env.pop(key, None)
    argv = [git, "--no-pager", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
            *args]
    try:
        proc = subprocess.Popen(argv, cwd=repo, stdin=subprocess.PIPE if batch else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    except (OSError, ValueError):
        raise ScanError("Could not open the repository or start Git.") from None
    with proc:
        try:
            yield proc
            if batch:
                proc.stdin.close()
            if proc.wait() != 0:
                raise ScanError("Git could not read the requested revision, index or object.")
        except BaseException:
            proc.kill()
            raise


def _fields(stream):
    tail = b""
    while chunk := stream.read(32768):
        parts = (tail + chunk).split(b"\0")
        tail = parts.pop()
        if len(tail) > _MAX_FIELD or any(len(item) > _MAX_FIELD for item in parts):
            raise ScanError("Git returned an oversized entry name or header.")
        yield from parts
    if tail:
        raise ScanError("Git returned an incomplete entry.")


def _entries(stream, scope):
    fields = iter(_fields(stream))
    for field in fields:
        try:
            if scope == "staged":
                # With renames disabled, a rename contributes an added blob plus a
                # deletion. A removed path has no content in the resulting commit.
                old_mode, mode, old_oid, oid, status = field.split(b" ")
                if not old_mode.startswith(b":") or not _OID.fullmatch(old_oid):
                    raise ValueError
                path = next(fields)
                if status == b"D":
                    continue
                if status not in (b"A", b"M", b"T"):
                    raise ScanError("Resolve index conflicts before scanning.")
            else:
                info, path = field.split(b"\t", 1)
                if scope == "tree":
                    mode, kind, oid = info.split(b" ")
                    if kind not in (b"blob", b"commit"):
                        raise ScanError("The revision contains an unsupported object type.")
                else:
                    mode, oid, stage = info.split(b" ")
                    if stage != b"0":
                        raise ScanError("Resolve index conflicts before scanning.")
            if mode == b"160000":
                raise ScanError("The selection contains a submodule. Its contents require a separate scan.")
            if mode not in _BLOBS or not _OID.fullmatch(oid) or not path:
                raise ValueError
            yield os.fsdecode(path), oid
        except (ValueError, StopIteration):
            raise ScanError("Git returned unsupported or incomplete entry metadata.") from None


def _metadata(scope, revision):
    if scope == "tree":
        if revision is None:
            revision = "HEAD"
        if not isinstance(revision, str) or not revision or revision.startswith("-") or "\0" in revision:
            raise ScanError("Invalid Git revision.")
        return ["ls-tree", "--full-tree", "-r", "-z", revision + "^{tree}", "--"]
    if revision is not None:
        raise ScanError("Only tree scans accept a revision.")
    if scope == "index":
        return ["ls-files", "--full-name", "--stage", "-z", "--", ":/"]
    if scope == "staged":
        return ["diff", "--cached", "--raw", "--no-abbrev", "-z", "--no-relative",
                "--no-renames", "--no-ext-diff", "--no-textconv", "--ignore-submodules=none",
                "--ita-invisible-in-index", "--", ":/"]
    raise ScanError("Choose staged, index or tree coverage.")


def _read_object(batch, oid):
    """Return (type, bytes), or (type, None) after discarding an object over the size limit."""
    batch.stdin.write(oid + b"\n")
    batch.stdin.flush()
    header = batch.stdout.readline(160)
    fields = header.rstrip(b"\n").split(b" ")
    if not header.endswith(b"\n") or len(fields) != 3 or fields[0] != oid or not fields[2].isdigit():
        raise ScanError("A selected local blob is missing or unreadable.")
    size = left = int(fields[2])
    if size <= MAX_BLOB_BYTES:
        data = batch.stdout.read(size)
        left -= len(data)
    else:
        data = None
        while left and (chunk := batch.stdout.read(min(left, 1024 * 1024))):
            left -= len(chunk)
    if left or batch.stdout.read(1) != b"\n":
        raise ScanError("Git returned an incomplete blob.")
    return fields[1], data


def _read_blob(batch, oid):
    kind, data = _read_object(batch, oid)
    if kind != b"blob":
        raise ScanError("A selected local blob is missing or unreadable.")
    if data is None:
        raise ScanError(f"A selected blob exceeds the {MAX_BLOB_BYTES // (1024 * 1024)} MiB limit; coverage is incomplete.")
    return data


def scan_repo(repo: Path, scope: str = "staged", revision: str | None = None):
    """Return (checked paths, [(exact path, 1-based line, rule ID)]); render paths safely."""
    args = _metadata(scope, revision)
    checked = 0
    findings = []
    try:
        with _git(repo, args) as meta, _git(repo, ["cat-file", "--batch"], batch=True) as objs:
            for path, oid in _entries(meta.stdout, scope):
                if checked >= MAX_ENTRIES:
                    raise ScanError("Too many selected entries; coverage is incomplete.")
                data = _read_blob(objs, oid)
                for line, rule in scan_blob(data):
                    if len(findings) >= MAX_FINDINGS:
                        raise ScanError("The finding limit was exceeded; coverage is incomplete.")
                    findings.append((path, line, rule))
                checked += 1
    except (OSError, OverflowError):
        raise ScanError("The local Git scan could not complete.") from None
    return checked, findings


class History(NamedTuple):
    checked: int  # Distinct file versions and messages read.
    skipped: int  # File versions over the size limit.
    findings: list  # [(path, 1-based line, rule ID, full ID of the commit that added it)]


def _first_line(repo, args):
    with _git(repo, args) as proc:
        return proc.stdout.read().strip().split(b"\n")[0]


def _added_in(repo, oid):
    """The oldest commit that contains this exact file version."""
    # -m compares a merge with each parent, so edits made only in a merge are found too.
    with _git(repo, ["log", "--all", "-m", "--reverse", "--topo-order", "--no-abbrev",
                     "--format=%H", "--find-object=" + oid.decode()]) as proc:
        return proc.stdout.read().strip().split(b"\n")[0].decode()


def scan_history(repo: Path):
    """Scan every file version and message reachable from any branch, tag or stash.

    Deleting a secret in a later commit leaves the old version in the repository, where
    anyone who can clone it can still read it.
    """
    if _first_line(repo, ["rev-parse", "--is-shallow-repository"]) != b"false":
        raise ScanError("This is a shallow clone, so older commits are missing. Run: git fetch --unshallow")
    if not _first_line(repo, ["rev-list", "--all", "--max-count=1"]):
        raise ScanError("The repository has no commits.")
    checked = skipped = 0
    findings = []
    try:
        with (_git(repo, ["rev-list", "--objects", "--all"]) as listing,
              _git(repo, ["cat-file", "--batch"], batch=True) as objects):
            for count, entry in enumerate(listing.stdout, 1):
                if count > MAX_HISTORY_OBJECTS:
                    raise ScanError("The history is too large; coverage is incomplete.")
                oid, _, name = entry.rstrip(b"\n").partition(b" ")
                if not _OID.fullmatch(oid):
                    raise ScanError("Git returned an unsupported history entry.")
                kind, data = _read_object(objects, oid)
                if kind == b"tree":
                    continue
                if data is None:
                    skipped += 1
                    continue
                checked += 1
                path = os.fsdecode(name)
                if kind != b"blob":
                    # Skip the author and parent lines, so line 1 is the message's first line.
                    path = f"[{kind.decode()} message]"
                    data = data.partition(b"\n\n")[2]
                for line, rule in scan_blob(data):
                    if len(findings) >= MAX_FINDINGS:
                        raise ScanError("The finding limit was exceeded; coverage is incomplete.")
                    findings.append((path, line, rule, kind, oid))
        commits = {oid: _added_in(repo, oid) if kind == b"blob" else oid.decode()
                   for _, _, _, kind, oid in findings}
    except (OSError, OverflowError):
        raise ScanError("The local Git scan could not complete.") from None
    return History(checked, skipped, [(path, line, rule, commits[oid]) for path, line, rule, _, oid in findings])
