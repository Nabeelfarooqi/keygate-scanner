"""Report finding locations and rule names without revealing matching text."""
import argparse
import json
from pathlib import Path
import sys

from . import hooks
from .git_scan import ScanError, scan_repo
from .rules import scan_blob


def safe_location(path):
    # A user can accidentally put a token in a filename, too.
    if any(scan_blob(path.encode("utf-8", errors="surrogateescape"))):
        return "[redacted path]"
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(prog="keygate", description="Check the Git snapshot for private credential patterns.")
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="Git working directory (default: here)")
    sub = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("staged", "check complete staged blobs for added or changed paths"),
        ("audit", "inspect all files in the current Git index"),
        ("tree", "inspect all tracked blobs in a committed tree"),
    ):
        cmd = sub.add_parser(command, help=help_text)
        cmd.add_argument("--json", action="store_true", help="print a redacted, machine-readable report")
        if command == "tree":
            cmd.add_argument("--revision", default="HEAD", help="local commit or tree to inspect")
    for command, help_text in (
        ("install", "install a local pre-commit hook for this repository"),
        ("status", "check hook installation for this repository"),
        ("uninstall", "remove only the Keygate hook"),
    ):
        sub.add_parser(command, help=help_text)
    args = parser.parse_args(argv)
    try:
        if args.command in ("install", "status", "uninstall"):
            message = getattr(hooks, args.command)(args.repo)
            if message:
                print(message)
            return 0
        scope = "index" if args.command == "audit" else args.command
        checked, hits = scan_repo(args.repo, scope=scope, revision=getattr(args, "revision", None))
        matches = [{"path": safe_location(path), "line": line, "rule": rule} for path, line, rule in hits]
        if args.json:
            print(json.dumps({"scope": scope, "files_checked": checked, "finding_count": len(matches),
                              "decision": "blocked" if matches else "passed", "findings": matches},
                             ensure_ascii=True, sort_keys=True))
        else:
            print(f"Keygate {'BLOCKED' if matches else 'PASS'} | {checked} files checked | {len(matches)} findings")
            for item in matches:
                name = json.dumps(item["path"], ensure_ascii=True)
                print(f"  {name}  line {item['line']}  {item['rule']}")
            if matches:
                print("Remove the sensitive value, stage the correction and run the check again.")
        return 1 if matches else 0
    except (hooks.HookError, ScanError) as error:
        print(f"Keygate could not complete the requested operation. {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Keygate could not read the required local data. Check repository access and retry.", file=sys.stderr)
        return 2
