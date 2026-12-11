from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch

from keygate.cli import main
from keygate.git_scan import ScanError


class ReportingTests(unittest.TestCase):
    def test_token_in_filename_and_terminal_escape_are_sanitized(self):
        marker = "sb_" + "secret_" + "A" * 32
        points = [(marker + ".txt", 5, "supabase-secret"), ("line\n\x1b[31m", 1, "private-key")]
        for opts in (["audit"], ["audit", "--json"]):
            out = StringIO()
            with redirect_stdout(out), patch("keygate.cli.scan_repo", return_value=(2, points)):
                self.assertEqual(main(opts), 1)
            self.assertNotIn(marker, out.getvalue())
            self.assertNotIn("\x1b", out.getvalue())
            self.assertIn("[redacted path]", out.getvalue())
            if "--json" in opts:
                self.assertEqual(json.loads(out.getvalue())["finding_count"], 2)

    def test_coverage_failure_is_distinct_from_passing_or_a_finding(self):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err), patch("keygate.cli.scan_repo", side_effect=ScanError("Incomplete.")):
            self.assertEqual(main(["staged", "--json"]), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("Incomplete.", err.getvalue())
