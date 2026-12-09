"""The command exists, reports its version, builds a JSON report, and is honest about what isn't built."""

import no_azure  # noqa: F401  (first: no test may reach a real tenant)

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from vnethawk import __version__
from vnethawk.cli import main

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo"
SNAP = DEMO / "snapshot.json"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as e:  # argparse exits for --version / --help / bad args
            code = e.code
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"vnethawk {__version__}")

    def test_no_command_prints_help(self):
        code, out, _ = run()
        self.assertEqual(code, 0)
        for cmd in ("scan", "collect", "report", "serve"):
            self.assertIn(cmd, out)

    def test_unbuilt_commands_say_which_phase(self):
        code, _, err = run("serve")
        self.assertEqual(code, 1)
        self.assertIn("phase", err)

    def test_tests_cannot_reach_azure(self):
        self.assertEqual(os.environ["AZURE_CONFIG_DIR"], no_azure.EMPTY_AZURE_CONFIG)
        self.assertEqual(os.listdir(no_azure.EMPTY_AZURE_CONFIG), [])

    def test_auth_only_offers_cli_for_now(self):
        code, _, err = run("scan", "--auth", "managed-identity")
        self.assertEqual(code, 2)  # argparse rejects it until `serve` exists
        self.assertIn("invalid choice", err)

    def test_report_json_to_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run("report", "--snapshot", str(SNAP), "--config", str(DEMO / "vnethawk.toml"),
                                 "--format", "json", "--out", tmp)
            self.assertFalse((Path(tmp) / "report.html").exists())
            self.assertEqual(code, 0, err)
            self.assertIn("VNH-OVL-001", out)
            report = json.loads((Path(tmp) / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["format"], "vnethawk.report/1")
        self.assertEqual(report["summary"]["findings"]["high"], 2)

    def test_report_json_to_stdout_keeps_stdout_clean(self):
        code, out, err = run("report", "--snapshot", str(SNAP), "--format", "json", "--out", "-")
        self.assertEqual(code, 0, err)
        json.loads(out)               # stdout is pure JSON, so it can be piped to jq
        self.assertIn("suggested", err)

    def test_report_bad_input_is_a_clean_error(self):
        code, _, err = run("report", "--snapshot", "does-not-exist.json", "--format", "json")
        self.assertEqual(code, 1)
        self.assertIn("does-not-exist.json", err)


if __name__ == "__main__":
    unittest.main()
