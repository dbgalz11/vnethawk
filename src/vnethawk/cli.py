"""
Command-line entry point.

    vnethawk scan      collect from Azure, then write the report (one-off, run as you)
    vnethawk collect   collect from Azure into a snapshot file only
    vnethawk report    build the report from an existing snapshot (no Azure access)
    vnethawk serve     scheduled collect + report under a managed identity / SP

`collect` and `report` are separate so a snapshot can be re-reported offline,
used as test data, or shared without giving anyone access to Azure.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from vnethawk import __version__

# Which roadmap phase (README) delivers each command. Shown to the user until it exists.
_NOT_YET = {
    "serve": 5,
}


def _add_scope_args(p: argparse.ArgumentParser) -> None:
    scope = p.add_argument_group("scope (default: every subscription you can read)")
    scope.add_argument("--management-group", metavar="ID",
                       help="limit discovery to one management group, e.g. the tenant root")
    scope.add_argument("--subscription", metavar="ID", action="append", default=[],
                       help="limit discovery to a subscription; repeat for more")


def _add_auth_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument("--auth", choices=["cli", "stdin"], default="cli",
                   help="how to get an Azure token. 'cli' (default) uses your current `az login`; "
                        "'stdin' reads one ARM token from a pipe, for containers. "
                        "Managed identity and service principal arrive with `serve`.")
    p.add_argument("--tenant", metavar="ID",
                   help="tenant to scan, if your `az login` has access to more than one "
                        "(default: the tenant of your current az account)")


def _add_output_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", metavar="FILE",
                   help="vnethawk.toml with pools, reserved ranges and tenants "
                        "(optional: pools are suggested when omitted)")
    p.add_argument("--out", metavar="DIR", default="vnethawk-out",
                   help="output folder, or '-' to print the report to stdout (default: %(default)s)")
    p.add_argument("--redact", action="store_true",
                   help="replace names and IDs with tokens so the report can be shared "
                        "(IP addresses stay; the snapshot itself is never redacted)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vnethawk",
        description="Find free, safe address space in Azure: what's used, what's free, "
                    "and which overlaps actually break routing.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("scan", help="collect from Azure and write the report (run as you)")
    _add_scope_args(p)
    _add_auth_arg(p)
    p.add_argument("--format", choices=["html", "json"], default="html",
                   help="report format (default: %(default)s)")
    _add_output_args(p)

    p = sub.add_parser("collect", help="collect from Azure into a snapshot file only")
    _add_scope_args(p)
    _add_auth_arg(p)
    p.add_argument("--out", metavar="DIR", default="vnethawk-out",
                   help="output folder (default: %(default)s)")

    p = sub.add_parser("report", help="build the report from a snapshot (no Azure access)")
    p.add_argument("--snapshot", metavar="FILE", required=True, help="snapshot.json from `collect`")
    p.add_argument("--format", choices=["html", "json"], default="html",
                   help="report format (default: %(default)s)")
    _add_output_args(p)

    p = sub.add_parser("serve", help="scheduled collect + report under a managed identity or SP")
    p.add_argument("--config", metavar="FILE")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    phase = _NOT_YET.get(args.command)
    if phase is not None:
        print(f"vnethawk {args.command}: not built yet (arrives in phase {phase}, see the roadmap in the README).",
              file=sys.stderr)
        return 1
    try:
        if args.command == "report":
            return _report(args)
        if args.command == "collect":
            return 0 if _collect(args) else 1
        if args.command == "scan":
            return _scan(args)
    except KeyboardInterrupt:
        print(f"\nvnethawk {args.command}: interrupted.", file=sys.stderr)
        return 130
    return 0  # pragma: no cover


def _fail(cmd: str, message: object) -> int:
    print(f"vnethawk {cmd}: {message}", file=sys.stderr)
    return 1


def _out_dir(arg: str) -> Path:
    """The output folder, created and checked BEFORE any work, so a long scan never ends
    in "permission denied". Raises OSError with a message that says what to do."""
    out = Path(arg)
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise OSError(f"can't create output folder {out}: {e.strerror}") from None
    if not os.access(out, os.W_OK):
        hint = ""
        if Path("/.dockerenv").exists() or os.getuid() == 10001:
            hint = ('\nIn a container: run as your own user so it can write the mounted folder '
                    '(docker run --user "$(id -u):$(id -g)" ...). With Colima, also check the folder '
                    'is under your home directory; only that is shared with the VM by default.')
        raise OSError(f"can't write to output folder {out}{hint}")
    return out


def _collect(args: argparse.Namespace, tokens=None, arm=None) -> Path | None:
    """Read Azure into a snapshot file. Returns its path, or None after printing why not."""
    from vnethawk.collect.arm import Arm, ArmError
    from vnethawk.collect.auth import AuthError, AzureCliToken, StdinToken
    from vnethawk.collect.collector import Collector
    from vnethawk.model.snapshot import Snapshot

    cmd = args.command
    if args.out == "-":
        _fail(cmd, "--out - only works with `report`; scan and collect need a folder for the snapshot.")
        return None
    try:
        out = _out_dir(args.out)
    except OSError as e:
        _fail(cmd, e)
        return None
    try:
        if tokens is None:
            tokens = StdinToken() if args.auth == "stdin" else AzureCliToken(tenant=args.tenant)
        acct = tokens.account()
        tenant = tokens.tenant
        if args.auth == "stdin" and args.tenant and args.tenant.lower() != tenant:
            raise AuthError(f"--tenant {args.tenant} doesn't match the piped token's tenant ({tenant})")
        scope = (f"management group {args.management_group}" if args.management_group
                 else f"{len(args.subscription)} subscription(s)" if args.subscription
                 else "every subscription you can read")
        source = "Azure CLI account" if args.auth == "cli" else "Token from stdin"
        where = f"{acct['tenant_name']} ({tenant})" if acct.get("tenant_name") else tenant
        print(f"{source}: {acct['user']}  tenant: {where}", file=sys.stderr)
        print(f"Scope: {scope}. Read-only.", file=sys.stderr)
        snapshot = Collector(arm or Arm(tokens), tenant, args.subscription, args.management_group).run()
    except (AuthError, ArmError) as e:
        _fail(cmd, e)
        return None
    Snapshot.from_dict(snapshot)  # the collector must always write a valid snapshot

    path = out / (snapshot["collected_at"].replace(":", "") + ".snapshot.json")
    try:
        path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    except OSError as e:
        _fail(cmd, f"can't write {path}: {e.strerror}")
        return None
    print(f"Wrote {path}", file=sys.stderr)
    return path


def _scan(args: argparse.Namespace) -> int:
    path = _collect(args)
    if path is None:
        return 1
    print(file=sys.stderr)
    args.snapshot = str(path)
    return _report(args)


def _report(args: argparse.Namespace) -> int:
    from vnethawk.checks.catalogue import run_checks
    from vnethawk.model.build import build_model
    from vnethawk.model.config import ConfigError, load_config
    from vnethawk.model.snapshot import SnapshotError, load_snapshot
    from vnethawk.report import html_report
    from vnethawk.report.json_report import render, summary_text
    from vnethawk.report.redact import redact

    try:
        snapshot = load_snapshot(args.snapshot)
        config = load_config(args.config)
    except (SnapshotError, ConfigError, OSError) as e:
        return _fail(args.command, e)

    model = build_model(snapshot, config)
    report = render(model, run_checks(model))
    if args.redact:
        report = redact(report)
    if args.format == "html":
        text, name = html_report.render(report), "report.html"
    else:
        text, name = json.dumps(report, indent=2) + "\n", "report.json"
    if args.out == "-":
        sys.stdout.write(text)
        print(summary_text(report), file=sys.stderr)
        return 0
    try:
        out = _out_dir(args.out)
    except OSError as e:
        return _fail(args.command, e)
    try:
        (out / name).write_text(text, encoding="utf-8")
    except OSError as e:
        return _fail(args.command, f"can't write {out / name}: {e.strerror}")
    print(summary_text(report))
    print(f"\nWrote {out / name}" + ("  (redacted)" if args.redact else ""))
    return 0

if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
