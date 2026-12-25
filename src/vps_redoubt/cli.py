"""Command line interface for vps-redoubt."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .audit import run_audit
from .checks import CHECKS
from .context import Context
from .report import render_json, render_markdown, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vps-redoubt",
        description="Read-only security checkup for Linux VPS servers. It never modifies the system.",
        epilog="Run 'vps-redoubt checks' to list every check.",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = parser.add_subparsers(dest="command", metavar="command")

    audit = sub.add_parser("audit", help="audit the local host or a prepared root directory")
    audit.add_argument("--root", default="/", help="root directory to inspect (default: /)")
    audit.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="output format (default: text)",
    )
    audit.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")
    audit.add_argument(
        "--tls",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="also check the TLS certificate expiry of HOST (repeatable)",
    )
    audit.add_argument(
        "--fail-under",
        type=int,
        default=None,
        metavar="N",
        help="exit with status 1 when the score is below N (useful in CI)",
    )
    audit.add_argument("--no-color", action="store_true", help="disable ANSI colors in text output")

    sub.add_parser("checks", help="list all available checks and exit")
    return parser


def _cmd_audit(args: argparse.Namespace) -> int:
    ctx = Context(root=Path(args.root), tls_targets=tuple(args.tls))
    result = run_audit(ctx)

    if args.format == "json":
        rendered = render_json(result)
    elif args.format == "markdown":
        rendered = render_markdown(result)
    else:
        use_color = (
            not args.no_color
            and not args.output
            and "NO_COLOR" not in os.environ
            and hasattr(sys.stdout, "isatty")
            and sys.stdout.isatty()
        )
        rendered = render_text(result, color=bool(use_color))

    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"vps-redoubt: could not write {args.output}: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            sys.stdout.write(rendered)
        except BrokenPipeError:
            return 0

    if args.fail_under is not None:
        if result.score is None or result.score < args.fail_under:
            return 1
    return 0


def _cmd_checks() -> int:
    id_width = max(len(c.id) for c in CHECKS)
    cat_width = max(len(c.category) for c in CHECKS)
    print(f"{'ID'.ljust(id_width)}  {'SEVERITY'.ljust(8)}  {'CATEGORY'.ljust(cat_width)}  TITLE")
    for check in CHECKS:
        print(
            f"{check.id.ljust(id_width)}  {check.severity.value.ljust(8)}  "
            f"{check.category.ljust(cat_width)}  {check.title}"
        )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "checks":
        return _cmd_checks()
    parser.print_help()
    return 0
