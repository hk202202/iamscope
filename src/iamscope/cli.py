"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence, TextIO

from iamscope import __version__
from iamscope.audit import audit_policy
from iamscope.diff import diff_policies
from iamscope.generate import load_events, policy_from_events
from iamscope.load import Policy, load_policy, parse_policy
from iamscope.render import (
    render_diff_json,
    render_diff_table,
    render_json,
    render_sarif,
    render_table,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iamscope",
        description="Audit AWS IAM policy JSON for overly broad permissions.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"iamscope {__version__}",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    audit = commands.add_parser("audit", help="Audit a policy document")
    audit.add_argument("policy", help="Path to a policy JSON file, or - for stdin")
    audit.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Output format (default: table)",
    )
    audit.add_argument(
        "--fail-on",
        choices=("low", "medium", "high"),
        help="Exit 1 when a finding is at or above this severity",
    )
    audit.add_argument("--output", "-o", help="Write the report to this file")
    audit.set_defaults(handler=_cmd_audit)

    generate = commands.add_parser(
        "generate",
        help="Build a least-privilege policy from CloudTrail events",
    )
    generate.add_argument(
        "--cloudtrail",
        required=True,
        help="Path to CloudTrail JSON, or - for stdin",
    )
    generate.add_argument("--output", "-o", help="Write the policy to this file")
    generate.set_defaults(handler=_cmd_generate)

    diff = commands.add_parser(
        "diff",
        help="Show what a new policy allows that the old one did not",
    )
    diff.add_argument("old", help="Path to the previous policy JSON")
    diff.add_argument("new", help="Path to the new policy JSON")
    diff.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table)",
    )
    diff.add_argument(
        "--fail-on-wider",
        action="store_true",
        help="Exit 1 when the new policy is wider",
    )
    diff.add_argument("--output", "-o", help="Write the diff to this file")
    diff.set_defaults(handler=_cmd_diff)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(None if argv is None else list(argv))
    try:
        return args.handler(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _cmd_audit(args: argparse.Namespace) -> int:
    policy = _policy_from_arg(args.policy)
    report = audit_policy(policy)
    if args.format == "json":
        text = render_json(report)
    elif args.format == "sarif":
        text = render_sarif(report)
    else:
        text = render_table(report)
    _emit(text, args.output)
    if args.fail_on and report.at_or_above(args.fail_on):
        return 1
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    if args.cloudtrail == "-":
        document = _json_from_stdin("CloudTrail")
    else:
        document = load_events(args.cloudtrail)
    text = json.dumps(policy_from_events(document), indent=2) + "\n"
    _emit(text, args.output)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    old = load_policy(args.old)
    new = load_policy(args.new)
    items = diff_policies(old, new)
    if args.format == "json":
        text = render_diff_json(items, old.path, new.path)
    else:
        text = render_diff_table(items)
    _emit(text, args.output)
    if args.fail_on_wider and items:
        return 1
    return 0


def _policy_from_arg(path: str) -> Policy:
    if path == "-":
        text, document = _read_json_stdin("policy")
        return parse_policy(document, source_text=text, path="<stdin>")
    return load_policy(path)


def _json_from_stdin(label: str) -> object:
    _text, document = _read_json_stdin(label)
    return document


def _read_json_stdin(label: str) -> tuple[str, object]:
    text = _stdin().read()
    try:
        return text, json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {label} stdin: {exc.msg}") from None


def _stdin() -> TextIO:
    return sys.stdin


def _emit(text: str, output: Optional[str]) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"wrote {output}", file=sys.stderr)
        return
    sys.stdout.write(text)
