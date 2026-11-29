"""Text, JSON, and SARIF renderers."""

from __future__ import annotations

import json
from typing import Optional, Sequence

from iamscope import __version__
from iamscope.model import Finding, Report, Widening
from iamscope.rules import RULES, SARIF_LEVEL, SEVERITY_SCORE

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)


def render_table(report: Report) -> str:
    headers = ("SEVERITY", "RULE", "STMT", "FINDING")
    rows = []
    for finding in report.findings:
        statement = "-" if finding.statement_index is None else str(finding.statement_index)
        rows.append((finding.severity, finding.rule_id, statement, finding.message))
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def format_row(row: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row)).rstrip()

    lines = [format_row(headers), format_row(tuple("-" * width for width in widths))]
    for row, finding in zip(rows, report.findings):
        lines.append(format_row(row))
        lines.append(f"  fix: {finding.fix_hint}")
    summary = report.summary
    lines.append("")
    lines.append(
        f"{summary['high']} high, {summary['medium']} medium, {summary['low']} low"
    )
    return "\n".join(lines) + "\n"


def render_json(report: Report) -> str:
    payload = {
        "tool": "iamscope",
        "version": __version__,
        "policy": report.policy_path,
        "findings": [_finding_dict(finding) for finding in report.findings],
        "summary": report.summary,
    }
    return json.dumps(payload, indent=2) + "\n"


def render_sarif(report: Report) -> str:
    uri = (report.policy_path or "policy.json").replace("\\", "/")
    document = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "iamscope",
                        "version": __version__,
                        "informationUri": "https://github.com/hk202202/iamscope",
                        "rules": [_sarif_rule(rule_id) for rule_id in RULES],
                    }
                },
                "results": [_sarif_result(finding, uri) for finding in report.findings],
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def render_diff_table(items: Sequence[Widening]) -> str:
    if not items:
        return "No widening detected.\n"
    headers = ("KIND", "OLD", "NEW", "DETAIL")
    rows = []
    for item in items:
        old = "-" if item.old_statement_index is None else str(item.old_statement_index)
        new = "-" if item.new_statement_index is None else str(item.new_statement_index)
        rows.append((item.kind, old, new, item.message))
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def format_row(row: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row)).rstrip()

    lines = [format_row(headers), format_row(tuple("-" * width for width in widths))]
    lines.extend(format_row(row) for row in rows)
    noun = "widening" if len(items) == 1 else "widenings"
    lines.append("")
    lines.append(f"{len(items)} {noun}.")
    return "\n".join(lines) + "\n"


def render_diff_json(
    items: Sequence[Widening],
    old_path: Optional[str],
    new_path: Optional[str],
) -> str:
    payload = {
        "tool": "iamscope",
        "version": __version__,
        "old": old_path,
        "new": new_path,
        "widened": [
            {
                "kind": item.kind,
                "message": item.message,
                "old_statement_index": item.old_statement_index,
                "new_statement_index": item.new_statement_index,
            }
            for item in items
        ],
        "summary": {"widened": len(items)},
    }
    return json.dumps(payload, indent=2) + "\n"


def _finding_dict(finding: Finding) -> dict[str, object]:
    rule = RULES[finding.rule_id]
    return {
        "rule_id": finding.rule_id,
        "rule_name": rule.name,
        "severity": finding.severity,
        "statement_index": finding.statement_index,
        "statement_sid": finding.statement_sid,
        "line": finding.line,
        "message": finding.message,
        "fix_hint": finding.fix_hint,
        "actions": list(finding.actions),
    }


def _sarif_rule(rule_id: str) -> dict[str, object]:
    rule = RULES[rule_id]
    return {
        "id": rule.rule_id,
        "name": rule.name,
        "shortDescription": {"text": rule.summary},
        "fullDescription": {"text": rule.summary},
        "help": {"text": rule.fix_hint},
        "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
        "properties": {"security-severity": SEVERITY_SCORE[rule.severity]},
    }


def _sarif_result(finding: Finding, uri: str) -> dict[str, object]:
    return {
        "ruleId": finding.rule_id,
        "level": SARIF_LEVEL[finding.severity],
        "message": {"text": f"{finding.message} Fix: {finding.fix_hint}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": finding.line},
                }
            }
        ],
        "partialFingerprints": {
            "iamscope/v1": (
                f"{finding.rule_id}/{finding.statement_index}/{finding.message}"
            )
        },
        "properties": {
            "severity": finding.severity,
            "statementIndex": finding.statement_index,
        },
    }
