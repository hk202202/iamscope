"""Policy builders shared by the tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from iamscope.load import Policy, parse_policy
from iamscope.model import Report

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def allow(
    action: Any = "s3:GetObject",
    resource: Any = "*",
    *,
    effect: str = "Allow",
    sid: Optional[str] = None,
    not_action: Any = None,
    not_resource: Any = None,
    condition: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": effect}
    if sid is not None:
        statement["Sid"] = sid
    if not_action is not None:
        statement["NotAction"] = not_action
    else:
        statement["Action"] = action
    if not_resource is not None:
        statement["NotResource"] = not_resource
    elif resource is not None:
        statement["Resource"] = resource
    if condition is not None:
        statement["Condition"] = condition
    return statement


def policy(*statements: dict[str, Any]) -> Policy:
    return parse_policy({"Version": "2012-10-17", "Statement": list(statements)})


def rule_ids(report: Report) -> list[str]:
    return [finding.rule_id for finding in report.findings]
