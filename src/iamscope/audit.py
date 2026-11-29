"""Rule engine for identity-based IAM policies.

Findings describe Allow patterns. An explicit Deny is not treated as canceling
an Allow: which statement wins depends on conditions, which this checker does
not evaluate. NotAction Allow is reported on its own and is not expanded into
every privilege-escalation rule.
"""

from __future__ import annotations

from typing import Optional, Sequence

from iamscope.load import Policy, Statement
from iamscope.match import (
    SENSITIVE_ACTIONS,
    action_kind,
    action_matches,
    is_partial_wildcard,
    is_service_wildcard,
    is_star_resource,
    is_unrestricted_action,
    normalize,
)
from iamscope.model import Finding, Report
from iamscope.rules import ESCALATION_PAIRS, RULES, SINGLE_ESCALATIONS


def audit_policy(policy: Policy) -> Report:
    findings: list[Finding] = []
    for statement in policy.statements:
        findings.extend(_statement_findings(statement))
    findings.extend(_escalation_findings(policy))
    findings.sort(key=_sort_key)
    return Report(policy_path=policy.path, findings=tuple(findings))


def _sort_key(finding: Finding) -> tuple[int, int, str, str]:
    severity_order = {"high": 0, "medium": 1, "low": 2}
    index = finding.statement_index if finding.statement_index is not None else -1
    return (severity_order[finding.severity], index, finding.rule_id, finding.message)


def _statement_findings(statement: Statement) -> list[Finding]:
    if not statement.is_allow:
        return []
    findings: list[Finding] = []
    findings.extend(_action_shape_findings(statement))
    resource_finding = _resource_star_finding(statement)
    if resource_finding is not None:
        findings.append(resource_finding)
    if statement.not_actions:
        findings.append(
            _make(
                statement,
                "IAMSCOPE006",
                "NotAction with Effect Allow allows every action except the listed ones.",
                tuple(statement.not_actions),
            )
        )
    if statement.not_resources:
        findings.append(
            _make(
                statement,
                "IAMSCOPE007",
                "NotResource with Effect Allow allows every resource except the listed ones.",
                tuple(statement.not_resources),
            )
        )
    if not statement.resources and not statement.not_resources:
        findings.append(
            _make(
                statement,
                "IAMSCOPE026",
                "Allow statement has no Resource and no NotResource.",
                tuple(statement.actions or statement.not_actions),
            )
        )
    condition_finding = _missing_condition_finding(statement)
    if condition_finding is not None:
        findings.append(condition_finding)
    return findings


def _action_shape_findings(statement: Statement) -> list[Finding]:
    if statement.not_actions:
        return []
    unrestricted = [item for item in statement.actions if is_unrestricted_action(item)]
    service = [item for item in statement.actions if is_service_wildcard(item)]
    partial = [item for item in statement.actions if is_partial_wildcard(item)]
    findings: list[Finding] = []
    if unrestricted:
        findings.append(
            _make(
                statement,
                "IAMSCOPE001",
                f'Action {_quoted(unrestricted)} allows every AWS API.',
                tuple(unrestricted),
            )
        )
    if service:
        findings.append(
            _make(
                statement,
                "IAMSCOPE002",
                f"Action {_quoted(service)} allows every action in the service.",
                tuple(service),
            )
        )
    if partial:
        findings.append(
            _make(
                statement,
                "IAMSCOPE003",
                f"Action {_quoted(partial)} is a wildcard.",
                tuple(partial),
            )
        )
    return findings


def _resource_star_finding(statement: Statement) -> Optional[Finding]:
    if not _has_star_resource(statement):
        return None
    if statement.not_actions:
        return _make(
            statement,
            "IAMSCOPE004",
            'Resource "*" with NotAction allows mutating actions on every resource.',
            ("*",),
        )
    mutating = [item for item in statement.actions if action_kind(item) == "mutating"]
    if mutating:
        noun = "action" if len(mutating) == 1 else "actions"
        return _make(
            statement,
            "IAMSCOPE004",
            f'Resource "*" allows mutating {noun} {_quoted(mutating)}.',
            tuple(mutating),
        )
    reads = [item for item in statement.actions if action_kind(item) == "read"]
    if reads:
        noun = "action" if len(reads) == 1 else "actions"
        return _make(
            statement,
            "IAMSCOPE005",
            f'Resource "*" allows read {noun} {_quoted(reads)}.',
            tuple(reads),
        )
    return None


def _missing_condition_finding(statement: Statement) -> Optional[Finding]:
    if statement.condition:
        return None
    allowed = _sensitive_actions(statement)
    if not allowed:
        return None
    if statement.not_actions:
        message = "NotAction Allow includes sensitive actions and has no Condition."
    elif len(allowed) == 1:
        message = f"Sensitive action {_quoted(allowed)} has no Condition."
    else:
        message = f"Sensitive actions {_quoted(allowed)} have no Condition."
    return _make(statement, "IAMSCOPE008", message, tuple(allowed))


def _sensitive_actions(statement: Statement) -> list[str]:
    """Sensitive actions this Allow statement grants, in catalog order."""
    found: list[str] = []
    for action in SENSITIVE_ACTIONS:
        if statement.not_actions:
            excluded = any(action_matches(pattern, action) for pattern in statement.not_actions)
            if not excluded:
                found.append(action)
            continue
        if any(action_matches(pattern, action) for pattern in statement.actions):
            found.append(action)
    return found


def _escalation_findings(policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, action, clause in SINGLE_ESCALATIONS:
        for statement in policy.statements:
            patterns = _granting_patterns(statement, action)
            if not patterns:
                continue
            via = _via(patterns, action)
            findings.append(
                _make(
                    statement,
                    rule_id,
                    f"Allows {action}{via}, which {clause}.",
                    tuple(patterns),
                )
            )
    for rule_id, left, right in ESCALATION_PAIRS:
        left_statements = _granters(policy, left)
        right_statements = _granters(policy, right)
        if not left_statements or not right_statements:
            continue
        findings.append(_pair_finding(rule_id, left, right, left_statements, right_statements))
    for statement in policy.statements:
        if _granting_patterns(statement, "sts:AssumeRole") and _has_star_resource(statement):
            findings.append(
                _make(
                    statement,
                    "IAMSCOPE012",
                    'sts:AssumeRole is allowed on Resource "*".',
                    ("sts:AssumeRole",),
                )
            )
    return findings


def _pair_finding(
    rule_id: str,
    left: str,
    right: str,
    left_statements: Sequence[Statement],
    right_statements: Sequence[Statement],
) -> Finding:
    indices = sorted({item.index for item in list(left_statements) + list(right_statements)})
    primary = _statement_by_index(left_statements, right_statements, indices[0])
    if len(indices) == 1:
        message = (
            f"Statement {indices[0]}{_sid_label(primary)} allows {left} and {right}, "
            "a known privilege-escalation pair."
        )
    else:
        message = (
            f"{left} ({_where(left_statements)}) together with {right} "
            f"({_where(right_statements)}) is a known privilege-escalation pair."
        )
    sid = primary.sid if len(indices) == 1 else None
    return Finding(
        rule_id=rule_id,
        severity=RULES[rule_id].severity,
        statement_index=indices[0],
        message=message,
        fix_hint=RULES[rule_id].fix_hint,
        actions=(left, right),
        statement_sid=sid,
        line=primary.line,
    )


def _statement_by_index(
    left_statements: Sequence[Statement],
    right_statements: Sequence[Statement],
    index: int,
) -> Statement:
    for statement in list(left_statements) + list(right_statements):
        if statement.index == index:
            return statement
    return left_statements[0]


def _granters(policy: Policy, action: str) -> list[Statement]:
    return [
        statement
        for statement in policy.statements
        if _granting_patterns(statement, action)
    ]


def _granting_patterns(statement: Statement, action: str) -> list[str]:
    """Action patterns that include ``action``. NotAction is not expanded."""
    if not statement.is_allow or statement.not_actions:
        return []
    return [pattern for pattern in statement.actions if action_matches(pattern, action)]


def _via(patterns: Sequence[str], action: str) -> str:
    if len(patterns) == 1 and normalize(patterns[0]) == normalize(action):
        return ""
    return " via " + ", ".join(patterns)


def _has_star_resource(statement: Statement) -> bool:
    if statement.not_resources:
        return False
    return any(is_star_resource(resource) for resource in statement.resources)


def _where(statements: Sequence[Statement]) -> str:
    parts: list[str] = []
    seen: set[int] = set()
    for statement in statements:
        if statement.index in seen:
            continue
        seen.add(statement.index)
        parts.append(f"statement {statement.index}{_sid_label(statement)}")
    return "; ".join(parts)


def _sid_label(statement: Statement) -> str:
    if statement.sid:
        return f", Sid {statement.sid}"
    return ""


def _quoted(values: Sequence[str], limit: int = 4) -> str:
    shown = list(values)[:limit]
    text = ", ".join(f'"{item}"' for item in shown)
    extra = len(values) - len(shown)
    if extra > 0:
        text += f" (+{extra} more)"
    return text


def _make(
    statement: Statement,
    rule_id: str,
    message: str,
    actions: tuple[str, ...],
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        severity=rule.severity,
        statement_index=statement.index,
        message=message,
        fix_hint=rule.fix_hint,
        actions=actions,
        statement_sid=statement.sid,
        line=statement.line,
    )
