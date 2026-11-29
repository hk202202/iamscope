"""Compare two policies and report ways the new one is wider.

Coverage is syntactic. ``s3:*`` covers ``s3:GetObject``. A new action pattern
that the old policy does not already include is a widening, as is a resource
pattern the old resources do not cover, and a Condition that disappeared.
Condition bodies are not compared; only removal is reported.
"""

from __future__ import annotations

from iamscope.load import Policy, Statement
from iamscope.match import action_covers, glob_covers, is_unrestricted_action, normalize
from iamscope.model import Widening


def diff_policies(old: Policy, new: Policy) -> list[Widening]:
    items: list[Widening] = []
    for statement in new.statements:
        if not statement.is_allow:
            continue
        if statement.not_actions:
            if not _not_action_covered(old, statement):
                items.append(
                    Widening(
                        kind="not-action",
                        message=(
                            "NotAction Allow is present and is not covered by the old policy."
                        ),
                        old_statement_index=None,
                        new_statement_index=statement.index,
                    )
                )
            continue
        if statement.not_resources and not _not_resource_covered(old, statement):
            items.append(
                Widening(
                    kind="not-resource",
                    message="NotResource Allow is present and is not covered by the old policy.",
                    old_statement_index=None,
                    new_statement_index=statement.index,
                )
            )
        for action in statement.actions:
            cover = _covering_statements(old, action)
            if not cover:
                items.append(
                    Widening(
                        kind="action",
                        message=f"New allow action {action} is not covered by the old policy.",
                        old_statement_index=None,
                        new_statement_index=statement.index,
                    )
                )
                continue
            if not statement.not_resources:
                old_resources = _resources_from(cover)
                for resource in statement.resources:
                    if any(glob_covers(old_resource, resource) for old_resource in old_resources):
                        continue
                    items.append(
                        Widening(
                            kind="resource",
                            message=(
                                f'Resource "{resource}" for {action} is broader '
                                "than the old policy."
                            ),
                            old_statement_index=cover[0].index,
                            new_statement_index=statement.index,
                        )
                    )
            if not statement.condition and all(item.condition for item in cover):
                items.append(
                    Widening(
                        kind="condition",
                        message=f"Condition removed from {action}.",
                        old_statement_index=cover[0].index,
                        new_statement_index=statement.index,
                    )
                )
    return _dedupe(items)


def _covering_statements(policy: Policy, action: str) -> list[Statement]:
    found: list[Statement] = []
    for statement in policy.statements:
        if not statement.is_allow:
            continue
        if statement.not_actions:
            if _not_action_allows(statement, action):
                found.append(statement)
            continue
        if any(action_covers(pattern, action) for pattern in statement.actions):
            found.append(statement)
    return found


def _not_action_allows(statement: Statement, action: str) -> bool:
    """True when a NotAction Allow grants the whole action pattern."""
    for excluded in statement.not_actions:
        if action_covers(excluded, action) or action_covers(action, excluded):
            return False
    return True


def _not_action_covered(old: Policy, statement: Statement) -> bool:
    new_set = {normalize(item) for item in statement.not_actions}
    for old_statement in old.statements:
        if not old_statement.is_allow:
            continue
        if any(is_unrestricted_action(pattern) for pattern in old_statement.actions):
            return True
        old_set = {normalize(item) for item in old_statement.not_actions}
        if old_set and old_set == new_set:
            return True
    return False


def _not_resource_covered(old: Policy, statement: Statement) -> bool:
    new_set = {normalize(item) for item in statement.not_resources}
    for old_statement in old.statements:
        if not old_statement.is_allow:
            continue
        if any(normalize(resource) == "*" for resource in old_statement.resources):
            return True
        old_set = {normalize(item) for item in old_statement.not_resources}
        if old_set and old_set == new_set:
            return True
    return False


def _resources_from(statements: list[Statement]) -> list[str]:
    resources: list[str] = []
    for statement in statements:
        if statement.not_resources:
            return ["*"]
        resources.extend(statement.resources)
    return resources


def _dedupe(items: list[Widening]) -> list[Widening]:
    seen: set[tuple] = set()
    unique: list[Widening] = []
    for item in items:
        key = (
            item.kind,
            item.message,
            item.old_statement_index,
            item.new_statement_index,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    unique.sort(
        key=lambda item: (
            item.new_statement_index if item.new_statement_index is not None else -1,
            item.kind,
            item.message,
        )
    )
    return unique
