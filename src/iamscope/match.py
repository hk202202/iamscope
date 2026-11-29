"""IAM action and resource wildcard matching.

Patterns follow IAM syntax: ``*`` matches any length and ``?`` matches one
character. Comparison is case-insensitive, matching IAM action names.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Pattern

# Leading literals of action names that change infrastructure or credentials.
# A trailing wildcard is classified from this prefix (``Delete*`` is mutating).
MUTATING_PREFIXES: tuple[str, ...] = (
    "abort",
    "accept",
    "add",
    "approve",
    "associate",
    "attach",
    "authorize",
    "cancel",
    "change",
    "copy",
    "create",
    "deactivate",
    "decline",
    "delete",
    "deregister",
    "detach",
    "disable",
    "disassociate",
    "enable",
    "execute",
    "grant",
    "import",
    "invoke",
    "modify",
    "pass",
    "publish",
    "put",
    "reboot",
    "register",
    "reject",
    "remove",
    "reset",
    "restore",
    "resume",
    "revoke",
    "rotate",
    "run",
    "send",
    "set",
    "start",
    "stop",
    "submit",
    "suspend",
    "tag",
    "terminate",
    "untag",
    "update",
    "upload",
    "write",
)

READ_PREFIXES: tuple[str, ...] = (
    "batchget",
    "check",
    "decrypt",
    "describe",
    "filter",
    "get",
    "head",
    "list",
    "lookup",
    "query",
    "scan",
    "search",
    "select",
    "view",
)

# Actions that should carry a Condition. Canonical IAM spelling; matching is
# case-insensitive.
SENSITIVE_ACTIONS: tuple[str, ...] = (
    "ec2:AuthorizeSecurityGroupIngress",
    "iam:AddUserToGroup",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:CreatePolicyVersion",
    "iam:CreateUser",
    "iam:DeleteUser",
    "iam:PassRole",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:SetDefaultPolicyVersion",
    "iam:UpdateAssumeRolePolicy",
    "iam:UpdateLoginProfile",
    "kms:Decrypt",
    "kms:ScheduleKeyDeletion",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "sts:AssumeRole",
    "sts:AssumeRoleWithSAML",
    "sts:AssumeRoleWithWebIdentity",
)

# Resource values that grant every resource.
STAR_RESOURCES = frozenset(
    {
        "*",
        "arn:aws:*:*:*:*",
        "arn:aws:*:*:*:*/*",
        "arn:*:*:*:*:*",
        "arn:*:*:*:*:*/*",
    }
)


def normalize(value: str) -> str:
    return value.strip().lower()


def is_unrestricted_action(pattern: str) -> bool:
    """True for ``*`` and ``*:*``."""
    return normalize(pattern) in {"*", "*:*"}


def is_service_wildcard(pattern: str) -> bool:
    """True for ``s3:*`` and not for ``*`` or ``s3:Get*``."""
    action = normalize(pattern)
    if ":" not in action or is_unrestricted_action(action):
        return False
    service, name = action.split(":", 1)
    return bool(service) and service != "*" and name == "*"


def is_partial_wildcard(pattern: str) -> bool:
    """True for wildcards that are neither ``*`` nor a whole-service ``*``."""
    action = normalize(pattern)
    if is_unrestricted_action(action) or is_service_wildcard(action):
        return False
    return "*" in action or "?" in action


def split_action(pattern: str) -> tuple[str, str]:
    action = normalize(pattern)
    if action in {"*", "*:*"}:
        return "*", "*"
    if ":" not in action:
        return action, "*"
    service, name = action.split(":", 1)
    return service, name


@lru_cache(maxsize=2048)
def _compile(pattern: str) -> Pattern[str]:
    body: list[str] = []
    for char in pattern:
        if char == "*":
            body.append(".*")
        elif char == "?":
            body.append(".")
        else:
            body.append(re.escape(char))
    return re.compile("^" + "".join(body) + "$")


def glob_match(pattern: str, value: str) -> bool:
    """True when ``value`` matches an IAM glob ``pattern``."""
    return _compile(normalize(pattern)).fullmatch(normalize(value)) is not None


def _is_trailing_star(pattern: str) -> bool:
    return pattern.endswith("*") and "*" not in pattern[:-1] and "?" not in pattern


def glob_covers(parent: str, child: str) -> bool:
    """True when every string matched by ``child`` is matched by ``parent``.

    Trailing-star globs are compared exactly. A child glob with an embedded
    star or ``?`` that cannot be proved to sit inside ``parent`` is treated as
    not covered, so a diff would rather report a widening than hide one.
    """
    parent_n = normalize(parent)
    child_n = normalize(child)
    if parent_n == child_n or parent_n == "*":
        return True
    if "*" not in child_n and "?" not in child_n:
        return glob_match(parent_n, child_n)
    if _is_trailing_star(parent_n) and _is_trailing_star(child_n):
        return child_n[:-1].startswith(parent_n[:-1])
    return False


def action_covers(parent: str, child: str) -> bool:
    """True when action pattern ``parent`` includes everything ``child`` allows."""
    parent_n = normalize(parent)
    child_n = normalize(child)
    if parent_n in {"*", "*:*"}:
        return True
    if child_n in {"*", "*:*"}:
        return False
    parent_service, parent_name = split_action(parent_n)
    child_service, child_name = split_action(child_n)
    if not glob_covers(parent_service, child_service):
        return False
    return glob_covers(parent_name, child_name)


def action_matches(pattern: str, action: str) -> bool:
    """True when a concrete action is included in ``pattern``."""
    return action_covers(pattern, action)


def is_star_resource(resource: str) -> bool:
    return normalize(resource) in STAR_RESOURCES


def _action_stem(pattern: str) -> str:
    """Leading literal of the action name, used to classify wildcards."""
    _service, name = split_action(pattern)
    stem: list[str] = []
    for char in name:
        if char in "*?":
            break
        stem.append(char)
    return "".join(stem)


def action_kind(pattern: str) -> str:
    """Return ``mutating``, ``read``, or ``other``.

    ``*`` and ``service:*`` are mutating because they include write APIs.
    """
    if is_unrestricted_action(pattern) or is_service_wildcard(pattern):
        return "mutating"
    stem = _action_stem(pattern)
    if any(stem.startswith(prefix) for prefix in MUTATING_PREFIXES):
        return "mutating"
    if any(stem.startswith(prefix) for prefix in READ_PREFIXES):
        return "read"
    return "other"
