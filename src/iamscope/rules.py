"""Rule catalog. Fix hints describe how to tighten a policy."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

SEVERITY_SCORE = {"high": "8.0", "medium": "5.0", "low": "2.0"}
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    severity: str
    summary: str
    fix_hint: str


def _rule(
    rule_id: str,
    name: str,
    severity: str,
    summary: str,
    fix_hint: str,
) -> Rule:
    return Rule(rule_id, name, severity, summary, fix_hint)


RULES: Dict[str, Rule] = {
    rule.rule_id: rule
    for rule in (
        _rule(
            "IAMSCOPE001",
            "wildcard-action",
            "high",
            "Action is * or *:*",
            'Replace * with the specific actions this identity uses.',
        ),
        _rule(
            "IAMSCOPE002",
            "service-wildcard",
            "medium",
            "Action is a whole-service wildcard such as s3:*",
            "Replace the service wildcard with the individual actions that are required.",
        ),
        _rule(
            "IAMSCOPE003",
            "action-wildcard",
            "low",
            "Action uses a partial wildcard such as s3:Get*",
            "Replace the wildcard with the exact action names that are required.",
        ),
        _rule(
            "IAMSCOPE004",
            "resource-star-write",
            "high",
            'Resource is "*" for a mutating action',
            'Scope Resource to the ARNs this identity must change, not "*".',
        ),
        _rule(
            "IAMSCOPE005",
            "resource-star-read",
            "low",
            'Resource is "*" for a read action',
            "Scope read actions to the ARNs that are actually read.",
        ),
        _rule(
            "IAMSCOPE006",
            "not-action-allow",
            "high",
            "Effect Allow uses NotAction",
            "Replace NotAction with an explicit Action list.",
        ),
        _rule(
            "IAMSCOPE007",
            "not-resource-allow",
            "high",
            "Effect Allow uses NotResource",
            "Replace NotResource with an explicit Resource list.",
        ),
        _rule(
            "IAMSCOPE008",
            "missing-condition-sensitive",
            "medium",
            "A sensitive action is allowed with no Condition",
            "Add a Condition that constrains this action, such as aws:MultiFactorAuthPresent or iam:PassedToService.",
        ),
        _rule(
            "IAMSCOPE009",
            "priv-esc-passrole-lambda",
            "high",
            "iam:PassRole is combined with lambda:CreateFunction",
            "Remove one of the two actions, or limit iam:PassRole to one role ARN with condition iam:PassedToService set to lambda.amazonaws.com.",
        ),
        _rule(
            "IAMSCOPE010",
            "priv-esc-create-policy-version",
            "high",
            "iam:CreatePolicyVersion is allowed",
            "Remove iam:CreatePolicyVersion, or restrict it so the principal cannot set a new default version on a policy it already uses.",
        ),
        _rule(
            "IAMSCOPE011",
            "priv-esc-attach-user-policy",
            "high",
            "iam:AttachUserPolicy is allowed",
            "Remove iam:AttachUserPolicy and grant access through a fixed role or permission set.",
        ),
        _rule(
            "IAMSCOPE012",
            "priv-esc-assume-role-star",
            "high",
            'sts:AssumeRole is allowed on Resource "*"',
            "Limit sts:AssumeRole to specific role ARNs and require a Condition such as aws:MultiFactorAuthPresent.",
        ),
        _rule(
            "IAMSCOPE013",
            "priv-esc-put-user-policy",
            "high",
            "iam:PutUserPolicy is allowed",
            "Remove iam:PutUserPolicy so this identity cannot add an inline policy to a user.",
        ),
        _rule(
            "IAMSCOPE014",
            "priv-esc-set-default-policy-version",
            "high",
            "iam:SetDefaultPolicyVersion is allowed",
            "Remove iam:SetDefaultPolicyVersion so this identity cannot activate an older privileged policy version.",
        ),
        _rule(
            "IAMSCOPE015",
            "priv-esc-update-assume-role-policy",
            "high",
            "iam:UpdateAssumeRolePolicy is allowed",
            "Remove iam:UpdateAssumeRolePolicy, or limit it to roles this identity is allowed to retrust.",
        ),
        _rule(
            "IAMSCOPE016",
            "priv-esc-create-access-key",
            "high",
            "iam:CreateAccessKey is allowed",
            "Remove iam:CreateAccessKey so this identity cannot mint long-lived keys.",
        ),
        _rule(
            "IAMSCOPE017",
            "priv-esc-attach-role-policy",
            "high",
            "iam:AttachRolePolicy is allowed",
            "Remove iam:AttachRolePolicy, or limit Resource to roles that should never receive a broader managed policy.",
        ),
        _rule(
            "IAMSCOPE018",
            "priv-esc-attach-group-policy",
            "high",
            "iam:AttachGroupPolicy is allowed",
            "Remove iam:AttachGroupPolicy and manage group membership outside this identity.",
        ),
        _rule(
            "IAMSCOPE019",
            "priv-esc-put-role-policy",
            "high",
            "iam:PutRolePolicy is allowed",
            "Remove iam:PutRolePolicy so this identity cannot add an inline policy to a role.",
        ),
        _rule(
            "IAMSCOPE020",
            "priv-esc-put-group-policy",
            "high",
            "iam:PutGroupPolicy is allowed",
            "Remove iam:PutGroupPolicy so this identity cannot add an inline policy to a group.",
        ),
        _rule(
            "IAMSCOPE021",
            "priv-esc-create-login-profile",
            "high",
            "iam:CreateLoginProfile is allowed",
            "Remove iam:CreateLoginProfile so this identity cannot set a console password.",
        ),
        _rule(
            "IAMSCOPE022",
            "priv-esc-update-login-profile",
            "high",
            "iam:UpdateLoginProfile is allowed",
            "Remove iam:UpdateLoginProfile so this identity cannot reset a console password.",
        ),
        _rule(
            "IAMSCOPE023",
            "priv-esc-passrole-cloudformation",
            "high",
            "iam:PassRole is combined with cloudformation:CreateStack",
            "Remove one of the two actions, or limit iam:PassRole with condition iam:PassedToService set to cloudformation.amazonaws.com.",
        ),
        _rule(
            "IAMSCOPE024",
            "priv-esc-passrole-lambda-update",
            "high",
            "iam:PassRole is combined with lambda:UpdateFunctionCode",
            "Remove one of the two actions, or limit iam:PassRole to the function's current role with condition iam:PassedToService set to lambda.amazonaws.com.",
        ),
        _rule(
            "IAMSCOPE025",
            "priv-esc-passrole-glue",
            "high",
            "iam:PassRole is combined with glue:CreateDevEndpoint",
            "Remove one of the two actions, or limit iam:PassRole with condition iam:PassedToService set to glue.amazonaws.com.",
        ),
        _rule(
            "IAMSCOPE026",
            "missing-resource",
            "medium",
            "An Allow statement has neither Resource nor NotResource",
            "Set Resource to the ARNs this statement should grant.",
        ),
    )
}


# Concrete actions checked by the single-action privilege-escalation rules.
# The third field is the capability clause used in the finding message.
SINGLE_ESCALATIONS: tuple[tuple[str, str, str], ...] = (
    (
        "IAMSCOPE010",
        "iam:CreatePolicyVersion",
        "can publish a new default version of an IAM policy",
    ),
    (
        "IAMSCOPE011",
        "iam:AttachUserPolicy",
        "can attach a managed policy to a user",
    ),
    (
        "IAMSCOPE013",
        "iam:PutUserPolicy",
        "can add an inline policy to a user",
    ),
    (
        "IAMSCOPE014",
        "iam:SetDefaultPolicyVersion",
        "can switch which policy version is active",
    ),
    (
        "IAMSCOPE015",
        "iam:UpdateAssumeRolePolicy",
        "can change which principals can assume a role",
    ),
    (
        "IAMSCOPE016",
        "iam:CreateAccessKey",
        "can create long-lived keys for a user",
    ),
    (
        "IAMSCOPE017",
        "iam:AttachRolePolicy",
        "can attach a managed policy to a role",
    ),
    (
        "IAMSCOPE018",
        "iam:AttachGroupPolicy",
        "can attach a managed policy to a group",
    ),
    (
        "IAMSCOPE019",
        "iam:PutRolePolicy",
        "can add an inline policy to a role",
    ),
    (
        "IAMSCOPE020",
        "iam:PutGroupPolicy",
        "can add an inline policy to a group",
    ),
    (
        "IAMSCOPE021",
        "iam:CreateLoginProfile",
        "can set a console password for a user",
    ),
    (
        "IAMSCOPE022",
        "iam:UpdateLoginProfile",
        "can reset a user's console password",
    ),
)

# Pairs that are dangerous together even when they live in different statements.
ESCALATION_PAIRS: tuple[tuple[str, str, str], ...] = (
    ("IAMSCOPE009", "iam:PassRole", "lambda:CreateFunction"),
    ("IAMSCOPE023", "iam:PassRole", "cloudformation:CreateStack"),
    ("IAMSCOPE024", "iam:PassRole", "lambda:UpdateFunctionCode"),
    ("IAMSCOPE025", "iam:PassRole", "glue:CreateDevEndpoint"),
)
