"""Audit rule engine."""

from iamscope.audit import audit_policy

from helpers import allow, policy, rule_ids

MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
PASSED_TO_LAMBDA = {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}


def test_unrestricted_action_is_high():
    report = audit_policy(policy(allow("*", sid="Admin")))
    finding = next(item for item in report.findings if item.rule_id == "IAMSCOPE001")
    assert finding.severity == "high"
    assert finding.statement_index == 0
    assert finding.statement_sid == "Admin"
    assert finding.fix_hint
    assert "*" in finding.message


def test_service_wildcard_is_medium():
    report = audit_policy(policy(allow("s3:*", "arn:aws:s3:::bucket/*")))
    assert rule_ids(report) == ["IAMSCOPE002"]
    assert report.findings[0].severity == "medium"
    assert "s3:*" in report.findings[0].message


def test_partial_wildcard_is_low():
    report = audit_policy(policy(allow("s3:Get*", "arn:aws:s3:::bucket/*")))
    assert rule_ids(report) == ["IAMSCOPE003"]
    assert report.findings[0].severity == "low"


def test_resource_star_on_write_is_high():
    report = audit_policy(policy(allow(["s3:DeleteObject", "s3:PutObject"])))
    assert rule_ids(report) == ["IAMSCOPE004"]
    finding = report.findings[0]
    assert finding.severity == "high"
    assert "s3:DeleteObject" in finding.message
    assert "s3:PutObject" in finding.message
    assert finding.fix_hint


def test_resource_star_on_read_is_low():
    report = audit_policy(policy(allow(["s3:GetObject", "s3:ListBucket"])))
    assert rule_ids(report) == ["IAMSCOPE005"]
    assert report.findings[0].severity == "low"


def test_specific_resource_skips_star_rules():
    report = audit_policy(policy(allow("s3:DeleteObject", "arn:aws:s3:::bucket/*")))
    assert report.findings == ()


def test_not_action_allow_is_high():
    report = audit_policy(
        policy(
            allow(
                resource="arn:aws:s3:::bucket/*",
                not_action="iam:ListUsers",
                condition=MFA,
            )
        )
    )
    assert rule_ids(report) == ["IAMSCOPE006"]
    assert report.findings[0].severity == "high"


def test_not_action_deny_is_ignored():
    report = audit_policy(
        policy(allow(resource="*", not_action="s3:GetObject", effect="Deny"))
    )
    assert report.findings == ()


def test_not_resource_allow_is_high():
    report = audit_policy(
        policy(
            allow(
                "s3:GetObject",
                not_resource="arn:aws:s3:::public/*",
                condition={"Bool": {"aws:SecureTransport": "true"}},
            )
        )
    )
    assert rule_ids(report) == ["IAMSCOPE007"]
    assert report.findings[0].severity == "high"


def test_missing_condition_on_sensitive_action():
    report = audit_policy(
        policy(
            allow(
                "secretsmanager:GetSecretValue",
                "arn:aws:secretsmanager:us-east-1:123456789012:secret:app/*",
            )
        )
    )
    assert rule_ids(report) == ["IAMSCOPE008"]
    assert report.findings[0].severity == "medium"
    assert "secretsmanager:GetSecretValue" in report.findings[0].message


def test_condition_suppresses_missing_condition_rule():
    report = audit_policy(
        policy(allow("sts:AssumeRole", "arn:aws:iam::1:role/deploy", condition=MFA))
    )
    assert report.findings == ()


def test_empty_condition_object_does_not_satisfy_the_rule():
    statement = allow("sts:AssumeRole", "arn:aws:iam::1:role/deploy")
    statement["Condition"] = {}
    report = audit_policy(policy(statement))
    assert rule_ids(report) == ["IAMSCOPE008"]


def test_passrole_and_create_function_across_statements():
    report = audit_policy(
        policy(
            allow(
                "iam:PassRole",
                "arn:aws:iam::1:role/deploy",
                sid="PassRole",
                condition=PASSED_TO_LAMBDA,
            ),
            allow(
                "lambda:CreateFunction",
                "arn:aws:lambda:us-east-1:1:function:app",
                sid="CreateFunction",
            ),
        )
    )
    assert rule_ids(report) == ["IAMSCOPE009"]
    finding = report.findings[0]
    assert finding.severity == "high"
    assert finding.statement_index == 0
    assert "statement 0" in finding.message
    assert "statement 1" in finding.message
    assert "Sid PassRole" in finding.message
    assert "Sid CreateFunction" in finding.message
    assert finding.fix_hint


def test_passrole_without_lambda_is_not_the_combo():
    report = audit_policy(policy(allow("iam:PassRole", "arn:aws:iam::1:role/deploy")))
    assert rule_ids(report) == ["IAMSCOPE008"]


def test_create_policy_version_and_attach_user_policy():
    report = audit_policy(
        policy(
            allow(
                "iam:CreatePolicyVersion",
                "arn:aws:iam::1:policy/app",
                condition=MFA,
            ),
            allow("iam:AttachUserPolicy", "arn:aws:iam::1:user/dev", condition=MFA),
        )
    )
    assert rule_ids(report) == ["IAMSCOPE010", "IAMSCOPE011"]
    assert all(finding.severity == "high" for finding in report.findings)
    assert "CreatePolicyVersion" in report.findings[0].message
    assert "AttachUserPolicy" in report.findings[1].message


def test_assume_role_on_star():
    report = audit_policy(policy(allow("sts:AssumeRole", "*", condition=MFA)))
    assert rule_ids(report) == ["IAMSCOPE012"]
    assert 'Resource "*"' in report.findings[0].message


def test_assume_role_on_specific_role_is_not_star_rule():
    report = audit_policy(policy(allow("sts:AssumeRole", "arn:aws:iam::1:role/deploy")))
    assert rule_ids(report) == ["IAMSCOPE008"]


def test_deny_star_has_no_findings():
    report = audit_policy(policy(allow("*", effect="Deny")))
    assert report.findings == ()


def test_finding_has_statement_index_and_fix_hint():
    report = audit_policy(
        policy(
            allow("s3:GetObject", "arn:aws:s3:::bucket/*"),
            allow("s3:DeleteObject", sid="Delete"),
        )
    )
    finding = report.findings[0]
    assert finding.rule_id == "IAMSCOPE004"
    assert finding.statement_index == 1
    assert finding.statement_sid == "Delete"
    assert finding.fix_hint


def test_iam_service_wildcard_implies_iam_escalations():
    report = audit_policy(
        policy(allow("iam:*", "arn:aws:iam::1:user/*", condition=MFA))
    )
    found = set(rule_ids(report))
    assert "IAMSCOPE002" in found
    assert "IAMSCOPE010" in found
    assert "IAMSCOPE011" in found
    assert "IAMSCOPE013" in found
    assert "IAMSCOPE016" in found
    assert "IAMSCOPE009" not in found
    assert "IAMSCOPE012" not in found
    assert "IAMSCOPE008" not in found
    assert "IAMSCOPE004" not in found


def test_same_statement_combo_message():
    report = audit_policy(
        policy(
            allow(
                ["iam:PassRole", "lambda:CreateFunction"],
                "arn:aws:iam::1:role/deploy",
                sid="Both",
                condition=PASSED_TO_LAMBDA,
            )
        )
    )
    assert rule_ids(report) == ["IAMSCOPE009"]
    assert "Statement 0" in report.findings[0].message
    assert "Sid Both" in report.findings[0].message


def test_case_insensitive_escalation_pair():
    report = audit_policy(
        policy(
            allow(
                ["IAM:passrole", "Lambda:CreateFunction"],
                "arn:aws:iam::1:role/x",
                condition=MFA,
            )
        )
    )
    assert "IAMSCOPE009" in rule_ids(report)


def test_missing_resource_is_medium():
    report = audit_policy(policy(allow("s3:GetObject", None)))
    assert rule_ids(report) == ["IAMSCOPE026"]
    assert report.findings[0].severity == "medium"


def test_findings_sorted_high_before_lower_severity():
    report = audit_policy(policy(allow(["s3:Get*", "s3:DeleteObject"])))
    severities = [finding.severity for finding in report.findings]
    order = {"high": 0, "medium": 1, "low": 2}
    assert severities == sorted(severities, key=lambda item: order[item])
    assert severities[0] == "high"
    assert "low" in severities
    assert "IAMSCOPE005" not in rule_ids(report)


def test_deny_does_not_cancel_allow():
    report = audit_policy(
        policy(
            allow("s3:*", "arn:aws:s3:::bucket/*"),
            allow("s3:*", effect="Deny"),
        )
    )
    assert rule_ids(report) == ["IAMSCOPE002"]


def test_each_granting_statement_is_reported():
    report = audit_policy(
        policy(
            allow("iam:CreatePolicyVersion", "arn:aws:iam::1:policy/a", condition=MFA),
            allow("iam:CreatePolicyVersion", "arn:aws:iam::1:policy/b", condition=MFA),
        )
    )
    indexes = [
        finding.statement_index
        for finding in report.findings
        if finding.rule_id == "IAMSCOPE010"
    ]
    assert indexes == [0, 1]


def test_escalation_message_names_the_wildcard_grant():
    report = audit_policy(
        policy(allow("iam:*", "arn:aws:iam::1:policy/a", condition=MFA))
    )
    finding = next(item for item in report.findings if item.rule_id == "IAMSCOPE010")
    assert "via iam:*" in finding.message


def test_passrole_wildcard_still_matches_the_lambda_pair():
    report = audit_policy(
        policy(
            allow(
                ["iam:Pass*", "lambda:Create*"],
                "arn:aws:iam::1:role/deploy",
                condition=PASSED_TO_LAMBDA,
            )
        )
    )
    assert "IAMSCOPE009" in rule_ids(report)
    assert "IAMSCOPE003" in rule_ids(report)
