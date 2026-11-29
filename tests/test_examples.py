"""Example files and project metadata stay aligned with the rule engine."""

import json

import iamscope
from iamscope.audit import audit_policy
from iamscope.diff import diff_policies
from iamscope.generate import load_events, policy_from_events
from iamscope.load import load_policy
from iamscope.render import render_diff_table, render_table
from iamscope.rules import RULES

from helpers import EXAMPLES, ROOT, rule_ids


def test_focused_examples_match_one_rule():
    expectations = {
        "service-wildcard.json": ["IAMSCOPE002"],
        "resource-star-write.json": ["IAMSCOPE004"],
        "resource-star-read.json": ["IAMSCOPE005"],
        "not-action-allow.json": ["IAMSCOPE006"],
        "not-resource-allow.json": ["IAMSCOPE007"],
        "missing-condition.json": ["IAMSCOPE008"],
        "least-privilege.json": [],
    }
    for name, expected in expectations.items():
        report = audit_policy(load_policy(EXAMPLES / name))
        assert rule_ids(report) == expected, name


def test_privilege_escalation_example():
    report = audit_policy(load_policy(EXAMPLES / "privilege-escalation.json"))
    assert rule_ids(report) == [
        "IAMSCOPE009",
        "IAMSCOPE004",
        "IAMSCOPE004",
        "IAMSCOPE010",
        "IAMSCOPE004",
        "IAMSCOPE011",
        "IAMSCOPE012",
        "IAMSCOPE008",
        "IAMSCOPE008",
        "IAMSCOPE008",
        "IAMSCOPE008",
    ]
    assert report.summary == {"high": 7, "medium": 4, "low": 0, "total": 11}


def test_admin_star_covers_catalog_escalations():
    report = audit_policy(load_policy(EXAMPLES / "admin-star.json"))
    found = rule_ids(report)
    for rule_id in (
        "IAMSCOPE001",
        "IAMSCOPE004",
        "IAMSCOPE008",
        "IAMSCOPE009",
        "IAMSCOPE010",
        "IAMSCOPE011",
        "IAMSCOPE012",
        "IAMSCOPE023",
        "IAMSCOPE025",
    ):
        assert found.count(rule_id) == 1
    assert len(found) == 20
    assert report.summary["high"] == 19
    assert report.summary["medium"] == 1
    assert report.summary["low"] == 0


def test_every_rule_has_a_fix_hint():
    assert len(RULES) == 26
    severities = set()
    for rule in RULES.values():
        assert rule.severity in {"low", "medium", "high"}
        assert rule.fix_hint.strip()
        assert rule.summary.strip()
        assert rule.name
        severities.add(rule.severity)
    assert severities == {"low", "medium", "high"}


def test_readme_embeds_live_command_output():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    table = render_table(audit_policy(load_policy(EXAMPLES / "privilege-escalation.json")))
    generated = json.dumps(
        policy_from_events(load_events(EXAMPLES / "cloudtrail-events.json")),
        indent=2,
    )
    widened = render_diff_table(
        diff_policies(
            load_policy(EXAMPLES / "old-policy.json"),
            load_policy(EXAMPLES / "new-policy.json"),
        )
    )
    assert table.strip() in readme
    assert generated in readme
    assert widened.strip() in readme


def test_version_console_script_and_ci_matrix():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert iamscope.__version__ == "0.1.0"
    assert 'version = "0.1.0"' in project
    assert 'iamscope = "iamscope.cli:main"' in project
    assert 'requires-python = ">=3.9"' in project
    for version in ("3.9", "3.10", "3.11", "3.12"):
        assert f'"{version}"' in workflow
    assert license_text.startswith("MIT License")
