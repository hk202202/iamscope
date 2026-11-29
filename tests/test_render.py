"""Table, JSON, and SARIF output."""

import json

from iamscope.audit import audit_policy
from iamscope.diff import diff_policies
from iamscope.load import load_policy
from iamscope.render import (
    render_diff_json,
    render_diff_table,
    render_json,
    render_sarif,
    render_table,
)
from iamscope.rules import RULES

from helpers import EXAMPLES, allow, policy


def test_table_contains_columns_fix_hint_and_summary():
    report = audit_policy(policy(allow("s3:*", "arn:aws:s3:::bucket/*")))
    text = render_table(report)
    assert "SEVERITY" in text
    assert "RULE" in text
    assert "STMT" in text
    assert "FINDING" in text
    assert "IAMSCOPE002" in text
    assert "medium" in text
    assert "\n  fix: " in text
    assert "0 high, 1 medium, 0 low" in text
    assert text.endswith("\n")


def test_json_report_shape():
    report = audit_policy(load_policy(EXAMPLES / "service-wildcard.json"))
    payload = json.loads(render_json(report))
    assert payload["tool"] == "iamscope"
    assert payload["version"] == "0.1.0"
    assert payload["summary"] == {"high": 0, "medium": 1, "low": 0, "total": 1}
    finding = payload["findings"][0]
    assert finding["rule_id"] == "IAMSCOPE002"
    assert finding["rule_name"] == "service-wildcard"
    assert finding["severity"] == "medium"
    assert finding["statement_index"] == 0
    assert finding["statement_sid"] == "AllS3"
    assert finding["fix_hint"]
    assert finding["actions"] == ["s3:*"]


def test_sarif_levels_and_rule_catalog():
    report = audit_policy(
        policy(
            allow("s3:Get*", "arn:aws:s3:::bucket/key"),
            allow("s3:*", "arn:aws:s3:::bucket/*"),
            allow("*", "arn:aws:s3:::other/*"),
        )
    )
    document = json.loads(render_sarif(report))
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-schema-2.1.0.json")
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "iamscope"
    assert driver["version"] == "0.1.0"
    assert len(driver["rules"]) == len(RULES)
    levels = {}
    for result in run["results"]:
        levels[result["ruleId"]] = result["level"]
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert "Fix:" in result["message"]["text"]
    assert levels["IAMSCOPE001"] == "error"
    assert levels["IAMSCOPE002"] == "warning"
    assert levels["IAMSCOPE003"] == "note"


def test_diff_table_json_and_empty_result():
    assert render_diff_table([]) == "No widening detected.\n"
    items = diff_policies(
        load_policy(EXAMPLES / "old-policy.json"),
        load_policy(EXAMPLES / "new-policy.json"),
    )
    text = render_diff_table(items)
    assert "KIND" in text
    assert "OLD" in text
    assert "NEW" in text
    assert "s3:DeleteObject" in text
    assert "5 widenings." in text
    payload = json.loads(render_diff_json(items, "old.json", "new.json"))
    assert payload["tool"] == "iamscope"
    assert payload["summary"] == {"widened": 5}
    assert payload["widened"][0]["kind"] == "action"
    assert payload["old"] == "old.json"
    assert payload["new"] == "new.json"
