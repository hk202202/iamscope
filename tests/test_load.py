"""Policy document parsing."""

import pytest

from iamscope.load import load_policy, parse_policy

from helpers import EXAMPLES


def test_parse_statement_list():
    parsed = parse_policy(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["*"]},
                {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"},
            ],
        }
    )
    assert parsed.version == "2012-10-17"
    assert len(parsed.statements) == 2
    assert parsed.statements[0].is_allow
    assert parsed.statements[1].effect == "Deny"
    assert parsed.statements[0].index == 0
    assert parsed.statements[1].index == 1


def test_parse_single_statement_object():
    parsed = parse_policy(
        {"Statement": {"Effect": "allow", "Action": "s3:GetObject", "Resource": "*"}}
    )
    assert len(parsed.statements) == 1
    assert parsed.statements[0].effect == "Allow"
    assert parsed.statements[0].actions == ["s3:GetObject"]


def test_string_action_and_resource_become_lists():
    parsed = parse_policy(
        {
            "Statement": {
                "Sid": "Read",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::bucket/*",
            }
        }
    )
    statement = parsed.statements[0]
    assert statement.sid == "Read"
    assert statement.actions == ["s3:GetObject"]
    assert statement.resources == ["arn:aws:s3:::bucket/*"]


def test_missing_statement_raises():
    with pytest.raises(ValueError, match="Statement"):
        parse_policy({"Version": "2012-10-17"})


def test_non_object_policy_raises():
    with pytest.raises(ValueError, match="JSON object"):
        parse_policy(["not", "a", "policy"])


def test_action_and_not_action_together_raises():
    with pytest.raises(ValueError, match="Action and NotAction"):
        parse_policy(
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "NotAction": "s3:PutObject",
                        "Resource": "*",
                    }
                ]
            }
        )


def test_empty_condition_is_absent():
    parsed = parse_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {},
            }
        }
    )
    assert parsed.statements[0].condition is None


def test_statement_line_numbers_skip_braces_inside_strings():
    text = """\
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "has { brace",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "*"
    },
    {
      "Sid": "Second",
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::bucket/*"
    }
  ]
}
"""
    parsed = parse_policy(json_document(text), source_text=text)
    assert [statement.line for statement in parsed.statements] == [4, 10]


def test_single_statement_object_line_number():
    text = """\
{
  "Statement":
  {
    "Effect": "Allow",
    "Action": "s3:GetObject",
    "Resource": "*"
  }
}
"""
    parsed = parse_policy(json_document(text), source_text=text)
    assert parsed.statements[0].line == 3


def test_load_missing_file():
    with pytest.raises(FileNotFoundError, match="not found"):
        load_policy(EXAMPLES / "missing-policy.json")


def test_load_invalid_json(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_policy(path)


def json_document(text: str):
    import json

    return json.loads(text)
