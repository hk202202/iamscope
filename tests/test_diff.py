"""Widening diff between two policies."""

from iamscope.diff import diff_policies
from iamscope.load import load_policy

from helpers import EXAMPLES, allow, policy


def test_new_action_resource_and_removed_condition():
    items = diff_policies(
        load_policy(EXAMPLES / "old-policy.json"),
        load_policy(EXAMPLES / "new-policy.json"),
    )
    kinds = [item.kind for item in items]
    assert kinds.count("action") == 1
    assert kinds.count("resource") == 2
    assert kinds.count("condition") == 2
    assert items[0].kind == "action"
    assert "s3:DeleteObject" in items[0].message
    assert items[0].old_statement_index is None
    assert items[0].new_statement_index == 0
    assert any(
        item.kind == "resource" and "s3:GetObject" in item.message and item.old_statement_index == 0
        for item in items
    )
    assert any(item.kind == "condition" and "s3:ListBucket" in item.message for item in items)
    assert any('Resource "*"' in item.message for item in items)


def test_tighter_policy_is_not_wider():
    broad = policy(allow("s3:*"))
    narrow = policy(allow("s3:GetObject", "arn:aws:s3:::bucket/key"))
    assert diff_policies(broad, narrow) == []


def test_service_wildcard_is_wider_than_concrete_actions():
    old = policy(allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::bucket/*"))
    new = policy(allow("s3:*", "arn:aws:s3:::bucket/*"))
    items = diff_policies(old, new)
    assert len(items) == 1
    assert items[0].kind == "action"
    assert "s3:*" in items[0].message


def test_old_service_wildcard_covers_concrete_action():
    old = policy(allow("s3:*", "arn:aws:s3:::bucket/*"))
    new = policy(allow("s3:GetObject", "arn:aws:s3:::bucket/key"))
    assert diff_policies(old, new) == []


def test_identical_policies_have_no_widening():
    sample = policy(
        allow(
            "s3:GetObject",
            "arn:aws:s3:::bucket/*",
            condition={"Bool": {"aws:SecureTransport": "true"}},
        )
    )
    assert diff_policies(sample, sample) == []


def test_broader_resource_prefix_is_wider():
    old = policy(allow("s3:GetObject", "arn:aws:s3:::bucket/key"))
    new = policy(allow("s3:GetObject", "arn:aws:s3:::bucket/*"))
    items = diff_policies(old, new)
    assert len(items) == 1
    assert items[0].kind == "resource"
    assert items[0].new_statement_index == 0


def test_case_insensitive_action_is_not_wider():
    old = policy(allow("S3:GetObject", "arn:aws:s3:::bucket/*"))
    new = policy(allow("s3:getobject", "arn:aws:s3:::bucket/key"))
    assert diff_policies(old, new) == []


def test_not_action_allow_is_wider_than_a_concrete_action():
    old = policy(allow("s3:GetObject", "arn:aws:s3:::bucket/*"))
    new = policy(allow(resource="*", not_action="iam:ListUsers"))
    items = diff_policies(old, new)
    assert any(item.kind == "not-action" for item in items)
