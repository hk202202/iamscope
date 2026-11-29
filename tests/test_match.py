"""Action and resource wildcard matching."""

from iamscope.match import (
    action_covers,
    action_kind,
    action_matches,
    glob_covers,
    glob_match,
    is_partial_wildcard,
    is_service_wildcard,
    is_star_resource,
    is_unrestricted_action,
)


def test_star_covers_every_action():
    assert action_covers("*", "s3:GetObject")
    assert action_covers("*:*", "iam:PassRole")
    assert is_unrestricted_action("*")
    assert is_unrestricted_action("*:*")
    assert not is_service_wildcard("*")


def test_service_wildcard_stays_in_service():
    assert is_service_wildcard("s3:*")
    assert action_covers("s3:*", "s3:DeleteObject")
    assert not action_covers("s3:*", "ec2:DescribeInstances")
    assert not is_partial_wildcard("s3:*")
    assert not is_unrestricted_action("S3:*")


def test_concrete_action_does_not_cover_service_wildcard():
    assert not action_covers("s3:GetObject", "s3:*")
    assert not action_covers("s3:Get*", "s3:*")
    assert not action_covers("s3:GetObject", "*")


def test_prefix_wildcard_coverage():
    assert action_covers("s3:Get*", "s3:GetObject")
    assert action_covers("s3:Get*", "s3:GetObject*")
    assert not action_covers("s3:GetObject*", "s3:Get*")
    assert is_partial_wildcard("s3:Get*")
    assert glob_covers("arn:aws:s3:::b/*", "arn:aws:s3:::b/prefix/*")


def test_matching_is_case_insensitive():
    assert action_matches("IAM:PassRole", "iam:passrole")
    assert action_covers("S3:GET*", "s3:GetObject")


def test_action_kind_classification():
    assert action_kind("*") == "mutating"
    assert action_kind("s3:*") == "mutating"
    assert action_kind("s3:Delete*") == "mutating"
    assert action_kind("iam:PassRole") == "mutating"
    assert action_kind("s3:GetObject") == "read"
    assert action_kind("s3:Get*") == "read"
    assert action_kind("kms:Decrypt") == "read"
    assert action_kind("sts:AssumeRole") == "other"


def test_resource_glob_and_star():
    assert is_star_resource("*")
    assert is_star_resource("arn:aws:*:*:*:*")
    assert not is_star_resource("arn:aws:s3:::bucket/*")
    assert glob_covers("*", "arn:aws:s3:::bucket/key")
    assert glob_covers("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/key")
    assert not glob_covers("arn:aws:s3:::bucket/*", "arn:aws:s3:::other/key")
    assert not glob_covers("arn:aws:s3:::bucket/key", "*")


def test_question_mark_matches_one_character():
    assert glob_match("s3:Get?", "s3:GetA")
    assert not glob_match("s3:Get?", "s3:GetAB")
    assert not glob_match("s3:Get?", "s3:Get")
