"""Least-privilege policies from CloudTrail events."""

import json

import pytest

from iamscope.generate import policy_from_events, service_from_source

from helpers import EXAMPLES


def test_groups_actions_that_share_resources():
    document = json.loads((EXAMPLES / "cloudtrail-events.json").read_text(encoding="utf-8"))
    result = policy_from_events(document)
    assert result["Version"] == "2012-10-17"
    by_sid = {statement["Sid"]: statement for statement in result["Statement"]}
    assert set(by_sid) == {"ObservedCloudwatch", "ObservedDynamodb", "ObservedS3"}
    assert by_sid["ObservedS3"]["Effect"] == "Allow"
    assert by_sid["ObservedS3"]["Action"] == ["s3:GetObject", "s3:PutObject"]
    assert by_sid["ObservedS3"]["Resource"] == ["arn:aws:s3:::logs-bucket/2026/11/app.log"]
    assert by_sid["ObservedDynamodb"]["Action"] == ["dynamodb:GetItem", "dynamodb:PutItem"]
    table = by_sid["ObservedDynamodb"]["Resource"]
    assert table == ["arn:aws:dynamodb:us-east-1:123456789012:table/Orders"]
    assert by_sid["ObservedCloudwatch"]["Action"] == ["cloudwatch:PutMetricData"]
    assert by_sid["ObservedCloudwatch"]["Resource"] == ["*"]
    assert "GetCallerIdentity" not in json.dumps(result)


def test_skips_events_with_error_code():
    document = {
        "Records": [
            {
                "eventSource": "s3.amazonaws.com",
                "eventName": "DeleteBucket",
                "errorCode": "AccessDenied",
                "resources": [{"ARN": "arn:aws:s3:::bucket"}],
            }
        ]
    }
    assert policy_from_events(document)["Statement"] == []


def test_lookup_events_format():
    document = {
        "Events": [
            {
                "EventName": "PutObject",
                "EventSource": "s3.amazonaws.com",
                "Resources": [{"ResourceType": "AWS::S3::Object", "ResourceName": "arn:aws:s3:::bucket/key"}],
                "CloudTrailEvent": json.dumps(
                    {
                        "eventName": "PutObject",
                        "eventSource": "s3.amazonaws.com",
                        "errorCode": "AccessDenied",
                    }
                ),
            }
        ]
    }
    # The outer lookup row has no ErrorCode, so the embedded error is visible
    # after the merge and the denied call is skipped.
    assert policy_from_events(document)["Statement"] == []

    document["Events"][0]["CloudTrailEvent"] = json.dumps(
        {"eventName": "PutObject", "eventSource": "s3.amazonaws.com"}
    )
    result = policy_from_events(document)
    statement = result["Statement"][0]
    assert statement["Action"] == ["s3:PutObject"]
    assert statement["Resource"] == ["arn:aws:s3:::bucket/key"]


def test_monitoring_source_maps_to_cloudwatch():
    assert service_from_source("monitoring.amazonaws.com") == "cloudwatch"
    result = policy_from_events(
        {
            "eventSource": "monitoring.amazonaws.com",
            "eventName": "PutMetricData",
        }
    )
    assert result["Statement"][0]["Action"] == ["cloudwatch:PutMetricData"]


def test_s3_request_parameters_become_an_arn():
    document = {
        "Records": [
            {
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "requestParameters": {"bucketName": "logs-bucket", "key": "a.log"},
            }
        ]
    }
    assert policy_from_events(document)["Statement"][0]["Resource"] == [
        "arn:aws:s3:::logs-bucket/a.log"
    ]


def test_known_arn_is_kept_when_another_event_has_none():
    document = [
        {
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "resources": [{"ARN": "arn:aws:s3:::b/k"}],
        },
        {"eventSource": "s3.amazonaws.com", "eventName": "GetObject"},
    ]
    assert policy_from_events(document)["Statement"][0]["Resource"] == ["arn:aws:s3:::b/k"]


def test_action_without_arn_uses_star():
    result = policy_from_events(
        [{"eventSource": "lambda.amazonaws.com", "eventName": "ListFunctions"}]
    )
    statement = result["Statement"][0]
    assert statement["Sid"] == "ObservedLambda"
    assert statement["Action"] == ["lambda:ListFunctions"]
    assert statement["Resource"] == ["*"]


def test_single_event_object_and_empty_log():
    result = policy_from_events(
        {
            "eventSource": "sqs.amazonaws.com",
            "eventName": "SendMessage",
            "resources": [{"ARN": "arn:aws:sqs:us-east-1:1:queue"}],
        }
    )
    assert result["Statement"][0]["Action"] == ["sqs:SendMessage"]
    assert policy_from_events({"Records": []})["Statement"] == []


def test_unknown_cloudtrail_shape_raises():
    with pytest.raises(ValueError, match="CloudTrail"):
        policy_from_events({"foo": 1})
