"""Build a least-privilege policy from CloudTrail events.

The input is local JSON. iamscope does not call AWS. Supported shapes:

* a CloudTrail log file object with ``Records``
* a ``lookup-events`` object with ``Events``
* a bare list of events

Events with an ``errorCode`` are skipped. Actions that never include a
resource ARN are granted on ``"*"``. When an action has at least one ARN,
events for that action that lack an ARN do not widen the resource list.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Optional, Union

from iamscope.load import load_json

# eventSource values whose IAM prefix is not the first DNS label.
SOURCE_OVERRIDES = {
    "monitoring.amazonaws.com": "cloudwatch",
    "logs.amazonaws.com": "logs",
    "signin.amazonaws.com": "signin",
    "states.amazonaws.com": "states",
    "tagging.amazonaws.com": "tag",
    "config.amazonaws.com": "config",
}


def load_events(path: Union[str, Path]) -> Any:
    document, _text = load_json(path, "CloudTrail")
    return document


def policy_from_events(document: Any) -> dict[str, Any]:
    """Return an IAM policy document for the actions and resources observed."""
    used: dict[str, set[str]] = {}
    for event in iter_events(document):
        if _has_error(event):
            continue
        action = _action_of(event)
        if action is None:
            continue
        service = action.split(":", 1)[0]
        resources = used.setdefault(action, set())
        for arn in _resource_arns(event, service):
            resources.add(arn)
    for resources in used.values():
        if not resources:
            resources.add("*")

    grouped: dict[frozenset[str], list[str]] = defaultdict(list)
    for action, resources in used.items():
        grouped[frozenset(resources)].append(action)

    sid_counts: dict[str, int] = defaultdict(int)
    statements: list[dict[str, Any]] = []
    ordered = sorted(grouped.items(), key=lambda item: sorted(item[1])[0])
    for resources, actions in ordered:
        actions_sorted = sorted(set(actions))
        service = actions_sorted[0].split(":", 1)[0]
        statements.append(
            {
                "Sid": _sid(service, sid_counts),
                "Effect": "Allow",
                "Action": actions_sorted,
                "Resource": _resource_field(resources),
            }
        )
    statements.sort(key=lambda statement: statement["Sid"])
    return {"Version": "2012-10-17", "Statement": statements}


def iter_events(document: Any) -> Iterable[dict[str, Any]]:
    if isinstance(document, list):
        for item in document:
            if isinstance(item, dict):
                yield _flatten(item)
        return
    if isinstance(document, dict):
        records = document.get("Records")
        if isinstance(records, list):
            for item in records:
                if isinstance(item, dict):
                    yield _flatten(item)
            return
        events = document.get("Events")
        if isinstance(events, list):
            for item in events:
                if isinstance(item, dict):
                    yield _flatten(item)
            return
        if isinstance(document.get("eventName"), str) or isinstance(
            document.get("EventName"), str
        ):
            yield _flatten(document)
            return
    raise ValueError(
        "CloudTrail input must be a JSON list, an object with Records, or an object with Events"
    )


def service_from_source(source: str) -> str:
    normalized = source.strip().lower()
    if normalized in SOURCE_OVERRIDES:
        return SOURCE_OVERRIDES[normalized]
    host = normalized.split(":")[0]
    return host.split(".")[0]


def _flatten(event: dict[str, Any]) -> dict[str, Any]:
    """Merge a lookup-events row with its embedded CloudTrailEvent JSON."""
    embedded = event.get("CloudTrailEvent")
    if not isinstance(embedded, str):
        return event
    try:
        parsed = json.loads(embedded)
    except json.JSONDecodeError:
        return event
    if not isinstance(parsed, dict):
        return event
    merged = dict(parsed)
    for key in ("EventName", "EventSource", "Resources", "ErrorCode"):
        if event.get(key):
            merged[key] = event[key]
    return merged


def _first(event: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = event.get(key)
        if value not in (None, ""):
            return value
    return None


def _has_error(event: dict[str, Any]) -> bool:
    code = _first(event, "errorCode", "ErrorCode")
    return isinstance(code, str) and bool(code.strip())


def _action_of(event: dict[str, Any]) -> Optional[str]:
    source = _first(event, "eventSource", "EventSource")
    name = _first(event, "eventName", "EventName")
    if not isinstance(source, str) or not isinstance(name, str):
        return None
    if ":" in name:
        return name
    return f"{service_from_source(source)}:{name}"


def _resource_arns(event: dict[str, Any], service: str) -> list[str]:
    found: list[str] = []
    raw = _first(event, "resources", "Resources") or []
    if isinstance(raw, list):
        for item in raw:
            arn = _arn_from_resource(item)
            if arn:
                found.append(arn)
    params = event.get("requestParameters", event.get("RequestParameters"))
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except json.JSONDecodeError:
            params = None
    found.extend(_arns_from_params(service, params))
    unique: list[str] = []
    seen: set[str] = set()
    for arn in found:
        if arn in seen:
            continue
        seen.add(arn)
        unique.append(arn)
    return unique


def _arn_from_resource(item: Any) -> Optional[str]:
    if isinstance(item, str) and item.lower().startswith("arn:"):
        return item
    if not isinstance(item, dict):
        return None
    for key in ("ARN", "arn", "resourceARN", "ResourceName", "resourceName"):
        value = item.get(key)
        if isinstance(value, str) and value.lower().startswith("arn:"):
            return value
    return None


def _arns_from_params(service: str, params: Any) -> list[str]:
    if service != "s3" or not isinstance(params, dict):
        return []
    bucket = params.get("bucketName", params.get("bucket"))
    if not isinstance(bucket, str) or not bucket:
        return []
    key = params.get("key")
    if isinstance(key, str) and key:
        return [f"arn:aws:s3:::{bucket}/{key}"]
    return [f"arn:aws:s3:::{bucket}"]


def _resource_field(resources: frozenset[str]) -> list[str]:
    return sorted(resources)


def _sid(service: str, counts: dict[str, int]) -> str:
    cleaned = "".join(char for char in service.title() if char.isalnum()) or "Api"
    base = "Observed" + cleaned
    counts[base] += 1
    count = counts[base]
    if count == 1:
        return base
    return f"{base}{count}"
