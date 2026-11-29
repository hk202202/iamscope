"""CLI exit codes and formats."""

import io
import json
import os
import subprocess
import sys

import pytest

from iamscope.cli import main

from helpers import EXAMPLES, ROOT


def _write(tmp_path, name, document):
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_fail_on_high_exits_1(tmp_path, capsys):
    path = _write(
        tmp_path,
        "write.json",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:DeleteObject", "Resource": "*"}
            ],
        },
    )
    assert main(["audit", str(path), "--fail-on", "high"]) == 1
    assert "IAMSCOPE004" in capsys.readouterr().out


def test_fail_on_high_ignores_low_and_medium(tmp_path):
    low = _write(
        tmp_path,
        "low.json",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:Get*",
                    "Resource": "arn:aws:s3:::bucket/*",
                }
            ],
        },
    )
    medium = _write(
        tmp_path,
        "medium.json",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::bucket/*",
                }
            ],
        },
    )
    assert main(["audit", str(low), "--fail-on", "high"]) == 0
    assert main(["audit", str(medium), "--fail-on", "high"]) == 0
    assert main(["audit", str(medium), "--fail-on", "medium"]) == 1
    assert main(["audit", str(low), "--fail-on", "low"]) == 1
    assert main(["audit", str(low), "--fail-on", "medium"]) == 0


def test_audit_without_fail_on_exits_0(tmp_path):
    path = _write(
        tmp_path,
        "wide.json",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        },
    )
    assert main(["audit", str(path)]) == 0


def test_generate_writes_policy_file(tmp_path, capsys):
    events = _write(
        tmp_path,
        "events.json",
        {
            "Records": [
                {
                    "eventSource": "s3.amazonaws.com",
                    "eventName": "GetObject",
                    "resources": [{"ARN": "arn:aws:s3:::bucket/key"}],
                }
            ]
        },
    )
    output = tmp_path / "policy.json"
    assert main(["generate", "--cloudtrail", str(events), "-o", str(output)]) == 0
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["Statement"][0]["Action"] == ["s3:GetObject"]
    assert "wrote" in capsys.readouterr().err


def test_diff_fail_on_wider_and_quiet_success():
    old = str(EXAMPLES / "old-policy.json")
    new = str(EXAMPLES / "new-policy.json")
    assert main(["diff", old, new]) == 0
    assert main(["diff", old, new, "--fail-on-wider"]) == 1
    assert main(["diff", old, old, "--fail-on-wider"]) == 0


def test_missing_file_and_invalid_json_exit_2(tmp_path, capsys):
    assert main(["audit", "does-not-exist.json"]) == 2
    assert "not found" in capsys.readouterr().err
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    assert main(["audit", str(broken)]) == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_version_help_and_bad_fail_on(capsys):
    with pytest.raises(SystemExit) as version:
        main(["--version"])
    assert version.value.code == 0
    assert "iamscope 0.1.0" in capsys.readouterr().out
    with pytest.raises(SystemExit) as help_exit:
        main(["--help"])
    assert help_exit.value.code == 0
    with pytest.raises(SystemExit) as bad:
        main(["audit", "policy.json", "--fail-on", "critical"])
    assert bad.value.code == 2


def test_audit_json_and_sarif_flags(tmp_path, capsys):
    path = tmp_path / "policy.json"
    path.write_text(
        (EXAMPLES / "service-wildcard.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    assert main(["audit", str(path), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"][0]["rule_id"] == "IAMSCOPE002"
    assert main(["audit", str(path), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "IAMSCOPE002"


def test_generate_from_stdin(monkeypatch, capsys):
    document = {
        "Records": [
            {
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "resources": [{"ARN": "arn:aws:s3:::bucket/key"}],
            }
        ]
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(document)))
    assert main(["generate", "--cloudtrail", "-"]) == 0
    generated = json.loads(capsys.readouterr().out)
    assert generated["Statement"][0]["Action"] == ["s3:GetObject"]


def test_module_entrypoint_reports_version():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    completed = subprocess.run(
        [sys.executable, "-m", "iamscope", "--version"],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
    )
    assert completed.returncode == 0
    assert completed.stdout.strip() == "iamscope 0.1.0"


def test_diff_json_format(capsys):
    old = str(EXAMPLES / "old-policy.json")
    new = str(EXAMPLES / "new-policy.json")
    assert main(["diff", old, new, "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["widened"] == 5
