# iamscope

iamscope is a zero-dependency Python 3.9+ CLI that audits AWS IAM policy JSON. It reads local files only and does not call AWS.

`audit` flags overly broad `Allow` statements. `generate` turns CloudTrail events into a policy of the actions and resources that were actually used. `diff` reports what a new policy allows that the old one did not.

## Install

```bash
pip install -e ".[dev]"
iamscope --version
```

The runtime install has no third-party dependencies. `pytest` is the only extra, and it is used for development.

## Audit

```bash
iamscope audit examples/privilege-escalation.json
iamscope audit policy.json --format json
iamscope audit policy.json --format sarif
iamscope audit policy.json --fail-on high
```

`--fail-on` accepts `low`, `medium`, or `high`. The process exits 1 when any finding is at that severity or above. `high` fails on high only. `medium` fails on medium and high. `low` fails on every finding. With no `--fail-on`, findings are printed and the exit code stays 0.

Statement indexes are 0-based, matching the `Statement` array.

```text
SEVERITY  RULE         STMT  FINDING
--------  -----------  ----  ----------------------------------------------------------------------------------------------------------------------------------------------------
high      IAMSCOPE009  0     iam:PassRole (statement 0, Sid PassRole) together with lambda:CreateFunction (statement 1, Sid CreateFunction) is a known privilege-escalation pair.
  fix: Remove one of the two actions, or limit iam:PassRole to one role ARN with condition iam:PassedToService set to lambda.amazonaws.com.
high      IAMSCOPE004  1     Resource "*" allows mutating action "lambda:CreateFunction".
  fix: Scope Resource to the ARNs this identity must change, not "*".
high      IAMSCOPE004  2     Resource "*" allows mutating action "iam:CreatePolicyVersion".
  fix: Scope Resource to the ARNs this identity must change, not "*".
high      IAMSCOPE010  2     Allows iam:CreatePolicyVersion, which can publish a new default version of an IAM policy.
  fix: Remove iam:CreatePolicyVersion, or restrict it so the principal cannot set a new default version on a policy it already uses.
high      IAMSCOPE004  3     Resource "*" allows mutating action "iam:AttachUserPolicy".
  fix: Scope Resource to the ARNs this identity must change, not "*".
high      IAMSCOPE011  3     Allows iam:AttachUserPolicy, which can attach a managed policy to a user.
  fix: Remove iam:AttachUserPolicy and grant access through a fixed role or permission set.
high      IAMSCOPE012  4     sts:AssumeRole is allowed on Resource "*".
  fix: Limit sts:AssumeRole to specific role ARNs and require a Condition such as aws:MultiFactorAuthPresent.
medium    IAMSCOPE008  0     Sensitive action "iam:PassRole" has no Condition.
  fix: Add a Condition that constrains this action, such as aws:MultiFactorAuthPresent or iam:PassedToService.
medium    IAMSCOPE008  2     Sensitive action "iam:CreatePolicyVersion" has no Condition.
  fix: Add a Condition that constrains this action, such as aws:MultiFactorAuthPresent or iam:PassedToService.
medium    IAMSCOPE008  3     Sensitive action "iam:AttachUserPolicy" has no Condition.
  fix: Add a Condition that constrains this action, such as aws:MultiFactorAuthPresent or iam:PassedToService.
medium    IAMSCOPE008  4     Sensitive action "sts:AssumeRole" has no Condition.
  fix: Add a Condition that constrains this action, such as aws:MultiFactorAuthPresent or iam:PassedToService.

7 high, 4 medium, 0 low
```

That table is the output of `iamscope audit examples/privilege-escalation.json`.

`--format json` prints the same findings with rule name, statement index, Sid, fix hint, and a severity summary. `--format sarif` prints [SARIF 2.1.0](https://sarifweb.azurewebsites.net/). High findings are `error`, medium are `warning`, and low are `note`. This is the result entry from `iamscope audit examples/missing-condition.json --format sarif`:

```json
{
  "ruleId": "IAMSCOPE008",
  "level": "warning",
  "message": {
    "text": "Sensitive action \"secretsmanager:GetSecretValue\" has no Condition. Fix: Add a Condition that constrains this action, such as aws:MultiFactorAuthPresent or iam:PassedToService."
  },
  "locations": [
    {
      "physicalLocation": {
        "artifactLocation": {
          "uri": "examples/missing-condition.json"
        },
        "region": {
          "startLine": 4
        }
      }
    }
  ],
  "partialFingerprints": {
    "iamscope/v1": "IAMSCOPE008/0/Sensitive action \"secretsmanager:GetSecretValue\" has no Condition."
  },
  "properties": {
    "severity": "medium",
    "statementIndex": 0
  }
}
```

Exit codes are 0 for a clean run, 1 when `--fail-on` matches, and 2 for a missing file, invalid JSON, or a policy that is not a document.

## Generate

```bash
iamscope generate --cloudtrail examples/cloudtrail-events.json
```

The command accepts a CloudTrail log object (`Records`), a `lookup-events` object (`Events`), a single event, or a bare list. Pass `-` to read stdin. Events with an `errorCode` are skipped. Actions that share the same resource ARNs are grouped into one statement. `monitoring.amazonaws.com` is recorded as `cloudwatch`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ObservedCloudwatch",
      "Effect": "Allow",
      "Action": [
        "cloudwatch:PutMetricData"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "ObservedDynamodb",
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:PutItem"
      ],
      "Resource": [
        "arn:aws:dynamodb:us-east-1:123456789012:table/Orders"
      ]
    },
    {
      "Sid": "ObservedS3",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject"
      ],
      "Resource": [
        "arn:aws:s3:::logs-bucket/2026/11/app.log"
      ]
    }
  ]
}
```

`GetCallerIdentity` in the sample log has `errorCode` `AccessDenied`, so it is not in the policy. `PutMetricData` has no resource ARN, so its resource is `"*"`. When an action has at least one ARN, events for that action that omit an ARN do not widen the resource list to `"*"`.

## Diff

```bash
iamscope diff examples/old-policy.json examples/new-policy.json
iamscope diff old.json new.json --fail-on-wider
```

A change is wider when the new policy allows an action the old one does not cover, grants a resource pattern the old resources do not cover, or drops a `Condition`. `--fail-on-wider` exits 1 when anything widened. Tightening a policy prints `No widening detected.`

```text
KIND       OLD  NEW  DETAIL
---------  ---  ---  ------------------------------------------------------------------
action     -    0    New allow action s3:DeleteObject is not covered by the old policy.
condition  0    0    Condition removed from s3:GetObject.
condition  0    0    Condition removed from s3:ListBucket.
resource   0    0    Resource "*" for s3:GetObject is broader than the old policy.
resource   0    0    Resource "*" for s3:ListBucket is broader than the old policy.

5 widenings.
```

`s3:*` in the old policy covers `s3:GetObject` in the new one. `arn:aws:s3:::bucket/*` covers an object key under that bucket. Comparison is case-insensitive.

## Rules

| Rule | Severity | What it flags |
| --- | --- | --- |
| IAMSCOPE001 | high | Action is `*` or `*:*` |
| IAMSCOPE002 | medium | Whole-service wildcard such as `s3:*` |
| IAMSCOPE003 | low | Partial action wildcard such as `s3:Get*` |
| IAMSCOPE004 | high | `Resource: "*"` on a mutating action, including `NotAction` with `Resource: "*"` |
| IAMSCOPE005 | low | `Resource: "*"` on a read action |
| IAMSCOPE006 | high | `NotAction` with `Effect: Allow` |
| IAMSCOPE007 | high | `NotResource` with `Effect: Allow` |
| IAMSCOPE008 | medium | Sensitive action allowed with no `Condition` |
| IAMSCOPE009 | high | `iam:PassRole` together with `lambda:CreateFunction` |
| IAMSCOPE010 | high | `iam:CreatePolicyVersion` |
| IAMSCOPE011 | high | `iam:AttachUserPolicy` |
| IAMSCOPE012 | high | `sts:AssumeRole` on `Resource: "*"` |
| IAMSCOPE013 | high | `iam:PutUserPolicy` |
| IAMSCOPE014 | high | `iam:SetDefaultPolicyVersion` |
| IAMSCOPE015 | high | `iam:UpdateAssumeRolePolicy` |
| IAMSCOPE016 | high | `iam:CreateAccessKey` |
| IAMSCOPE017 | high | `iam:AttachRolePolicy` |
| IAMSCOPE018 | high | `iam:AttachGroupPolicy` |
| IAMSCOPE019 | high | `iam:PutRolePolicy` |
| IAMSCOPE020 | high | `iam:PutGroupPolicy` |
| IAMSCOPE021 | high | `iam:CreateLoginProfile` |
| IAMSCOPE022 | high | `iam:UpdateLoginProfile` |
| IAMSCOPE023 | high | `iam:PassRole` together with `cloudformation:CreateStack` |
| IAMSCOPE024 | high | `iam:PassRole` together with `lambda:UpdateFunctionCode` |
| IAMSCOPE025 | high | `iam:PassRole` together with `glue:CreateDevEndpoint` |
| IAMSCOPE026 | medium | `Allow` statement with neither `Resource` nor `NotResource` |

A wildcard such as `iam:*` or `*` counts as allowing the concrete actions it covers, including the privilege-escalation actions above. Pairs can sit in different statements. `NotAction` with `Allow` is reported once as IAMSCOPE006 rather than expanded into every escalation rule.

Sensitive actions include IAM policy and credential changes, `sts:AssumeRole`, `kms:Decrypt`, `secretsmanager:GetSecretValue`, and `ssm:GetParameter`. A `Condition` block of any kind satisfies IAMSCOPE008. v0.1 checks that a condition is present. It does not score whether the condition is strict.

## Examples

| File | What it shows |
| --- | --- |
| `examples/privilege-escalation.json` | PassRole + CreateFunction, CreatePolicyVersion, AttachUserPolicy, AssumeRole on `*` |
| `examples/admin-star.json` | `Action` and `Resource` of `*` |
| `examples/service-wildcard.json` | `s3:*` on one bucket |
| `examples/resource-star-write.json` | Delete and put on `Resource: "*"` |
| `examples/resource-star-read.json` | Read actions on `Resource: "*"` |
| `examples/not-action-allow.json` | `NotAction` with `Allow` |
| `examples/not-resource-allow.json` | `NotResource` with `Allow` |
| `examples/missing-condition.json` | `secretsmanager:GetSecretValue` with no condition |
| `examples/least-privilege.json` | Scoped read with a condition, which produces no findings |
| `examples/cloudtrail-events.json` | Records used by `generate` |
| `examples/old-policy.json` | Baseline for `diff` |
| `examples/new-policy.json` | Wider policy for `diff` |

## Behavior in v0.1

iamscope pattern-matches `Allow` statements. A `Deny` is ignored as a compensating control, because which statement wins depends on conditions. The checker does not evaluate SCPs, permission boundaries, or session policies.

Action and resource wildcards follow IAM syntax (`*` and `?`) and are case-insensitive. `s3:*` covers `s3:GetObject`. A child pattern with an embedded `*` that cannot be proved to sit inside the parent is treated as wider, so `diff` prefers reporting a widening over hiding one.

`Resource: "*"` also matches the full-ARN wildcards `arn:aws:*:*:*:*` and `arn:*:*:*:*:*`.

## Development

```bash
pip install -e ".[dev]"
pytest
```

GitHub Actions runs the suite on Python 3.9, 3.10, 3.11, and 3.12.

## License

MIT. See [LICENSE](LICENSE).
