"""Audit AWS IAM policy documents for overly broad permissions."""

__version__ = "0.1.0"

from iamscope.audit import audit_policy
from iamscope.diff import diff_policies
from iamscope.generate import policy_from_events
from iamscope.load import load_policy

__all__ = [
    "__version__",
    "audit_policy",
    "diff_policies",
    "load_policy",
    "policy_from_events",
]
