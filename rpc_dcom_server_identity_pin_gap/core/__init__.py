"""Pure-Python core of Server Identity Pin Gap (no Binary Ninja, no I/O, stdlib only).

The public surface is :func:`audit_server_pinning` (the entry point that
bn-orchestrator-mcp calls) and :func:`analyze_module` (which returns the structured
:class:`~rpc_dcom_server_identity_pin_gap.core.model.Report`).
"""

from __future__ import annotations

from .bindsites import classify_callee, is_binding_site
from .dominance import analyze_module, classify_site
from .errors import LimitError, ParseError, PinGapError
from .model import (
    DEFAULT_LIMITS,
    AuthnLevel,
    BindKind,
    ChannelAuth,
    GAP_VERDICTS,
    Limits,
    PinAssessment,
    Report,
    SiteRow,
    Verdict,
)
from .qos import assess_rpc_pin, parse_authn_level
from .report import audit_server_pinning, markdown_report, plaintext_report, report_to_dict

__all__ = [
    "DEFAULT_LIMITS",
    "AuthnLevel",
    "BindKind",
    "ChannelAuth",
    "GAP_VERDICTS",
    "LimitError",
    "Limits",
    "ParseError",
    "PinAssessment",
    "PinGapError",
    "Report",
    "SiteRow",
    "Verdict",
    "analyze_module",
    "assess_rpc_pin",
    "audit_server_pinning",
    "classify_callee",
    "classify_site",
    "is_binding_site",
    "markdown_report",
    "parse_authn_level",
    "plaintext_report",
    "report_to_dict",
]
