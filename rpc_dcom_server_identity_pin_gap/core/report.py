"""Render a :class:`~.model.Report` as JSON (for the orchestrator) and Markdown (for the UI).

:func:`audit_server_pinning` is the single entry point the orchestrator wraps:
it takes the supplied Binary Ninja analysis data for one client module and
returns a plain JSON-serializable dict of server-identity pin-gap rows. No bytes
are parsed; the function is pure composition over the facts the caller supplies.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, List

from .dominance import analyze_module
from .model import DEFAULT_LIMITS, Limits, Report, SiteRow, Verdict

__all__ = ["audit_server_pinning", "markdown_report", "plaintext_report", "report_to_dict"]

_VERDICT_LABEL = MappingProxyType({
    Verdict.PIN_GAP: "PIN GAP",
    Verdict.LIKELY_PIN_GAP: "likely pin gap",
    Verdict.WEAK_PIN: "weak pin",
    Verdict.UNRESOLVED: "unresolved",
    Verdict.PINNED: "pinned",
    Verdict.NO_SINK: "no sink",
    Verdict.NOT_APPLICABLE: "not applicable",
})

#: Verdicts hidden from the report unless the caller asks to include them.
_HIDDEN = (Verdict.PINNED, Verdict.NO_SINK, Verdict.NOT_APPLICABLE)


def _row_to_dict(row: SiteRow) -> Dict[str, Any]:
    return {
        "site": row.site_id,
        "callee": row.callee,
        "bind_kind": row.bind_kind.value,
        "function": row.function,
        "verdict": row.verdict.value,
        "score": row.score,
        "is_gap": row.is_gap,
        "authn_level": row.level.value,
        "authn_level_name": row.level.name,
        "channel": row.channel.value,
        "identity_pinned": row.identity_pinned,
        "set_auth_info": row.set_auth_info,
        "attacker_reachable": row.attacker_reachable,
        "exporter_pinned": row.exporter_pinned,
        "privileged_sink": row.privileged_sink,
        "reaches_privileged": row.reaches_privileged,
        "pin_dominates_sink": row.pin_dominates_sink,
        "reasons": list(row.reasons),
    }


def report_to_dict(report: Report) -> Dict[str, Any]:
    """The full report as a JSON-serializable dict."""
    counts: Dict[str, int] = {verdict.value: 0 for verdict in Verdict}
    rows: List[Dict[str, Any]] = []
    gap_sites: List[int] = []
    for index, row in enumerate(report.rows):
        counts[row.verdict.value] += 1
        entry = _row_to_dict(row)
        entry["index"] = index
        rows.append(entry)
        if row.is_gap:
            gap_sites.append(index)
    return {
        "module": report.module,
        "sites_seen": report.sites_seen,
        "sites_analyzed": len(report.rows),
        "truncated": report.truncated,
        "warnings": list(report.warnings),
        "counts": counts,
        "gap_sites": gap_sites,
        "rows": rows,
    }


def audit_server_pinning(data: Any, *, limits: Limits = DEFAULT_LIMITS) -> Dict[str, Any]:
    """Audit one client module's call sites and return server-identity pin-gap rows.

    This is the orchestrator tool entry point (requirement ``bn_analysis``: the
    caller supplies, per call site, the binding/unmarshal callee, the auth-info
    and QOS slice facts, and the reach/dominance facts). Returns a
    JSON-serializable dict; raises :class:`~.errors.ParseError` on malformed input.
    """
    return report_to_dict(analyze_module(data, limits=limits))


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _ordered(report: Report, include_pinned: bool) -> List[SiteRow]:
    rows = list(report.rows)
    if not include_pinned:
        rows = [row for row in rows if row.verdict not in _HIDDEN]
    rows.sort(key=lambda row: (-row.score, row.site_id, row.callee))
    return rows


def markdown_report(report: Report, title: str, *, include_pinned: bool = False) -> str:
    """A Markdown table of the pin-gap rows, gaps first."""
    lines: List[str] = [f"# {_escape(title)}", ""]
    lines.append(_escape(report.module) if report.module else "(unnamed module)")
    lines.append("")
    lines.append(f"Analyzed {len(report.rows)} call site(s); {len(report.gaps)} server-identity pin gap(s).")
    if report.truncated:
        lines.append("")
        lines.append(f"Note: input truncated; at least {report.sites_seen} sites were present.")
    for warning in report.warnings:
        lines.append(f"- Warning: {_escape(warning)}")
    lines.append("")
    shown = _ordered(report, include_pinned)
    if not shown:
        lines.append("No server-identity pin gaps found.")
        return "\n".join(lines) + "\n"
    lines.append("| Site | Function | Callee | Kind | Verdict | Score | Level | Identity pin | Sink | Reason |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for row in shown:
        pin = "yes" if row.identity_pinned else "no"
        # The last reason is the decisive one (the verdict step that settled the row). When a supplied
        # server identity was not counted as the pin, that cause leads the cell so it is not lost.
        decisive = row.reasons[-1] if row.reasons else "-"
        reason = f"{row.identity_note}; {decisive}" if row.identity_note else decisive
        lines.append(
            f"| {_escape(row.site_id or '-')} | {_escape(row.function or '-')} | {_escape(row.callee or '-')} "
            f"| {row.bind_kind.value} | {_VERDICT_LABEL[row.verdict]} | {row.score} | {row.level.name} | {pin} "
            f"| {_escape(row.privileged_sink or '-')} | {_escape(reason)} |"
        )
    return "\n".join(lines) + "\n"


def plaintext_report(report: Report, title: str, *, include_pinned: bool = False) -> str:
    """A plain-text rendering of the rows (shown beside the Markdown in the UI)."""
    lines: List[str] = [title, ""]
    shown = _ordered(report, include_pinned)
    if not shown:
        lines.append("No server-identity pin gaps found.")
    for row in shown:
        header = f"{row.site_id or '?'} {row.callee or ''}".rstrip()
        if row.function:
            header = f"{header} in {row.function}"
        lines.append(f"{header}: {_VERDICT_LABEL[row.verdict]} (score {row.score}, {row.bind_kind.value})")
        for reason in row.reasons:
            lines.append(f"    - {reason}")
    for warning in report.warnings:
        lines.append(f"warning: {warning}")
    return "\n".join(lines) + "\n"
