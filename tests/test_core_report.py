"""Tests for the JSON and Markdown rendering, and the orchestrator entry point."""

from __future__ import annotations

import json

import pytest

from rpc_dcom_server_identity_pin_gap.core.dominance import analyze_module
from rpc_dcom_server_identity_pin_gap.core.errors import ParseError
from rpc_dcom_server_identity_pin_gap.core.report import (
    audit_server_pinning,
    markdown_report,
    plaintext_report,
    report_to_dict,
)

MODULE = {
    "module": "appxdeploymentclient.dll",
    "sites": [
        {"site": "0x1200", "callee": "RpcBindingFromStringBinding", "function": "DeployPackage",
         "set_auth_info": False, "authn_level": "RPC_C_AUTHN_LEVEL_NONE",
         "privileged_sink": "NdrClientCall", "reaches_privileged": True},
        {"site": "0x1400", "callee": "RpcBindingFromStringBinding", "set_auth_info": True,
         "authn_level": "pkt_privacy", "required_server_sid": True, "pin_dominates_sink": True,
         "reaches_privileged": True},
    ],
}


def test_audit_returns_json_serializable_dict():
    result = audit_server_pinning(MODULE)
    text = json.dumps(result)  # must not raise
    assert json.loads(text)["module"] == "appxdeploymentclient.dll"
    assert result["sites_seen"] == 2 and result["sites_analyzed"] == 2
    assert result["gap_sites"] == [0]
    assert result["counts"]["pin-gap"] == 1 and result["counts"]["pinned"] == 1
    gap_row = result["rows"][0]
    assert gap_row["index"] == 0 and gap_row["is_gap"] and gap_row["verdict"] == "pin-gap"
    assert gap_row["authn_level_name"] == "NONE" and gap_row["channel"] == "none"
    assert gap_row["privileged_sink"] == "NdrClientCall"


def test_audit_rejects_non_dict():
    with pytest.raises(ParseError):
        audit_server_pinning("not a dict")


def test_report_to_dict_row_fields():
    report = analyze_module(MODULE)
    pinned = report_to_dict(report)["rows"][1]
    assert pinned["verdict"] == "pinned" and pinned["identity_pinned"] is True
    assert pinned["bind_kind"] == "rpc-binding" and pinned["pin_dominates_sink"] is True


def test_markdown_lists_gaps_first():
    md = markdown_report(analyze_module(MODULE), "Title")
    assert md.startswith("# Title")
    assert "PIN GAP" in md and "RpcBindingFromStringBinding" in md
    assert "| Site |" in md
    # the pinned row is hidden by default
    assert md.count("0x1400") == 0


def test_markdown_can_include_pinned():
    md = markdown_report(analyze_module(MODULE), "Title", include_pinned=True)
    assert "0x1400" in md


def test_markdown_handles_no_gaps():
    report = analyze_module({"sites": [{"callee": "CoCreateInstance"}]})
    md = markdown_report(report, "Nothing")
    assert "No server-identity pin gaps found." in md


def test_markdown_shows_truncation_and_warnings():
    from rpc_dcom_server_identity_pin_gap.core.model import Limits

    sites = [{"callee": "RpcBindingFromStringBinding", "set_auth_info": False, "reaches_privileged": True}
             for _ in range(3)]
    report = analyze_module({"sites": sites}, limits=Limits(max_sites=1))
    md = markdown_report(report, "T")
    assert "at least 3 sites" in md and "Warning:" in md


def test_markdown_escapes_pipe_and_newline():
    report = analyze_module({"sites": [{"callee": "RpcBindingFromStringBinding", "site": "a|b\nc",
                                        "set_auth_info": False, "reaches_privileged": True}]})
    md = markdown_report(report, "T")
    assert "a\\|b c" in md


def test_plaintext_report():
    text = plaintext_report(analyze_module(MODULE), "Title")
    assert "RpcBindingFromStringBinding" in text and "PIN GAP" in text
    assert "rogue server" in text


def test_plaintext_empty_and_warnings():
    from rpc_dcom_server_identity_pin_gap.core.model import Limits

    assert "No server-identity pin gaps found." in plaintext_report(analyze_module({"sites": []}), "T")
    sites = [{"callee": "RpcBindingFromStringBinding", "set_auth_info": False, "reaches_privileged": True}
             for _ in range(3)]
    trunc = analyze_module({"sites": sites}, limits=Limits(max_sites=1))
    assert "warning:" in plaintext_report(trunc, "T", include_pinned=True)


BIG_INT = 10 ** 5000
BIG_HEX = "0x" + "f" * 5000


@pytest.mark.parametrize("data", [
    {"module": BIG_INT, "sites": []},
    {"sites": [{"callee": BIG_INT}]},
    {"sites": [{"callee": "RpcBindingFromStringBinding", "site": BIG_INT}]},
    {"sites": [{"callee": "RpcBindingFromStringBinding", "function": BIG_INT}]},
    {"sites": [{"callee": "RpcBindingFromStringBinding", "privileged_sink": BIG_INT}]},
    {"sites": [{"callee": "RpcBindingFromStringBinding", "site": BIG_HEX}]},
    {"module": "A" * 100000, "sites": []},
    {"sites": [{"callee": "A" * 100000}]},
])
def test_oversize_scalar_fields_raise_parse_error_not_valueerror(data):
    with pytest.raises(ParseError):
        audit_server_pinning(data)


def test_oversize_int_with_raised_name_len_limit_raises_parse_error():
    # Scenario from the audit: a caller that raises max_name_len past the int-to-str cap must
    # still get a ParseError, not an escaping ValueError, for an oversize structural field.
    from rpc_dcom_server_identity_pin_gap.core.model import Limits

    data = {"module": "m", "sites": [{"callee": "RpcBindingFromStringBinding", "site": 10 ** 4400}]}
    with pytest.raises(ParseError):
        audit_server_pinning(data, limits=Limits(max_sites=10, max_name_len=5000))


@pytest.mark.parametrize("data", [
    {"sites": [{"callee": "RpcBindingFromStringBinding", "authn_level": BIG_INT, "set_auth_info": True,
                "reaches_privileged": True}]},
    {"sites": [{"callee": "RpcBindingFromStringBinding", "server_princ_name": BIG_INT, "set_auth_info": True,
                "authn_level": "pkt_privacy", "reaches_privileged": True}]},
    {"sites": [{"callee": "CoUnmarshalInterface", "attacker_reachable": BIG_INT, "reaches_privileged": True}]},
    {"sites": [{"callee": "RpcBindingFromStringBinding", "required_server_sid": BIG_INT, "set_auth_info": True,
                "authn_level": "pkt_privacy", "reaches_privileged": True}]},
])
def test_huge_int_in_total_folder_fields_serializes(data):
    result = audit_server_pinning(data)
    json.dumps(result)  # must not raise the 4300-digit ValueError


def test_markdown_escapes_the_module_name():
    report = analyze_module({"module": "evil|mod\n# Heading", "sites": []})
    md = markdown_report(report, "T")
    assert "evil\\|mod # Heading" in md
    assert "\n# Heading" not in md


def test_markdown_unnamed_module():
    assert "(unnamed module)" in markdown_report(analyze_module({"sites": []}), "T")


def test_markdown_has_function_and_decisive_reason_columns():
    report = analyze_module(MODULE)
    md = markdown_report(report, "Title")
    assert "| Site | Function | Callee |" in md and "| Reason |" in md
    gap = [line for line in md.splitlines() if line.startswith("| 0x1200 ")][0]
    assert "| DeployPackage |" in gap
    assert gap.rstrip().endswith(f"| {report.rows[0].reasons[-1]} |")


def test_markdown_row_without_function_or_reasons_uses_placeholders():
    from rpc_dcom_server_identity_pin_gap.core.model import BindKind, Report, SiteRow, Verdict

    row = SiteRow(site_id="0x1", callee="RpcBindingFromStringBinding", bind_kind=BindKind.RPC_BINDING,
                  verdict=Verdict.PIN_GAP, score=90)
    md = markdown_report(Report(module="m", rows=(row,)), "T")
    line = [text for text in md.splitlines() if text.startswith("| 0x1 ")][0]
    assert line.startswith("| 0x1 | - | RpcBindingFromStringBinding |") and line.rstrip().endswith("| - |")


def test_markdown_reason_is_escaped():
    report = analyze_module({"sites": [{"callee": "RpcBindingFromStringBinding", "site": "0x9",
                                        "set_auth_info": True, "authn_level": "pkt_privacy",
                                        "required_server_sid": True, "reaches_privileged": True,
                                        "privileged_sink": "Sink|X"}]})
    md = markdown_report(report, "T", include_pinned=True)
    assert "Sink\\|X" in md


def test_json_export_shape_is_unchanged_by_the_markdown_columns():
    result = report_to_dict(analyze_module(MODULE))
    assert set(result) == {"module", "sites_seen", "sites_analyzed", "truncated", "warnings", "counts",
                           "gap_sites", "rows"}


def test_markdown_reason_shows_why_a_supplied_identity_was_not_counted():
    data = {"sites": [{"site": "0x10", "callee": "RpcBindingFromStringBindingW", "authn_level": 6,
                       "authn_service": "RPC_C_AUTHN_WINNT", "server_princ_name": "host/x",
                       "pin_dominates_sink": True, "reaches_privileged": True}]}
    report = analyze_module(data)
    row = report.rows[0]
    md = markdown_report(report, "T")
    line = [entry for entry in md.splitlines() if entry.startswith("| 0x10 ")][0]
    assert "the server principal name is not counted as a pin" in line
    assert line.rstrip().endswith(f"| {row.identity_note}; {row.reasons[-1]} |")


def test_plaintext_names_the_containing_function():
    text = plaintext_report(analyze_module(MODULE), "Title")
    assert "0x1200 RpcBindingFromStringBinding in DeployPackage: PIN GAP" in text
    unnamed = plaintext_report(analyze_module({"sites": [{"site": "0x9", "callee": "RpcBindingCreate",
                                                          "set_auth_info": False}]}), "T")
    assert "0x9 RpcBindingCreate: " in unnamed and " in " not in unnamed.splitlines()[2]
