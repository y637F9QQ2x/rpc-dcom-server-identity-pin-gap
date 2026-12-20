"""Tests for the per-site verdict composition and module analysis."""

from __future__ import annotations

import pytest

from rpc_dcom_server_identity_pin_gap.core.dominance import analyze_module, classify_site
from rpc_dcom_server_identity_pin_gap.core.errors import ParseError
from rpc_dcom_server_identity_pin_gap.core.model import BindKind, ChannelAuth, Limits, Verdict

RPC = "RpcBindingFromStringBinding"
DCOM = "CoUnmarshalInterface"


def _site(**kw):
    return classify_site(kw, 0)


# --- RPC bindings ---------------------------------------------------------


def test_rpc_unresolved_when_no_auth_slice():
    row = _site(callee=RPC, privileged_sink="NtCreateFile")
    assert row.verdict is Verdict.UNRESOLVED
    assert row.bind_kind is BindKind.RPC_BINDING


def test_rpc_unresolved_channel_is_unknown_not_none():
    # With no auth-info / QOS slice supplied the channel must be UNKNOWN (absent), not NONE
    # (which means a definitively unauthenticated binding) so a channel-keyed consumer agrees
    # with the UNRESOLVED verdict.
    row = _site(callee="RpcBindingCreate", site="0x1000")
    assert row.verdict is Verdict.UNRESOLVED and row.channel is ChannelAuth.UNKNOWN


def test_rpc_unauthenticated_reaching_sink_is_pin_gap():
    row = _site(callee=RPC, set_auth_info=False, reaches_privileged=True)
    assert row.verdict is Verdict.PIN_GAP
    assert row.channel is ChannelAuth.NONE
    assert any("rogue server" in r for r in row.reasons)


def test_rpc_authenticated_without_identity_pin_is_pin_gap():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_privacy",
                required_server_sid=False, reaches_privileged=True)
    assert row.verdict is Verdict.PIN_GAP
    assert any("does not verify the server identity" in r for r in row.reasons)


def test_rpc_weak_channel_with_identity_is_weak_pin():
    row = _site(callee=RPC, set_auth_info=True, authn_level="connect",
                required_server_sid=True, reaches_privileged=True)
    assert row.verdict is Verdict.WEAK_PIN


def test_rpc_default_level_with_identity_is_weak_pin():
    row = _site(callee=RPC, set_auth_info=True, authn_level="default",
                required_server_sid=True, reaches_privileged=True)
    assert row.verdict is Verdict.WEAK_PIN
    assert row.channel is ChannelAuth.UNKNOWN


def test_rpc_pinned_when_strong_identity_dominates():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_integrity",
                required_server_sid=True, pin_dominates_sink=True, reaches_privileged=True)
    assert row.verdict is Verdict.PINNED


def test_rpc_pin_present_but_dominance_unspecified_is_likely_pin_gap():
    # A strong pin is present but whether it dominates the sink was not supplied: the README
    # promises likely-pin-gap (not a guessed hard pin), so this must stay a gap worth a look.
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_privacy",
                required_server_sid=True, reaches_privileged=True)
    assert row.verdict is Verdict.LIKELY_PIN_GAP and row.is_gap
    assert any("whether it dominates" in r for r in row.reasons)


def test_rpc_pin_dominance_unspecified_without_reach_is_no_sink():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_privacy",
                required_server_sid=True, reaches_privileged=False)
    assert row.verdict is Verdict.NO_SINK


def test_rpc_pin_present_but_off_path_is_pin_gap():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_privacy",
                required_server_sid=True, pin_dominates_sink=False, reaches_privileged=True)
    assert row.verdict is Verdict.PIN_GAP
    assert any("does not dominate" in r for r in row.reasons)


def test_rpc_identity_via_spn_dominance_unspecified_is_likely_pin_gap():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_integrity",
                server_princ_name="host/dc01", reaches_privileged=True)
    assert row.identity_pinned and row.verdict is Verdict.LIKELY_PIN_GAP


def test_rpc_identity_via_spn_dominating_is_pinned():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_integrity",
                server_princ_name="host/dc01", pin_dominates_sink=True, reaches_privileged=True)
    assert row.identity_pinned and row.verdict is Verdict.PINNED


def test_rpc_gap_reaches_no_sink_is_no_sink():
    row = _site(callee=RPC, set_auth_info=False, reaches_privileged=False)
    assert row.verdict is Verdict.NO_SINK


def test_rpc_gap_with_unconfirmed_reach_is_likely():
    row = _site(callee=RPC, set_auth_info=False)
    assert row.verdict is Verdict.LIKELY_PIN_GAP
    assert any("no forward-reach" in r for r in row.reasons)


def test_rpc_weak_pin_reaches_no_sink_is_no_sink():
    row = _site(callee=RPC, set_auth_info=True, authn_level="connect",
                required_server_sid=True, reaches_privileged=False)
    assert row.verdict is Verdict.NO_SINK


def test_rpc_sink_name_infers_reach_and_appears_in_reasons():
    row = _site(callee=RPC, set_auth_info=False, privileged_sink="NtCreateFile")
    assert row.reaches_privileged is True
    assert row.verdict is Verdict.PIN_GAP
    assert any("NtCreateFile" in r for r in row.reasons)


# --- DCOM unmarshals ------------------------------------------------------


def test_dcom_not_attacker_reachable_is_not_applicable():
    row = _site(callee=DCOM, attacker_reachable=False)
    assert row.verdict is Verdict.NOT_APPLICABLE
    assert row.channel is ChannelAuth.UNKNOWN


def test_dcom_exporter_pinned_dominating_is_pinned():
    row = _site(callee=DCOM, attacker_reachable=True, exporter_pinned=True,
                pin_dominates_sink=True, reaches_privileged=True)
    assert row.verdict is Verdict.PINNED


def test_dcom_exporter_pinned_dominance_unspecified_is_likely_pin_gap():
    # Exporter pinned but dominance not supplied: surface as likely-pin-gap, not a hidden pinned.
    row = _site(callee=DCOM, attacker_reachable=True, exporter_pinned=True, reaches_privileged=True)
    assert row.verdict is Verdict.LIKELY_PIN_GAP and row.is_gap
    assert any("whether it dominates" in r for r in row.reasons)


def test_dcom_exporter_pinned_dominance_unspecified_no_reach_is_no_sink():
    row = _site(callee=DCOM, attacker_reachable=True, exporter_pinned=True, reaches_privileged=False)
    assert row.verdict is Verdict.NO_SINK


def test_dcom_exporter_pinned_off_path_is_pin_gap():
    row = _site(callee=DCOM, attacker_reachable=True, exporter_pinned=True,
                pin_dominates_sink=False, reaches_privileged=True)
    assert row.verdict is Verdict.PIN_GAP


def test_dcom_unpinned_reachable_is_pin_gap():
    row = _site(callee=DCOM, attacker_reachable=True, exporter_pinned=False, reaches_privileged=True)
    assert row.verdict is Verdict.PIN_GAP
    assert any("OBJREF/moniker" in r for r in row.reasons)


def test_dcom_unconfirmed_reachability_caps_at_likely():
    row = _site(callee=DCOM, exporter_pinned=False, reaches_privileged=True)
    assert row.attacker_reachable is None
    assert row.verdict is Verdict.LIKELY_PIN_GAP
    assert any("attacker-reachability" in r for r in row.reasons)


def test_dcom_unpinned_reaches_no_sink_is_no_sink():
    row = _site(callee=DCOM, attacker_reachable=True, exporter_pinned=False, reaches_privileged=False)
    assert row.verdict is Verdict.NO_SINK


def test_dcom_unconfirmed_and_no_reach_lists_both_reasons():
    row = _site(callee=DCOM, exporter_pinned=False)
    assert row.verdict is Verdict.LIKELY_PIN_GAP
    assert any("attacker-reachability" in r for r in row.reasons)
    assert any("no forward-reach" in r for r in row.reasons)


# --- other callees --------------------------------------------------------


def test_other_callee_is_not_applicable():
    row = _site(callee="CoCreateInstance", reaches_privileged=True)
    assert row.bind_kind is BindKind.OTHER and row.verdict is Verdict.NOT_APPLICABLE


# --- flag coercion --------------------------------------------------------


@pytest.mark.parametrize("value", [True, "true", "YES", 1, "on"])
def test_as_bool_truthy_set_auth_info(value):
    row = _site(callee=RPC, set_auth_info=value, authn_level="pkt_privacy",
                required_server_sid=True, reaches_privileged=True)
    assert row.set_auth_info is True


@pytest.mark.parametrize("value", [False, "false", "no", 0, "", 3.0])
def test_as_bool_handles_various(value):
    row = _site(callee=RPC, set_auth_info=value)
    # only an explicit truthy token sets it; a float 3.0 is truthy
    assert row.set_auth_info is bool(value if not isinstance(value, str) else value.strip().lower()
                                     in ("1", "true", "yes", "y", "on"))


# --- module analysis ------------------------------------------------------


def test_analyze_module_rejects_non_mapping():
    with pytest.raises(ParseError):
        analyze_module("not a dict")


def test_analyze_module_rejects_non_list_sites():
    with pytest.raises(ParseError):
        analyze_module({"sites": "oops"})


def test_analyze_module_rejects_non_mapping_site():
    with pytest.raises(ParseError):
        analyze_module({"sites": [42]})


def test_analyze_module_empty_sites():
    report = analyze_module({"module": "m.dll"})
    assert report.module == "m.dll" and report.rows == () and report.sites_seen == 0


def test_analyze_module_name_aliases():
    assert analyze_module({"binary": "b.dll", "sites": []}).module == "b.dll"
    assert analyze_module({"name": "n.dll", "sites": []}).module == "n.dll"


def test_analyze_module_truncates_and_warns():
    sites = [{"callee": RPC, "set_auth_info": False, "reaches_privileged": True} for _ in range(3)]
    report = analyze_module({"sites": sites}, limits=Limits(max_sites=1))
    assert report.truncated and len(report.rows) == 1 and report.sites_seen == 3
    assert any("at least 3 sites" in w for w in report.warnings)
