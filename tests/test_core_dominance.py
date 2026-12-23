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


# --- regression: unknown tri-states are not a confirmed False -------------


@pytest.mark.parametrize("value", [None, "unknown", "", "  ", [], {}, "maybe"])
def test_reaches_privileged_unknown_spelling_behaves_like_absent(value):
    absent = _site(callee=RPC, set_auth_info=False)
    row = _site(callee=RPC, set_auth_info=False, reaches_privileged=value)
    assert row.reaches_privileged is None
    assert row.verdict is absent.verdict is Verdict.LIKELY_PIN_GAP


def test_reaches_privileged_null_with_sink_name_still_infers_reach():
    row = _site(callee=RPC, set_auth_info=False, reaches_privileged=None, privileged_sink="NtCreateFile")
    assert row.reaches_privileged is True and row.verdict is Verdict.PIN_GAP


@pytest.mark.parametrize("value", [None, "unknown"])
def test_attacker_reachable_null_is_unknown_not_not_applicable(value):
    row = _site(callee=DCOM, attacker_reachable=value, exporter_pinned=False, reaches_privileged=True)
    assert row.attacker_reachable is None
    assert row.verdict is Verdict.LIKELY_PIN_GAP


@pytest.mark.parametrize("value", [None, "unknown"])
def test_pin_dominates_sink_null_is_unknown_not_hard_gap(value):
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_privacy", required_server_sid=True,
                pin_dominates_sink=value, reaches_privileged=True)
    assert row.pin_dominates_sink is None
    assert row.verdict is Verdict.LIKELY_PIN_GAP


@pytest.mark.parametrize("value,expected", [
    (True, True), ("true", True), ("Yes", True), (1, True),
    (False, False), ("false", False), ("no", False), ("off", False), ("0", False), (0, False),
])
def test_tri_state_recognized_values_are_confirmed(value, expected):
    row = _site(callee=RPC, set_auth_info=False, reaches_privileged=value)
    assert row.reaches_privileged is expected


def test_exported_report_round_trip_keeps_unknown_tri_states():
    # report_to_dict exports unknown tri-states as null; feeding them back must not hide a gap.
    from rpc_dcom_server_identity_pin_gap.core.report import report_to_dict

    first = analyze_module({"sites": [{"callee": DCOM, "exporter_pinned": False}]})
    exported = report_to_dict(first)["rows"][0]
    assert exported["attacker_reachable"] is None and exported["reaches_privileged"] is None
    again = classify_site({"callee": DCOM, "exporter_pinned": False,
                           "attacker_reachable": exported["attacker_reachable"],
                           "reaches_privileged": exported["reaches_privileged"],
                           "pin_dominates_sink": exported["pin_dominates_sink"]}, 0)
    assert again.verdict is first.rows[0].verdict is Verdict.LIKELY_PIN_GAP


# --- regression: an authn_level implies SetAuthInfo -----------------------


def test_authn_level_without_set_auth_info_infers_set_auth_info():
    row = _site(callee=RPC, authn_level="pkt_privacy", required_server_sid=True,
                pin_dominates_sink=True, reaches_privileged=True)
    assert row.set_auth_info is True
    assert row.channel is ChannelAuth.STRONG
    assert row.verdict is Verdict.PINNED
    assert not any("no RpcBindingSetAuthInfo on the path" in r for r in row.reasons)


def test_authn_level_with_null_set_auth_info_infers_set_auth_info():
    row = _site(callee=RPC, set_auth_info=None, authn_level="connect", required_server_sid=True,
                reaches_privileged=True)
    assert row.set_auth_info is True and row.verdict is Verdict.WEAK_PIN


def test_explicit_set_auth_info_false_is_kept_even_with_a_level():
    row = _site(callee=RPC, set_auth_info=False, authn_level="pkt_privacy", required_server_sid=True,
                pin_dominates_sink=True, reaches_privileged=True)
    assert row.set_auth_info is False and row.channel is ChannelAuth.NONE
    assert row.verdict is Verdict.PIN_GAP


def test_no_level_and_no_set_auth_info_stays_unauthenticated():
    row = _site(callee=RPC, required_server_sid=True, pin_dominates_sink=True, reaches_privileged=True)
    assert row.set_auth_info is False and row.channel is ChannelAuth.NONE
    assert row.verdict is Verdict.PIN_GAP


def test_unparseable_level_does_not_infer_set_auth_info():
    row = _site(callee=RPC, authn_level="bogus", required_server_sid=True, reaches_privileged=True)
    assert row.set_auth_info is False and row.channel is ChannelAuth.NONE


# --- regression: required_server_sid as a SID string ----------------------


@pytest.mark.parametrize("sid", ["S-1-5-18", "s-1-5-80-1234", "  S-1-5-32-544  "])
def test_required_server_sid_string_is_a_pin(sid):
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_integrity", required_server_sid=sid,
                pin_dominates_sink=True, reaches_privileged=True)
    assert row.identity_pinned is True and row.verdict is Verdict.PINNED


@pytest.mark.parametrize("value", ["", "false", "no", False, 0, None, "S-2-5", "not a sid"])
def test_required_server_sid_non_sid_values_are_not_a_pin(value):
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_integrity", required_server_sid=value,
                pin_dominates_sink=True, reaches_privileged=True)
    assert row.identity_pinned is False and row.verdict is Verdict.PIN_GAP


def test_required_server_sid_true_flag_still_a_pin():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_integrity", required_server_sid="true",
                pin_dominates_sink=True, reaches_privileged=True)
    assert row.identity_pinned is True


# --- regression: cancel and progress hooks --------------------------------


def test_analyze_module_reports_progress():
    from rpc_dcom_server_identity_pin_gap.core.dominance import _POLL_EVERY

    sites = [{"callee": RPC, "set_auth_info": False} for _ in range(_POLL_EVERY * 2 + 3)]
    seen = []
    report = analyze_module({"sites": sites}, on_progress=lambda done, total: seen.append((done, total)))
    total = len(sites)
    assert len(report.rows) == total
    assert seen[0] == (0, total) and seen[-1] == (total, total)
    assert (_POLL_EVERY, total) in seen and (_POLL_EVERY * 2, total) in seen


def test_analyze_module_cancel_stops_mid_analysis():
    from rpc_dcom_server_identity_pin_gap.core.dominance import _POLL_EVERY

    sites = [{"callee": RPC, "set_auth_info": False} for _ in range(_POLL_EVERY * 4)]
    polls = []

    def should_cancel():
        polls.append(1)
        return len(polls) >= 2  # cancel at the second poll, after the first batch

    report = analyze_module({"sites": sites}, should_cancel=should_cancel)
    assert len(polls) == 2
    # A cancelled run is never passed off as complete: it is marked partial with a warning.
    assert len(report.rows) == _POLL_EVERY and report.truncated and report.sites_seen == len(sites)
    assert any(f"cancelled after {_POLL_EVERY} of {len(sites)}" in w for w in report.warnings)


def test_analyze_module_cancel_hook_false_runs_to_completion():
    sites = [{"callee": RPC, "set_auth_info": False} for _ in range(5)]
    report = analyze_module({"sites": sites}, should_cancel=lambda: False)
    assert len(report.rows) == 5


# --- authentication service and the SPN pin --------------------------------

def _strong_spn(**kw):
    base = dict(callee=RPC, set_auth_info=True, authn_level="pkt_privacy", server_princ_name="host/dc01",
                pin_dominates_sink=True, reaches_privileged=True)
    base.update(kw)
    return _site(**base)


def test_spn_pin_without_service_is_unchanged():
    row = _strong_spn()
    assert row.identity_pinned is True and row.verdict is Verdict.PINNED


@pytest.mark.parametrize("service", ["RPC_C_AUTHN_GSS_NEGOTIATE", 16, "RPC_C_AUTHN_GSS_KERBEROS"])
def test_spn_pin_with_mutual_auth_service_is_pinned(service):
    row = _strong_spn(authn_service=service)
    assert row.identity_pinned is True and row.verdict is Verdict.PINNED


@pytest.mark.parametrize("service", ["RPC_C_AUTHN_WINNT", 10, "RPC_C_AUTHN_NONE", 0])
def test_spn_only_pin_under_ntlm_or_none_is_a_gap(service):
    row = _strong_spn(authn_service=service)
    assert row.identity_pinned is False and row.verdict is Verdict.PIN_GAP and row.is_gap
    assert row.reasons[0].startswith("the server principal name is not counted as a pin")


def test_required_server_sid_still_pins_under_ntlm():
    row = _strong_spn(authn_service="RPC_C_AUTHN_WINNT", required_server_sid="S-1-5-18")
    assert row.identity_pinned is True and row.verdict is Verdict.PINNED
    assert not any("not counted as a pin" in reason for reason in row.reasons)


def test_ntlm_without_spn_adds_no_spn_reason():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_privacy", authn_service=10,
                reaches_privileged=True)
    assert row.verdict is Verdict.PIN_GAP
    assert not any("not counted as a pin" in reason for reason in row.reasons)


def test_ntlm_spn_on_a_dcom_row_only_changes_the_identity_flag():
    row = _site(callee=DCOM, attacker_reachable=True, exporter_pinned=True, pin_dominates_sink=True,
                reaches_privileged=True, server_princ_name="host/x", authn_service=10)
    assert row.identity_pinned is False and row.verdict is Verdict.PINNED


# --- RPC_C_AUTHN_DEFAULT, RPC_C_AUTHN_NONE and the identity reasons ---------

@pytest.mark.parametrize("service", ["default", "RPC_C_AUTHN_DEFAULT", 0xFFFFFFFF, -1, "-1", "0xffffffff",
                                     "rpc-c-authn-winnt", "RpcCAuthnWinnt", "ntlmssp", 10.0,
                                     "10 (RPC_C_AUTHN_WINNT)"])
def test_spn_only_pin_under_default_or_ntlm_spellings_is_a_gap(service):
    row = _site(callee="RpcBindingFromStringBindingW", authn_level=6, authn_service=service,
                server_princ_name="host/x", pin_dominates_sink=True, reaches_privileged=True)
    assert row.identity_pinned is False and row.verdict is Verdict.PIN_GAP and row.is_gap


def test_spn_ignored_reasons_do_not_contradict_the_input():
    row = _strong_spn(authn_service="RPC_C_AUTHN_WINNT")
    assert not any("no RequiredServerSid or SPN" in reason for reason in row.reasons)
    assert sum("not counted as a pin" in reason for reason in row.reasons) == 1
    assert "QOS names no RequiredServerSid" in row.reasons[0]
    assert row.identity_note == row.reasons[0]


@pytest.mark.parametrize("service", [0, "RPC_C_AUTHN_NONE", "none"])
def test_service_none_is_unauthenticated_even_with_a_sid(service):
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_privacy", authn_service=service,
                required_server_sid="S-1-5-18", pin_dominates_sink=True, reaches_privileged=True)
    assert row.channel is ChannelAuth.NONE
    assert row.identity_pinned is False and row.verdict is Verdict.PIN_GAP
    assert any("rogue server" in reason for reason in row.reasons)
    assert any("RequiredServerSid is not counted as a pin" in reason for reason in row.reasons)
    assert not any("authenticates itself" in reason for reason in row.reasons)
    assert not any("RequiredServerSid or SPN" in reason for reason in row.reasons)


def test_service_none_with_sid_and_spn_names_both_ignored():
    row = _strong_spn(authn_service=0, required_server_sid="S-1-5-18")
    assert row.channel is ChannelAuth.NONE and row.verdict is Verdict.PIN_GAP
    assert row.reasons[0].startswith("the server principal name is not counted as a pin")
    assert "QOS names no RequiredServerSid" not in row.reasons[0]
    assert "RequiredServerSid is not counted" in row.identity_note


def test_service_none_without_identity_is_unauthenticated():
    row = _site(callee=RPC, set_auth_info=True, authn_level="pkt_privacy", authn_service=0,
                reaches_privileged=True)
    assert row.channel is ChannelAuth.NONE and row.verdict is Verdict.PIN_GAP
    assert row.identity_note == ""


def test_overlength_spn_is_reported_not_silently_dropped():
    row = _strong_spn(server_princ_name="h" * 5000)
    assert row.identity_pinned is False and row.verdict is Verdict.PIN_GAP
    assert row.reasons[0].startswith("the server_princ_name value is too long")
    assert row.identity_note == row.reasons[0]
    huge = _strong_spn(server_princ_name=10 ** 5000)
    assert huge.reasons[0].startswith("the server_princ_name value is too long")


def test_blank_spn_is_not_reported_as_dropped():
    row = _strong_spn(server_princ_name="   ", required_server_sid=True)
    assert row.verdict is Verdict.PINNED and row.identity_note == ""
    assert not any("too long" in reason for reason in row.reasons)
