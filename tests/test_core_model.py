"""Tests for the data model."""

from __future__ import annotations

from rpc_dcom_server_identity_pin_gap.core.model import (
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


def test_enum_values_are_stable_strings():
    assert BindKind.RPC_BINDING.value == "rpc-binding"
    assert BindKind.DCOM_UNMARSHAL.value == "dcom-unmarshal"
    assert ChannelAuth.STRONG.value == "strong"
    assert Verdict.PIN_GAP.value == "pin-gap"


def test_authn_level_numeric_values_match_the_sdk():
    assert AuthnLevel.DEFAULT.value == 0
    assert AuthnLevel.NONE.value == 1
    assert AuthnLevel.PKT_INTEGRITY.value == 5
    assert AuthnLevel.PKT_PRIVACY.value == 6
    assert AuthnLevel.UNKNOWN.value == -1


def test_default_limits():
    assert DEFAULT_LIMITS == Limits()
    assert DEFAULT_LIMITS.max_sites == 65536
    assert DEFAULT_LIMITS.max_name_len == 4096


def test_gap_verdicts_membership():
    assert set(GAP_VERDICTS) == {Verdict.PIN_GAP, Verdict.LIKELY_PIN_GAP, Verdict.WEAK_PIN}


def test_rows_are_frozen_and_hashable():
    row = SiteRow(site_id="0x1", callee="X", bind_kind=BindKind.OTHER, verdict=Verdict.NOT_APPLICABLE, score=0)
    twin = SiteRow(site_id="0x1", callee="X", bind_kind=BindKind.OTHER, verdict=Verdict.NOT_APPLICABLE, score=0)
    assert hash(row) == hash(twin)
    assert row.reasons == ()


def test_is_gap_property():
    for verdict in GAP_VERDICTS:
        assert SiteRow(site_id="", callee="", bind_kind=BindKind.RPC_BINDING, verdict=verdict, score=1).is_gap
    for verdict in (Verdict.PINNED, Verdict.NO_SINK, Verdict.NOT_APPLICABLE, Verdict.UNRESOLVED):
        assert not SiteRow(site_id="", callee="", bind_kind=BindKind.RPC_BINDING, verdict=verdict, score=0).is_gap


def test_report_gaps_filter():
    gap = SiteRow(site_id="1", callee="a", bind_kind=BindKind.RPC_BINDING, verdict=Verdict.PIN_GAP, score=90)
    pinned = SiteRow(site_id="2", callee="b", bind_kind=BindKind.RPC_BINDING, verdict=Verdict.PINNED, score=5)
    report = Report(module="m", rows=(gap, pinned))
    assert report.gaps == (gap,)


def test_pin_assessment_fields():
    assess = PinAssessment(channel=ChannelAuth.STRONG, level=AuthnLevel.PKT_PRIVACY, identity_pinned=True,
                           set_auth_info=True, reasons=("ok",))
    assert assess.channel is ChannelAuth.STRONG and assess.identity_pinned and assess.reasons == ("ok",)
