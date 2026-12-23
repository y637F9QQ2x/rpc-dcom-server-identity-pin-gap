"""Tests for authentication-level parsing and the server-identity pin assessment."""

from __future__ import annotations

import pytest

from rpc_dcom_server_identity_pin_gap.core.model import AuthnLevel, ChannelAuth
from rpc_dcom_server_identity_pin_gap.core.qos import assess_rpc_pin, parse_authn_level


@pytest.mark.parametrize("value, expected", [
    (0, AuthnLevel.DEFAULT),
    (1, AuthnLevel.NONE),
    (5, AuthnLevel.PKT_INTEGRITY),
    (6, AuthnLevel.PKT_PRIVACY),
    ("RPC_C_AUTHN_LEVEL_PKT_PRIVACY", AuthnLevel.PKT_PRIVACY),
    ("pkt_privacy", AuthnLevel.PKT_PRIVACY),
    ("privacy", AuthnLevel.PKT_PRIVACY),
    ("integrity", AuthnLevel.PKT_INTEGRITY),
    ("connect", AuthnLevel.CONNECT),
    ("call", AuthnLevel.CALL),
    ("pkt", AuthnLevel.PKT),
    ("packet", AuthnLevel.PKT),
    ("none", AuthnLevel.NONE),
    ("default", AuthnLevel.DEFAULT),
    ("6", AuthnLevel.PKT_PRIVACY),
])
def test_parse_authn_level_known(value, expected):
    assert parse_authn_level(value) is expected


@pytest.mark.parametrize("value", [None, "", "bogus", 99, "99", True, [1], 10 ** 5000, {"a": 1}],
                         ids=["none", "empty", "bogus", "99int", "99str", "true", "list", "hugeint", "dict"])
def test_parse_authn_level_unknown(value):
    assert parse_authn_level(value) is AuthnLevel.UNKNOWN


def test_channel_none_without_set_auth_info():
    assess = assess_rpc_pin(False, AuthnLevel.PKT_PRIVACY, True)
    assert assess.channel is ChannelAuth.NONE


def test_channel_none_with_explicit_none_level():
    assert assess_rpc_pin(True, AuthnLevel.NONE, True).channel is ChannelAuth.NONE


@pytest.mark.parametrize("level", [AuthnLevel.PKT_INTEGRITY, AuthnLevel.PKT_PRIVACY])
def test_channel_strong(level):
    assert assess_rpc_pin(True, level, True).channel is ChannelAuth.STRONG


@pytest.mark.parametrize("level", [AuthnLevel.CONNECT, AuthnLevel.CALL, AuthnLevel.PKT])
def test_channel_weak(level):
    assert assess_rpc_pin(True, level, True).channel is ChannelAuth.WEAK


@pytest.mark.parametrize("level", [AuthnLevel.DEFAULT, AuthnLevel.UNKNOWN])
def test_channel_unknown(level):
    assert assess_rpc_pin(True, level, False).channel is ChannelAuth.UNKNOWN


def test_reasons_mention_identity_and_channel():
    pinned = assess_rpc_pin(True, AuthnLevel.PKT_PRIVACY, True)
    assert any("names the expected server identity" in r for r in pinned.reasons)
    unpinned = assess_rpc_pin(True, AuthnLevel.PKT_PRIVACY, False)
    assert any("does not name the expected server identity" in r for r in unpinned.reasons)
    none = assess_rpc_pin(False, AuthnLevel.UNKNOWN, False)
    assert any("no RpcBindingSetAuthInfo" in r for r in none.reasons)
    weak = assess_rpc_pin(True, AuthnLevel.CONNECT, True)
    assert any("below PKT_INTEGRITY" in r for r in weak.reasons)
    unknown = assess_rpc_pin(True, AuthnLevel.DEFAULT, True)
    assert any("runtime default or unresolved" in r for r in unknown.reasons)


# --- authentication service: does a ServerPrincName verify the server? -----

from rpc_dcom_server_identity_pin_gap.core.qos import spn_verified_by_service  # noqa: E402


@pytest.mark.parametrize("value", [
    0, 10, "RPC_C_AUTHN_WINNT", "rpc_c_authn_none", "winnt", "NTLM", "none", "10", "0", "0xa", "0x0",
    " RPC_C_AUTHN_WINNT ",
    # RPC_C_AUTHN_DEFAULT is mapped to RPC_C_AUTHN_WINNT (NTLM) by the runtime.
    0xFFFFFFFF, -1, "-1", " -1 ", "RPC_C_AUTHN_DEFAULT", "default", "0xffffffff", "0xFFFFFFFF", "4294967295",
    # Separator, case and alias spellings of the same constants.
    "rpc-c-authn-winnt", "RpcCAuthnWinnt", "RPC C AUTHN WINNT", "ntlmssp", "NTLMSSP", "Rpc-C-Authn-Default",
    # Integral floats and annotated values.
    10.0, 0.0, "10 (RPC_C_AUTHN_WINNT)", "RPC_C_AUTHN_WINNT (10)", "0xa /* winnt */",
])
def test_spn_not_verified_under_none_or_ntlm(value):
    assert spn_verified_by_service(value) is False


@pytest.mark.parametrize("value", [
    None, True, False, 9, 16, "RPC_C_AUTHN_GSS_NEGOTIATE", "RPC_C_AUTHN_GSS_KERBEROS",
    "kerberos", "16", "9", "", "   ", "0x", "0xzz", "x" * 65, "1" * 40,
    ["winnt"], {"service": 10}, 3.5,
    # Signed strings and other negative integers are not a service value; non-integral floats neither.
    "-10", "+10", "-0", -10, -2, 10.5, float("nan"), float("inf"), "10abc", "rpc_c_authn_level_none",
])
def test_spn_verified_for_other_absent_or_unrecognized_services(value):
    assert spn_verified_by_service(value) is True


def test_spn_verified_for_an_oversized_integer_service():
    assert spn_verified_by_service(10 ** 5000) is True


from rpc_dcom_server_identity_pin_gap.core.qos import (  # noqa: E402
    AUTHN_DEFAULT,
    SID_IGNORED_REASON,
    SPN_IGNORED_REASON,
    parse_authn_service,
)


@pytest.mark.parametrize("value, expected", [
    (-1, AUTHN_DEFAULT), ("-1", AUTHN_DEFAULT), (" -1 ", AUTHN_DEFAULT), ("-2", None), ("-1x", None),
    (0xFFFFFFFF, AUTHN_DEFAULT), ("RPC_C_AUTHN_DEFAULT", AUTHN_DEFAULT),
    ("0xffffffff", AUTHN_DEFAULT), (10.0, 10), ("ntlmssp", 10), ("rpc-c-authn-none", 0),
    ("10 (RPC_C_AUTHN_WINNT)", 10), ("RPC_C_AUTHN_NONE (0)", 0), ("16", 16), ("0x10", 16), (9, 9),
    ("RPC_C_AUTHN_GSS_NEGOTIATE", None), ("-10", None), ("+10", None), (-10, None), (2.5, None),
    (float("nan"), None), (None, None), (True, None), ("", None), ("0x", None), ("1" * 17, None),
])
def test_parse_authn_service(value, expected):
    assert parse_authn_service(value) == expected


def test_spn_ignored_reason_replaces_the_no_spn_claim():
    assess = assess_rpc_pin(True, AuthnLevel.PKT_PRIVACY, False, spn_ignored=True)
    assert assess.reasons[0].startswith(SPN_IGNORED_REASON)
    assert "QOS names no RequiredServerSid" in assess.reasons[0]
    assert not any("no RequiredServerSid or SPN" in reason for reason in assess.reasons)
    assert sum(SPN_IGNORED_REASON in reason for reason in assess.reasons) == 1


def test_service_none_makes_the_channel_unauthenticated():
    assess = assess_rpc_pin(True, AuthnLevel.PKT_PRIVACY, False, sid_ignored=True, service_none=True)
    assert assess.channel is ChannelAuth.NONE
    assert SID_IGNORED_REASON in assess.reasons
    assert any("RPC_C_AUTHN_NONE: the binding is unauthenticated" in reason for reason in assess.reasons)
    assert not any("no RequiredServerSid or SPN" in reason for reason in assess.reasons)
