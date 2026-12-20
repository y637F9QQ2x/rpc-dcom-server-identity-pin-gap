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
