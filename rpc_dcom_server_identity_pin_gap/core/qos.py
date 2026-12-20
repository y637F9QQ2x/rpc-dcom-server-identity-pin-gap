"""Assess the server-identity pin from the auth-info / QOS argument slice.

For an RPC binding the research workflow backward-slices the arguments of
``RpcBindingSetAuthInfo`` / ``RpcBindingSetAuthInfoEx`` and the
``RPC_SECURITY_QOS`` structure on the path to the binding, and supplies the
facts this module reads: whether any ``SetAuthInfo`` call is on the path, the
requested authentication level, and whether the QOS names the expected server
identity (a ``RequiredServerSid`` or a concrete ``ServerPrincName`` / SPN).

The assessment encodes the documented Microsoft semantics so the verdict does
not over-report:

* No ``RpcBindingSetAuthInfo`` on the path, or an explicit
  ``RPC_C_AUTHN_LEVEL_NONE``, is :attr:`~.model.ChannelAuth.NONE` (unauthenticated).
* ``RPC_C_AUTHN_LEVEL_DEFAULT`` is the runtime default, not missing auth, and
  the runtime may upgrade a low requested level, so a level below
  ``PKT_INTEGRITY`` (and the default) is treated as weak or unknown, never as a
  hard gap on the level axis alone.
* The server-identity pin is the ``RequiredServerSid`` / SPN in the QOS. Its
  absence is the pin gap, independent of how strong the channel is: a client may
  authenticate itself to the server and still fail to verify who the server is.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, Mapping

from .coerce import fold_text
from .model import AuthnLevel, ChannelAuth, PinAssessment

__all__ = ["LEVEL_NAMES", "assess_rpc_pin", "parse_authn_level"]

#: Folded level tokens to the AuthnLevel they name (names and bare SDK integers alike).
LEVEL_NAMES: Mapping[str, AuthnLevel] = MappingProxyType({
    "default": AuthnLevel.DEFAULT,
    "none": AuthnLevel.NONE,
    "connect": AuthnLevel.CONNECT,
    "call": AuthnLevel.CALL,
    "pkt": AuthnLevel.PKT,
    "packet": AuthnLevel.PKT,
    "pktintegrity": AuthnLevel.PKT_INTEGRITY,
    "integrity": AuthnLevel.PKT_INTEGRITY,
    "pktprivacy": AuthnLevel.PKT_PRIVACY,
    "privacy": AuthnLevel.PKT_PRIVACY,
})

_BY_VALUE = MappingProxyType({level.value: level for level in AuthnLevel})

#: Levels at or above which the channel integrity is protected (identity binding is meaningful).
_STRONG = frozenset({AuthnLevel.PKT_INTEGRITY, AuthnLevel.PKT_PRIVACY})
_BELOW_INTEGRITY = frozenset({AuthnLevel.CONNECT, AuthnLevel.CALL, AuthnLevel.PKT})


def parse_authn_level(value: Any) -> AuthnLevel:
    """Fold a supplied authentication level to an :class:`~.model.AuthnLevel`.

    Accepts an SDK integer (0 to 6), a constant name
    (``RPC_C_AUTHN_LEVEL_PKT_PRIVACY``), or a short token (``pkt_privacy``,
    ``privacy``, ``6``). Anything unrecognized, absent or unrenderable folds to
    :attr:`~.model.AuthnLevel.UNKNOWN`. Total: never raises on hostile input.
    """
    if isinstance(value, bool):
        return AuthnLevel.UNKNOWN
    if isinstance(value, int):
        return _BY_VALUE.get(value, AuthnLevel.UNKNOWN)
    text = fold_text(value).strip().lower()
    if not text:
        return AuthnLevel.UNKNOWN
    token = re.sub(r"[^a-z0-9]+", "", text.replace("rpc_c_authn_level", ""))
    if token in LEVEL_NAMES:
        return LEVEL_NAMES[token]
    if token.isdigit():
        try:
            return _BY_VALUE.get(int(token), AuthnLevel.UNKNOWN)
        except ValueError:  # pragma: no cover - isdigit already guarantees int()
            return AuthnLevel.UNKNOWN
    return AuthnLevel.UNKNOWN


def _channel_for(set_auth_info: bool, level: AuthnLevel) -> ChannelAuth:
    if not set_auth_info or level is AuthnLevel.NONE:
        return ChannelAuth.NONE
    if level in _STRONG:
        return ChannelAuth.STRONG
    if level in _BELOW_INTEGRITY:
        return ChannelAuth.WEAK
    return ChannelAuth.UNKNOWN  # DEFAULT or an unparseable/absent level


def assess_rpc_pin(set_auth_info: bool, level: AuthnLevel, identity_pinned: bool) -> PinAssessment:
    """Assess an RPC binding's server-identity pin from its auth-info/QOS slice facts.

    ``set_auth_info`` is whether any ``RpcBindingSetAuthInfo(Ex)`` is on the
    path, ``level`` the requested authentication level, and ``identity_pinned``
    whether the QOS names the expected server (a ``RequiredServerSid`` or a
    concrete SPN). Returns the :class:`~.model.PinAssessment` the verdict reads.
    """
    channel = _channel_for(set_auth_info, level)
    reasons = []
    if channel is ChannelAuth.NONE:
        reasons.append("no RpcBindingSetAuthInfo on the path, or explicit RPC_C_AUTHN_LEVEL_NONE")
    elif channel is ChannelAuth.WEAK:
        reasons.append("authentication level is below PKT_INTEGRITY (the runtime may upgrade it)")
    elif channel is ChannelAuth.UNKNOWN:
        reasons.append("authentication level is the runtime default or unresolved")
    if identity_pinned:
        reasons.append("QOS names the expected server identity (RequiredServerSid or SPN)")
    else:
        reasons.append("QOS does not name the expected server identity (no RequiredServerSid or SPN)")
    return PinAssessment(channel=channel, level=level, identity_pinned=identity_pinned,
                         set_auth_info=set_auth_info, reasons=tuple(reasons))
