"""Assess the server-identity pin from the auth-info / QOS argument slice.

For an RPC binding the exporter backward-slices the arguments of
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
from typing import Any, Mapping, Optional

from .coerce import fold_text
from .model import AuthnLevel, ChannelAuth, PinAssessment

__all__ = ["AUTHN_DEFAULT", "AUTHN_NONE", "AUTHN_WINNT", "LEVEL_NAMES", "SID_IGNORED_REASON", "SPN_IGNORED_REASON",
           "assess_rpc_pin", "parse_authn_level", "parse_authn_service", "spn_verified_by_service"]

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


#: RPC_C_AUTHN_NONE: no authentication at all.
AUTHN_NONE = 0
#: RPC_C_AUTHN_WINNT: NTLM, no mutual authentication.
AUTHN_WINNT = 10
#: RPC_C_AUTHN_DEFAULT (0xFFFFFFFF, -1 as a signed 32-bit value): the RPC runtime maps it to
#: RPC_C_AUTHN_WINNT, so it verifies the server no more than NTLM does.
AUTHN_DEFAULT = 0xFFFFFFFF

#: Authentication services (RPC_C_AUTHN_*) under which a ServerPrincName is not verified:
#: RPC_C_AUTHN_NONE authenticates nobody, and RPC_C_AUTHN_WINNT (NTLM), and RPC_C_AUTHN_DEFAULT
#: which the runtime maps to it, have no mutual authentication, so the client never proves the
#: server holds the named principal.
_SPN_UNVERIFIED_SERVICES = frozenset({AUTHN_NONE, AUTHN_WINNT, AUTHN_DEFAULT})

#: Folded service names (separators removed, ``rpccauthn`` prefix dropped) to their SDK value.
_SERVICE_NAMES: Mapping[str, int] = MappingProxyType({
    "none": AUTHN_NONE,
    "winnt": AUTHN_WINNT,
    "ntlm": AUTHN_WINNT,
    "ntlmssp": AUTHN_WINNT,
    "default": AUTHN_DEFAULT,
})

#: Longest numeric token :func:`parse_authn_service` will convert (an SDK constant is 32-bit).
_MAX_SERVICE_DIGITS = 16

#: Longest ``authn_service`` text :func:`parse_authn_service` will read.
_MAX_SERVICE_TEXT = 64

_SERVICE_NUMBER = re.compile(r"(0x[0-9a-f]+|[0-9]+)(?![0-9a-z_])")
_SERVICE_NAME = re.compile(r"[a-z][a-z0-9_\- ]*")


def parse_authn_service(value: Any) -> Optional[int]:
    """Fold a supplied ``authn_service`` fact to its ``RPC_C_AUTHN_*`` value, or None.

    Accepts an SDK integer (``-1``, and the exact string ``"-1"``, is read as
    ``RPC_C_AUTHN_DEFAULT``), an
    integral float, a decimal or ``0x`` hex string, a constant name in any
    separator or case spelling (``RPC_C_AUTHN_WINNT``, ``rpc-c-authn-winnt``,
    ``RpcCAuthnWinnt``) or a short token (``winnt``, ``ntlm``, ``ntlmssp``,
    ``none``, ``default``), and an annotated value whose leading part is one of
    these (``10 (RPC_C_AUTHN_WINNT)``). A signed string (``-10``), a
    non-integral float, a name this module does not know, and an absent or
    unrenderable value return None (unrecognized). Total: never raises.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, float):
        if not value.is_integer():
            return None
        value = int(value)
    if isinstance(value, int):
        if value == -1:
            return AUTHN_DEFAULT
        return value if value >= 0 else None
    text = fold_text(value).strip().lower()
    if not text or len(text) > _MAX_SERVICE_TEXT:
        return None
    if text == "-1":
        # The signed spelling of RPC_C_AUTHN_DEFAULT, read like the integer -1.
        return AUTHN_DEFAULT
    number = _SERVICE_NUMBER.match(text)
    if number is not None:
        digits = number.group(1)
        if len(digits) > _MAX_SERVICE_DIGITS:
            return None
        return int(digits, 16) if digits.startswith("0x") else int(digits)
    name = _SERVICE_NAME.match(text)
    if name is None:
        return None
    token = re.sub(r"[^a-z0-9]+", "", name.group(0))
    if token.startswith("rpccauthn"):
        token = token[len("rpccauthn"):]
    return _SERVICE_NAMES.get(token)


def spn_verified_by_service(value: Any) -> bool:
    """Whether a ``ServerPrincName`` can pin the server under the supplied authentication service.

    ``value`` is the ``authn_service`` fact, read by :func:`parse_authn_service`.
    Returns False only for ``RPC_C_AUTHN_NONE``, ``RPC_C_AUTHN_WINNT`` and
    ``RPC_C_AUTHN_DEFAULT`` (which the runtime maps to ``RPC_C_AUTHN_WINNT``),
    where no mutual authentication verifies the server; every other service,
    and an absent or unrecognized value, returns True so inputs without the
    field keep their meaning. Total: never raises on hostile input.
    """
    return parse_authn_service(value) not in _SPN_UNVERIFIED_SERVICES


#: Reason given when a supplied ServerPrincName is not counted as the pin.
SPN_IGNORED_REASON = ("the server principal name is not counted as a pin: the authentication service "
                      "(RPC_C_AUTHN_NONE, RPC_C_AUTHN_WINNT or RPC_C_AUTHN_DEFAULT, which the runtime maps "
                      "to RPC_C_AUTHN_WINNT) does not verify the server")

#: Reason given when a supplied RequiredServerSid is not counted as the pin (RPC_C_AUTHN_NONE).
SID_IGNORED_REASON = ("the RequiredServerSid is not counted as a pin: the authentication service "
                      "RPC_C_AUTHN_NONE authenticates neither side, so the server is not verified")


def _channel_for(set_auth_info: bool, level: AuthnLevel, service_none: bool = False) -> ChannelAuth:
    if not set_auth_info or level is AuthnLevel.NONE or service_none:
        return ChannelAuth.NONE
    if level in _STRONG:
        return ChannelAuth.STRONG
    if level in _BELOW_INTEGRITY:
        return ChannelAuth.WEAK
    return ChannelAuth.UNKNOWN  # DEFAULT or an unparseable/absent level


def assess_rpc_pin(set_auth_info: bool, level: AuthnLevel, identity_pinned: bool, *,
                   spn_ignored: bool = False, sid_ignored: bool = False,
                   service_none: bool = False) -> PinAssessment:
    """Assess an RPC binding's server-identity pin from its auth-info/QOS slice facts.

    ``set_auth_info`` is whether any ``RpcBindingSetAuthInfo(Ex)`` is on the
    path, ``level`` the requested authentication level, and ``identity_pinned``
    whether the QOS names the expected server (a ``RequiredServerSid`` or a
    concrete SPN) in a way the authentication service verifies.

    ``spn_ignored`` / ``sid_ignored`` say that the QOS does name an SPN / a
    ``RequiredServerSid`` but the authentication service does not verify it, so
    the reasons state that instead of claiming none was named. ``service_none``
    is an ``RPC_C_AUTHN_NONE`` authentication service: the binding is then
    unauthenticated (channel NONE) whatever level was requested. Returns the
    :class:`~.model.PinAssessment` the verdict reads.
    """
    channel = _channel_for(set_auth_info, level, service_none)
    reasons = []
    if spn_ignored:
        reasons.append(SPN_IGNORED_REASON + ("" if sid_ignored else "; QOS names no RequiredServerSid"))
    if sid_ignored:
        reasons.append(SID_IGNORED_REASON)
    if channel is ChannelAuth.NONE:
        if set_auth_info and level is not AuthnLevel.NONE:
            reasons.append("the authentication service is RPC_C_AUTHN_NONE: the binding is unauthenticated")
        else:
            reasons.append("no RpcBindingSetAuthInfo on the path, or explicit RPC_C_AUTHN_LEVEL_NONE")
    elif channel is ChannelAuth.WEAK:
        reasons.append("authentication level is below PKT_INTEGRITY (the runtime may upgrade it)")
    elif channel is ChannelAuth.UNKNOWN:
        reasons.append("authentication level is the runtime default or unresolved")
    if identity_pinned:
        reasons.append("QOS names the expected server identity (RequiredServerSid or SPN)")
    elif not (spn_ignored or sid_ignored):
        reasons.append("QOS does not name the expected server identity (no RequiredServerSid or SPN)")
    return PinAssessment(channel=channel, level=level, identity_pinned=identity_pinned,
                         set_auth_info=set_auth_info, reasons=tuple(reasons))
