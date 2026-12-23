"""Immutable data model shared by the analysis stages.

Every value here is frozen and holds only plain data (strings, integers,
enumeration members, tuples and tri-state ``Optional[bool]`` flags), so a row
can be compared, hashed and turned into JSON without surprises, and nothing in
the core keeps mutable state.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Optional, Tuple

__all__ = [
    "DEFAULT_LIMITS",
    "AuthnLevel",
    "BindKind",
    "ChannelAuth",
    "GAP_VERDICTS",
    "Limits",
    "PinAssessment",
    "Report",
    "SiteRow",
    "Verdict",
]


class BindKind(enum.Enum):
    """What the call site is: an RPC client binding, a DCOM unmarshal, or neither."""

    RPC_BINDING = "rpc-binding"
    DCOM_UNMARSHAL = "dcom-unmarshal"
    OTHER = "other"


class AuthnLevel(enum.Enum):
    """The requested RPC authentication level (RPC_C_AUTHN_LEVEL_* order).

    The numeric values match the Windows SDK constants so a caller may supply
    the integer directly. :attr:`UNKNOWN` (-1) marks a level that was absent or
    could not be parsed; :attr:`DEFAULT` (0) is the runtime-chosen default and
    is not itself a gap (the default authentication service is Kerberos/NTLM).
    """

    UNKNOWN = -1
    DEFAULT = 0
    NONE = 1
    CONNECT = 2
    CALL = 3
    PKT = 4
    PKT_INTEGRITY = 5
    PKT_PRIVACY = 6


class ChannelAuth(enum.Enum):
    """How well the client authenticates the channel it binds, as a pin precondition.

    ``NONE`` means no ``RpcBindingSetAuthInfo`` at all or an explicit
    ``RPC_C_AUTHN_LEVEL_NONE``; ``WEAK`` is a level below ``PKT_INTEGRITY``;
    ``STRONG`` is ``PKT_INTEGRITY`` or ``PKT_PRIVACY``; ``UNKNOWN`` is the
    runtime-chosen default or an unparseable level (the runtime may upgrade it,
    so the requested value alone is not conclusive).
    """

    NONE = "none"
    WEAK = "weak"
    UNKNOWN = "unknown"
    STRONG = "strong"


class Verdict(enum.Enum):
    """The per-call-site server-identity pin verdict, most to least severe."""

    PIN_GAP = "pin-gap"
    LIKELY_PIN_GAP = "likely-pin-gap"
    WEAK_PIN = "weak-pin"
    UNRESOLVED = "unresolved"
    PINNED = "pinned"
    NO_SINK = "no-sink"
    NOT_APPLICABLE = "not-applicable"


#: Verdicts worth a human look: a present or probable server-identity pin gap.
GAP_VERDICTS: Tuple[Verdict, ...] = (Verdict.PIN_GAP, Verdict.LIKELY_PIN_GAP, Verdict.WEAK_PIN)


@dataclass(frozen=True)
class Limits:
    """Hard caps that keep the analysis bounded on hostile or oversized input."""

    max_sites: int = 65536
    max_name_len: int = 4096


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class PinAssessment:
    """The server-identity pin assessment of one binding, from its auth-info/QOS slice."""

    channel: ChannelAuth
    level: AuthnLevel
    identity_pinned: bool
    set_auth_info: bool
    reasons: Tuple[str, ...] = ()


@dataclass(frozen=True)
class SiteRow:
    """The pin-gap row computed for one binding or unmarshal call site."""

    site_id: str
    callee: str
    bind_kind: BindKind
    verdict: Verdict
    score: int
    function: str = ""
    level: AuthnLevel = AuthnLevel.UNKNOWN
    channel: ChannelAuth = ChannelAuth.UNKNOWN
    identity_pinned: bool = False
    set_auth_info: bool = False
    attacker_reachable: Optional[bool] = None
    exporter_pinned: bool = False
    privileged_sink: str = ""
    reaches_privileged: Optional[bool] = None
    pin_dominates_sink: Optional[bool] = None
    reasons: Tuple[str, ...] = ()
    #: Why a supplied server identity (SPN or SID) was not counted as the pin, or "" (RPC rows only).
    identity_note: str = ""

    @property
    def is_gap(self) -> bool:
        """Whether this call site is a server-identity pin gap worth a human look."""
        return self.verdict in GAP_VERDICTS


@dataclass(frozen=True)
class Report:
    """The full analysis of one client module."""

    module: str = ""
    rows: Tuple[SiteRow, ...] = ()
    warnings: Tuple[str, ...] = ()
    truncated: bool = False
    sites_seen: int = 0

    @property
    def gaps(self) -> Tuple[SiteRow, ...]:
        return tuple(row for row in self.rows if row.is_gap)
