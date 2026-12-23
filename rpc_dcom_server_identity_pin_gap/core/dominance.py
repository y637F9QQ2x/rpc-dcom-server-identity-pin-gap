"""Compose binding family, pin assessment and guard dominance into a pin-gap verdict.

This is the higher-order analysis the plugin adds over the generic dataflow
primitives an exporter already computes. For every call site it correlates
three facts the caller supplies, and emits one named server-identity pin-gap row
(:class:`~.model.SiteRow`):

* the binding family (:mod:`.bindsites`): an RPC client binding, a DCOM
  unmarshal, or neither;
* the server-identity pin (:mod:`.qos`): whether, before the privileged call,
  the client sets an authentication level at ``PKT_INTEGRITY`` or higher and
  names the expected server (a ``RequiredServerSid`` or SPN), or, for DCOM, pins
  the exporter/launch identity rather than trusting a wire OBJREF; and
* guard dominance and reach: whether the pin, if present, dominates the
  privileged call or returned-handle use, and whether the (unpinned) path
  reaches a privileged sink at all.

The composition, and the client-side server-identity-pin-gap verdict it
produces, is the research artifact; the three inputs are facts the caller
supplies. The analysis is detection only: it names a missing check and emits no
exploit, coercion request or connection.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Callable, List, Mapping, Optional, Sequence, Tuple

from .bindsites import classify_callee
from .coerce import bounded_text, fold_text
from .errors import ParseError
from .model import (
    DEFAULT_LIMITS,
    AuthnLevel,
    BindKind,
    ChannelAuth,
    Limits,
    Report,
    SiteRow,
    Verdict,
)
from .qos import (
    AUTHN_NONE,
    SID_IGNORED_REASON,
    SPN_IGNORED_REASON,
    assess_rpc_pin,
    parse_authn_level,
    parse_authn_service,
    spn_verified_by_service,
)

__all__ = ["analyze_module", "classify_site"]

_SCORE = MappingProxyType({
    Verdict.PIN_GAP: 90,
    Verdict.LIKELY_PIN_GAP: 60,
    Verdict.WEAK_PIN: 35,
    Verdict.UNRESOLVED: 15,
    Verdict.PINNED: 5,
    Verdict.NO_SINK: 2,
    Verdict.NOT_APPLICABLE: 0,
})

#: Keys whose presence means the caller supplied an auth-info / QOS slice for the binding.
_AUTH_KEYS = ("set_auth_info", "authn_level", "authn_service", "security_qos",
              "required_server_sid", "server_princ_name", "qos_version")

#: How many sites :func:`analyze_module` classifies between cancel / progress polls.
_POLL_EVERY = 256

_NO_SINK_REASON ="the binding reaches no privileged call or returned-handle use; informational only"

_SPN_DROPPED_REASON = ("the server_princ_name value is too long to read (over 4096 characters) and was "
                       "ignored; it is not counted as a server-identity pin")


def _require_mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ParseError(f"{where} must be an object", where=where)
    return value


def _sequence(value: Any, where: str) -> Sequence[Any]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or isinstance(value, Mapping):
        raise ParseError(f"{where} must be a list", where=where)
    if not isinstance(value, Sequence):
        raise ParseError(f"{where} must be a list", where=where)
    return value


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "y", "on")
    if isinstance(value, (int, float)):
        return bool(value)
    return False


_TRUE_TOKENS = frozenset({"1", "true", "yes", "y", "on"})
_FALSE_TOKENS = frozenset({"0", "false", "no", "n", "off"})


def _tri(item: Mapping[str, Any], key: str) -> Optional[bool]:
    """Read a tri-state flag: ``None`` when unknown, else a plain bool.

    Unknown means the key is absent, its value is ``None`` (JSON ``null``, which
    is also how :func:`~.report.report_to_dict` exports an unknown tri-state), or
    a value that is not a recognizable bool, number or true/false token (such as
    ``"unknown"``, ``""`` or a container). Only a recognized value is a confirmed
    ``True`` or ``False``.
    """
    value = item.get(key)
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        token = value.strip().lower()
        if token in _TRUE_TOKENS:
            return True
        if token in _FALSE_TOKENS:
            return False
    return None


def _set_auth_info(item: Mapping[str, Any], level: AuthnLevel) -> bool:
    """Whether an ``RpcBindingSetAuthInfo(Ex)`` is on the path.

    An explicit value is taken as given. When it is unknown (absent, ``null`` or
    unrecognized) but a recognizable ``authn_level`` was supplied, a SetAuthInfo
    call is inferred: the only source of a requested level is such a call.
    """
    explicit = _tri(item, "set_auth_info")
    if explicit is not None:
        return explicit
    return level is not AuthnLevel.UNKNOWN


def _sid_pinned(value: Any) -> bool:
    """Whether ``required_server_sid`` names a server SID: a true flag or a SID string (``S-1-...``)."""
    if isinstance(value, str) and value.strip().upper().startswith("S-1-"):
        return True
    return _as_bool(value)


def _reach_gate(base: Verdict, reaches: Optional[bool], sink: str, reasons: List[str],
                unconfirmed: bool = False) -> Verdict:
    """Apply the reach / confirmation gate to a base pin verdict.

    A ``PIN_GAP`` that reaches no privileged sink becomes ``NO_SINK``; one whose
    reach is unsupplied (or whose precondition is unconfirmed) becomes
    ``LIKELY_PIN_GAP``; one with a confirmed privileged reach stays ``PIN_GAP``.
    A ``WEAK_PIN`` is likewise downgraded to ``NO_SINK`` when nothing is reached.
    A base that is already ``LIKELY_PIN_GAP`` (a pin is present but its dominance
    over the sink was not supplied) is downgraded to ``NO_SINK`` only when the
    reach is a confirmed ``False``; otherwise it stays ``LIKELY_PIN_GAP``.
    ``PINNED`` is unaffected by reach.
    """
    if base is Verdict.PIN_GAP:
        if reaches is False:
            reasons.append(_NO_SINK_REASON)
            return Verdict.NO_SINK
        if reaches is None or unconfirmed:
            if unconfirmed:
                reasons.append("the attacker-reachability of the unmarshalled source is unconfirmed")
            if reaches is None:
                reasons.append("no forward-reach to a privileged sink was supplied; the gap is unconfirmed")
            return Verdict.LIKELY_PIN_GAP
        reasons.append(f"an unpinned path reaches the privileged sink {sink}" if sink
                       else "an unpinned path reaches a privileged call or returned-handle use")
        return Verdict.PIN_GAP
    if base is Verdict.LIKELY_PIN_GAP:
        if reaches is False:
            reasons.append(_NO_SINK_REASON)
            return Verdict.NO_SINK
        return Verdict.LIKELY_PIN_GAP
    if base is Verdict.WEAK_PIN:
        if reaches is False:
            reasons.append(_NO_SINK_REASON)
            return Verdict.NO_SINK
        return Verdict.WEAK_PIN
    return base


def _verdict_rpc(set_auth_info: bool, level: AuthnLevel, identity_pinned: bool,
                 reaches: Optional[bool], dominates: Optional[bool], sink: str,
                 auth_known: bool, *, spn_ignored: bool = False, sid_ignored: bool = False,
                 service_none: bool = False) -> Tuple[Verdict, Tuple[str, ...]]:
    if not auth_known:
        return Verdict.UNRESOLVED, (
            "no RpcBindingSetAuthInfo / RPC_SECURITY_QOS slice was supplied for this binding; "
            "pin status unresolved",
        )
    assess = assess_rpc_pin(set_auth_info, level, identity_pinned, spn_ignored=spn_ignored,
                            sid_ignored=sid_ignored, service_none=service_none)
    reasons = list(assess.reasons)
    if assess.channel is ChannelAuth.NONE:
        base = Verdict.PIN_GAP
        reasons.append("unauthenticated binding: a rogue server can answer in the real server's place")
    elif not identity_pinned:
        base = Verdict.PIN_GAP
        reasons.append("the client authenticates itself but does not verify the server identity")
    elif assess.channel in (ChannelAuth.WEAK, ChannelAuth.UNKNOWN):
        base = Verdict.WEAK_PIN
        reasons.append("server identity named, but the channel is below PKT_INTEGRITY or unresolved")
    elif dominates is False:
        base = Verdict.PIN_GAP
        reasons.append("the pin is set but does not dominate the privileged call (set after it or off-path)")
    elif dominates is None:
        base = Verdict.LIKELY_PIN_GAP
        reasons.append("a server-identity pin is set at PKT_INTEGRITY or higher, but whether it dominates "
                       "the privileged call was not supplied; the gap is unconfirmed")
    else:
        base = Verdict.PINNED
        reasons.append("SetAuthInfo at PKT_INTEGRITY or higher with a server-identity pin dominates the call")
    verdict = _reach_gate(base, reaches, sink, reasons)
    return verdict, tuple(reasons)


def _verdict_dcom(attacker_reachable: Optional[bool], exporter_pinned: bool,
                  reaches: Optional[bool], dominates: Optional[bool],
                  sink: str) -> Tuple[Verdict, Tuple[str, ...]]:
    if attacker_reachable is False:
        return Verdict.NOT_APPLICABLE, (
            "the unmarshalled object source is not attacker-reachable (in-process or trusted)",
        )
    reasons: List[str] = []
    if not exporter_pinned:
        reasons.append("an OBJREF/moniker is unmarshalled without pinning the exporter/launch identity")
        base = Verdict.PIN_GAP
    elif dominates is False:
        reasons.append("the exporter identity is pinned, but the pin does not dominate the privileged use")
        base = Verdict.PIN_GAP
    elif dominates is None:
        reasons.append("the exporter/launch identity is pinned, but whether it dominates the privileged use "
                       "was not supplied; the gap is unconfirmed")
        base = Verdict.LIKELY_PIN_GAP
    else:
        reasons.append("the exporter/launch identity is pinned before the unmarshalled interface is used")
        base = Verdict.PINNED
    verdict = _reach_gate(base, reaches, sink, reasons, unconfirmed=attacker_reachable is None)
    return verdict, tuple(reasons)


def classify_site(item: Mapping[str, Any], index: int, limits: Limits = DEFAULT_LIMITS) -> SiteRow:
    """Classify one binding/unmarshal call site into a :class:`~.model.SiteRow`.

    ``item`` is one entry of the ``sites`` list: the callee name plus the
    auth-info / QOS slice facts, the DCOM reachability facts, and the reach /
    dominance facts the exporter supplies. Malformed scalar fields
    raise :class:`~.errors.ParseError`; unknown ones are treated as absent.
    """
    where = f"sites[{index}]"
    callee = bounded_text(item.get("callee") or item.get("sink") or item.get("name"), limits.max_name_len, where)
    site_id = bounded_text(item.get("site") or item.get("address") or item.get("label"), limits.max_name_len, where)
    function = bounded_text(item.get("function"), limits.max_name_len, where)
    kind = classify_callee(callee)
    identity_note = ""

    level = parse_authn_level(item.get("authn_level"))
    raw_spn = item.get("server_princ_name")
    spn = fold_text(raw_spn).strip()
    # A non-empty scalar that folds to "" was too long to read: say so on the row rather than
    # dropping it silently (the field stays total, so this never raises).
    spn_dropped = not spn and ((isinstance(raw_spn, str) and bool(raw_spn.strip()))
                               or (isinstance(raw_spn, int) and not isinstance(raw_spn, bool)))
    # Under RPC_C_AUTHN_WINNT (NTLM) or RPC_C_AUTHN_DEFAULT (mapped to NTLM) the SPN is not verified
    # (no mutual authentication), so only a RequiredServerSid counts as the pin there. Under
    # RPC_C_AUTHN_NONE nothing is authenticated: neither an SPN nor a SID pins, and the channel is
    # unauthenticated. The SPN is reported as ignored only when that changes the outcome.
    service = item.get("authn_service")
    service_none = parse_authn_service(service) == AUTHN_NONE
    sid_named = _sid_pinned(item.get("required_server_sid"))
    sid_ignored = sid_named and service_none
    sid_pinned = sid_named and not service_none
    spn_ignored = bool(spn) and not sid_pinned and not spn_verified_by_service(service)
    identity_pinned = sid_pinned or (bool(spn) and not spn_ignored)
    set_auth_info = _set_auth_info(item, level)
    attacker_reachable = _tri(item, "attacker_reachable")
    exporter_pinned = _as_bool(item.get("exporter_pinned"))
    dominates = _tri(item, "pin_dominates_sink")
    sink = bounded_text(item.get("privileged_sink") or item.get("sink_reached"), limits.max_name_len, where)
    reaches = _tri(item, "reaches_privileged")
    if reaches is None and sink:
        reaches = True

    auth_known = kind is BindKind.RPC_BINDING and any(key in item for key in _AUTH_KEYS)
    if kind is BindKind.RPC_BINDING:
        verdict, reasons = _verdict_rpc(set_auth_info, level, identity_pinned, reaches, dominates, sink,
                                        auth_known, spn_ignored=spn_ignored, sid_ignored=sid_ignored,
                                        service_none=service_none)
        if spn_dropped:  # a supplied server_princ_name always makes auth_known true
            reasons = (_SPN_DROPPED_REASON,) + reasons
        notes = [reason for reason in reasons
                 if reason == _SPN_DROPPED_REASON or reason == SID_IGNORED_REASON
                 or reason.startswith(SPN_IGNORED_REASON)]
        identity_note = "; ".join(notes)
    elif kind is BindKind.DCOM_UNMARSHAL:
        verdict, reasons = _verdict_dcom(attacker_reachable, exporter_pinned, reaches, dominates, sink)
    else:
        verdict = Verdict.NOT_APPLICABLE
        reasons = ("the callee is not a recognized client RPC binding or DCOM unmarshal site",)

    # The channel is a definitive unauthenticated verdict (NONE) only when an auth-info / QOS
    # slice was actually supplied; with no slice the channel is UNKNOWN, matching the UNRESOLVED
    # verdict rather than falsely claiming the binding is unauthenticated.
    channel = assess_rpc_pin(set_auth_info, level, identity_pinned, service_none=service_none).channel \
        if auth_known else ChannelAuth.UNKNOWN

    return SiteRow(
        site_id=site_id,
        callee=callee,
        bind_kind=kind,
        verdict=verdict,
        score=_SCORE[verdict],
        function=function,
        level=level,
        channel=channel,
        identity_pinned=identity_pinned,
        set_auth_info=set_auth_info,
        attacker_reachable=attacker_reachable,
        exporter_pinned=exporter_pinned,
        privileged_sink=sink,
        reaches_privileged=reaches,
        pin_dominates_sink=dominates,
        reasons=reasons,
        identity_note=identity_note,
    )


def analyze_module(data: Any, *, limits: Limits = DEFAULT_LIMITS,
                   should_cancel: Optional[Callable[[], bool]] = None,
                   on_progress: Optional[Callable[[int, int], None]] = None) -> Report:
    """Analyze one client module's supplied call sites and return its :class:`~.model.Report`.

    ``data`` is the structured Binary Ninja analysis: a mapping with an optional
    ``module`` name and a ``sites`` list, each site carrying the callee and the
    auth-info/QOS, reachability and dominance facts. Malformed input raises
    :class:`~.errors.ParseError`; an input larger than ``limits`` is truncated
    and the report records it (``truncated`` and a warning naming "at least" how
    many sites there were), never dropped silently.

    ``should_cancel`` (optional) is polled every :data:`_POLL_EVERY` sites; when
    it returns true the analysis stops early and the returned report is marked
    partial (``truncated`` and a "cancelled" warning naming how many sites were
    analyzed), so the caller can discard it. ``on_progress`` (optional) is
    called at the same points with ``(sites done, sites to analyze)``.
    """
    mapping = _require_mapping(data, "input")
    module = bounded_text(mapping.get("module") or mapping.get("binary") or mapping.get("name"),
                          limits.max_name_len, "input")
    raw_sites = _sequence(mapping.get("sites"), "sites")
    total = len(raw_sites)
    truncated = total > limits.max_sites
    processed = raw_sites[: limits.max_sites] if truncated else raw_sites
    warnings: List[str] = []
    if truncated:
        warnings.append(f"input lists at least {total} sites; only the first {limits.max_sites} were analyzed")

    rows: List[SiteRow] = []
    count = len(processed)
    for index, entry in enumerate(processed):
        if index % _POLL_EVERY == 0:
            if should_cancel is not None and should_cancel():
                warnings.append(f"analysis cancelled after {index} of {count} sites; the report is partial")
                return Report(module=module, rows=tuple(rows), warnings=tuple(warnings), truncated=True,
                              sites_seen=total)
            if on_progress is not None:
                on_progress(index, count)
        item = _require_mapping(entry, f"sites[{index}]")
        rows.append(classify_site(item, index, limits))
    if on_progress is not None:
        on_progress(count, count)

    return Report(module=module, rows=tuple(rows), warnings=tuple(warnings), truncated=truncated, sites_seen=total)
