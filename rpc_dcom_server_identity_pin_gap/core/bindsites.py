"""Classify a client call site as an RPC binding, a DCOM unmarshal, or neither.

The research workflow supplies, per call site, the name of the callee the client
reaches (``bn_sinks`` / the symbol at the call): the RPC runtime binder that
turns a string binding into a usable handle (``RpcBindingFromStringBinding``,
``RpcStringBindingCompose`` and friends), or the COM/DCOM unmarshal that
materializes an interface pointer from a wire OBJREF or a moniker
(``CoUnmarshalInterface``, ``CoGetInstanceFromIStorage``, ``CoGetObject`` and
friends). Only these sites can carry a server-identity pin gap; an ordinary
in-process ``CoCreateInstance`` or any other callee is not a wire trust
boundary and is classified :attr:`~.model.BindKind.OTHER`.

This module only names the family of the callee. The pin assessment lives in
:mod:`.qos` and the verdict in :mod:`.dominance`.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

from .coerce import fold_text
from .model import BindKind

__all__ = ["BIND_KINDS", "classify_callee", "is_binding_site"]

#: Canonical callee base names (no module prefix, no trailing A/W/Ex/digits) to their family.
BIND_KINDS: Mapping[str, BindKind] = MappingProxyType({
    # RPC client binding: turns a string binding or an endpoint into a usable handle.
    "rpcbindingfromstringbinding": BindKind.RPC_BINDING,
    "rpcstringbindingcompose": BindKind.RPC_BINDING,
    "rpcbindingcreate": BindKind.RPC_BINDING,
    "rpcbindingfromstringbindingex": BindKind.RPC_BINDING,
    # DCOM / COM unmarshal: materializes an interface pointer from wire data or a moniker.
    "counmarshalinterface": BindKind.DCOM_UNMARSHAL,
    "cogetinstancefromistorage": BindKind.DCOM_UNMARSHAL,
    "cogetinstancefromfile": BindKind.DCOM_UNMARSHAL,
    "cogetobject": BindKind.DCOM_UNMARSHAL,
    "cogetinterfaceandreleasestream": BindKind.DCOM_UNMARSHAL,
    # CoMarshalInterThreadInterfaceInStream is deliberately absent: it marshals a local
    # interface into a stream (the marshal side), so it is OTHER, not a wire trust boundary.
})

#: Suffixes dropped when folding a callee to its lookup key, longest first.
_SUFFIXES = ("exa", "exw", "ex", "a", "w")


def _base_name(name: object) -> str:
    """Fold a callee spelling to its lookup key: drop namespace, module, trailing A/W/Ex.

    Total: an oversized integer or string folds to ``""`` (hence an ``OTHER``
    site), so this never raises on hostile input.
    """
    text = fold_text(name).strip()
    for separator in ("!", "::", "."):
        if separator in text:
            text = text.rsplit(separator, 1)[-1]
    text = text.strip().lstrip("_").lower()
    return text


def _candidates(base: str) -> "list[str]":
    """The lookup keys to try for a folded base name, most specific first."""
    seen = [base] if base else []
    for suffix in _SUFFIXES:
        if base.endswith(suffix) and len(base) > len(suffix):
            trimmed = base[: -len(suffix)]
            if trimmed and trimmed not in seen:
                seen.append(trimmed)
    return seen


def classify_callee(name: object) -> BindKind:
    """The binding family of a call-site callee.

    An unrecognized callee (or an unrenderable one) is
    :attr:`~.model.BindKind.OTHER`. Total: never raises on hostile input.
    """
    base = _base_name(name)
    for candidate in _candidates(base):
        found = BIND_KINDS.get(candidate)
        if found is not None:
            return found
    return BindKind.OTHER


def is_binding_site(kind: BindKind) -> bool:
    """Whether this family is a client binding/unmarshal site a pin gap can live in."""
    return kind in (BindKind.RPC_BINDING, BindKind.DCOM_UNMARSHAL)
