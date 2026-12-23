"""Tests for binding/unmarshal call-site classification."""

from __future__ import annotations

import pytest

from rpc_dcom_server_identity_pin_gap.core.bindsites import classify_callee, is_binding_site
from rpc_dcom_server_identity_pin_gap.core.model import BindKind


@pytest.mark.parametrize("name", [
    "RpcBindingFromStringBinding", "RpcBindingFromStringBindingW", "RpcBindingFromStringBindingA",
    "RpcBindingFromStringBindingEx", "RpcStringBindingCompose", "RpcStringBindingComposeW",
    "RpcBindingCreate", "rpcrt4.dll!RpcBindingFromStringBindingW", "RPCRT4::RpcBindingCreate",
])
def test_rpc_binding_callees(name):
    assert classify_callee(name) is BindKind.RPC_BINDING


@pytest.mark.parametrize("name", [
    "CoUnmarshalInterface", "CoGetInstanceFromIStorage", "CoGetInstanceFromFile", "CoGetObject",
    "CoGetInterfaceAndReleaseStream",
    "combase.dll!CoUnmarshalInterface",
])
def test_dcom_unmarshal_callees(name):
    assert classify_callee(name) is BindKind.DCOM_UNMARSHAL


@pytest.mark.parametrize("name", [
    "CoMarshalInterThreadInterfaceInStream", "ole32!CoMarshalInterThreadInterfaceInStream",
])
def test_marshal_side_is_not_an_unmarshal_site(name):
    # The marshal side packs a local in-process interface into a stream; only its partner
    # CoGetInterfaceAndReleaseStream materializes an interface, so this is not a wire trust boundary.
    assert classify_callee(name) is BindKind.OTHER


@pytest.mark.parametrize("name", [
    "CoCreateInstance", "CreateFileW", "malloc", "", None, "RpcServerRegisterIf", "sub_180001000",
])
def test_other_callees(name):
    assert classify_callee(name) is BindKind.OTHER


def test_oversized_input_folds_to_other():
    assert classify_callee(10 ** 5000) is BindKind.OTHER
    assert classify_callee("A" * 20000) is BindKind.OTHER
    assert classify_callee(["list"]) is BindKind.OTHER


def test_is_binding_site():
    assert is_binding_site(BindKind.RPC_BINDING)
    assert is_binding_site(BindKind.DCOM_UNMARSHAL)
    assert not is_binding_site(BindKind.OTHER)


# --- import / thunk / stdcall spellings (Binary Ninja symbol names) --------

@pytest.mark.parametrize("name, kind", [
    ("__imp_RpcBindingFromStringBindingW", BindKind.RPC_BINDING),
    ("j_RpcBindingFromStringBindingW", BindKind.RPC_BINDING),
    ("_RpcBindingFromStringBindingW@8", BindKind.RPC_BINDING),
    ("imp_RpcStringBindingComposeW", BindKind.RPC_BINDING),
    ("__imp__CoUnmarshalInterface@12", BindKind.DCOM_UNMARSHAL),
    ("j___imp_CoGetObject", BindKind.DCOM_UNMARSHAL),
    ("RPCRT4!__imp_RpcBindingCreateW", BindKind.RPC_BINDING),
    ("ole32.dll!_CoGetInstanceFromIStorage@28", BindKind.DCOM_UNMARSHAL),
])
def test_decorated_callee_spellings_are_recognized(name, kind):
    assert classify_callee(name) is kind


@pytest.mark.parametrize("name", [
    "__imp_CoCreateInstance", "j_NtCreateFile", "_CoCreateInstance@20", "imp_", "j_", "@8", "x@",
    "RpcBindingFromStringBindingW@abc", "__imp_", "_@8",
    # More decoration prefixes than the bounded peel loop removes stays unrecognized.
    "j_" * 9 + "RpcBindingFromStringBindingW",
])
def test_decorated_non_binding_or_degenerate_names_are_other(name):
    assert classify_callee(name) is BindKind.OTHER


def test_decoration_peel_is_bounded_but_handles_a_few_layers():
    assert classify_callee("j_" * 7 + "RpcBindingFromStringBindingW") is BindKind.RPC_BINDING


@pytest.mark.parametrize("name, kind", [
    ("__imp_load_RpcBindingFromStringBindingW", BindKind.RPC_BINDING),
    ("__imp_aux_CoUnmarshalInterface", BindKind.DCOM_UNMARSHAL),
    ("RPCRT4!__imp_load_RpcBindingCreateW", BindKind.RPC_BINDING),
    ("RpcBindingFromStringBindingW @8", BindKind.RPC_BINDING),
    ("_CoUnmarshalInterface @12", BindKind.DCOM_UNMARSHAL),
])
def test_delay_load_import_and_spaced_stdcall_spellings_are_recognized(name, kind):
    assert classify_callee(name) is kind


@pytest.mark.parametrize("name", ["__imp_load_", "__imp_aux_", "load_RpcBindingFromStringBindingW",
                                  "__imp_load_CoCreateInstance"])
def test_delay_load_infix_is_only_peeled_after_imp(name):
    assert classify_callee(name) is BindKind.OTHER
