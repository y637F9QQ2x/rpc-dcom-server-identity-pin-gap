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
