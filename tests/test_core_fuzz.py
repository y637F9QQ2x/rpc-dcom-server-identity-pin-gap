"""Seeded fuzzing: the public surface returns a JSON-serializable dict or raises ParseError, never anything else.

The analyzer takes structured data, not bytes, so the fuzzer builds arbitrary
JSON-compatible values (and mutates a valid seed) and feeds them in. The only
tolerated failure is the plugin's own ParseError (LimitError is a subclass); any
other exception, a hang, or an unbounded result is a defect.
"""

from __future__ import annotations

import json
import random

from rpc_dcom_server_identity_pin_gap.core.bindsites import classify_callee
from rpc_dcom_server_identity_pin_gap.core.errors import ParseError
from rpc_dcom_server_identity_pin_gap.core.model import Limits
from rpc_dcom_server_identity_pin_gap.core.qos import assess_rpc_pin, parse_authn_level
from rpc_dcom_server_identity_pin_gap.core.report import audit_server_pinning

MUTATIONS = 2500
_SMALL = Limits(max_sites=64, max_name_len=256)
#: A name-length limit raised past CPython's int-to-str cap (4300), so an oversize integer
#: whose digit count lands between the cap and the limit exercises the str()-cap guard.
_WIDE = Limits(max_sites=64, max_name_len=6000)

_ATOMS = [
    None, True, False, 0, 1, -1, 5, 6, 0x7fffffff, 3.5, "", "RpcBindingFromStringBinding",
    "CoUnmarshalInterface", "CoCreateInstance", "pkt_privacy", "RPC_C_AUTHN_LEVEL_NONE", "default", "6",
    "true", "false", "0x1200", "host/dc01", "NtCreateFile", "\n", "a|b", "A" * 300,
    # Oversized scalars that bypass json's literal guard on the orchestrator dict.
    10 ** 5000, -(10 ** 5000), "0x" + "f" * 5000, "A" * 20000,
]
_KEYS = ["module", "binary", "name", "sites", "callee", "site", "function", "set_auth_info", "authn_level",
         "authn_service", "security_qos", "required_server_sid", "server_princ_name", "attacker_reachable",
         "exporter_pinned", "privileged_sink", "reaches_privileged", "pin_dominates_sink", "junk", "0"]


def _value(rng: random.Random, depth: int):
    if depth <= 0 or rng.random() < 0.45:
        return rng.choice(_ATOMS)
    if rng.random() < 0.5:
        return [_value(rng, depth - 1) for _ in range(rng.randint(0, 4))]
    return {rng.choice(_KEYS): _value(rng, depth - 1) for _ in range(rng.randint(0, 4))}


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 6)):
        if not chars:
            break
        index = rng.randrange(len(chars))
        action = rng.random()
        if action < 0.4:
            chars[index] = rng.choice('{}[]":,0917abctrunefls \\')
        elif action < 0.7:
            chars.insert(index, rng.choice('{}[]":,0917abct '))
        else:
            chars.pop(index)
    return "".join(chars)


SEED = {
    "module": "appxdeploymentclient.dll",
    "sites": [
        {"site": "0x1200", "callee": "RpcBindingFromStringBinding", "function": "DeployPackage",
         "set_auth_info": False, "authn_level": "RPC_C_AUTHN_LEVEL_NONE",
         "privileged_sink": "NdrClientCall", "reaches_privileged": True},
        {"site": "0x1400", "callee": "CoUnmarshalInterface", "attacker_reachable": True,
         "exporter_pinned": False, "reaches_privileged": True},
    ],
}


def _check_result(result) -> None:
    assert isinstance(result, dict)
    text = json.dumps(result)  # must round-trip
    assert isinstance(json.loads(text), dict)
    assert len(result["rows"]) <= _SMALL.max_sites


def test_fuzz_random_values_only_raise_parse_error():
    rng = random.Random(0x5119A)
    for _ in range(MUTATIONS):
        candidate = _value(rng, depth=4)
        try:
            result = audit_server_pinning(candidate, limits=_SMALL)
        except ParseError:
            continue
        _check_result(result)


def test_fuzz_with_name_len_above_the_int_cap_only_raises_parse_error():
    # The same values under a name-length limit wider than CPython's int-to-str cap: an oversize
    # integer must still raise only ParseError (never a bare ValueError from str()).
    rng = random.Random(0x5119B)
    for _ in range(MUTATIONS):
        candidate = _value(rng, depth=4)
        try:
            result = audit_server_pinning(candidate, limits=_WIDE)
        except ParseError:
            continue
        assert isinstance(result, dict)
        assert len(result["rows"]) <= _WIDE.max_sites


def test_fuzz_mutated_seed_json():
    rng = random.Random(0x6AD9E7)
    seed_text = json.dumps(SEED)
    checked = 0
    for _ in range(MUTATIONS):
        try:
            data = json.loads(_mutate(rng, seed_text))
        except ValueError:
            continue
        try:
            result = audit_server_pinning(data, limits=_SMALL)
        except ParseError:
            continue
        _check_result(result)
        checked += 1
    assert checked > 0


def test_fuzz_total_folders_never_raise():
    rng = random.Random(0x5111)
    for _ in range(MUTATIONS):
        atom = rng.choice(_ATOMS)
        # classify_callee and parse_authn_level are total: they never raise.
        classify_callee(atom)
        level = parse_authn_level(atom)
        # assess_rpc_pin takes typed arguments and must not raise on any of them.
        assess_rpc_pin(bool(rng.getrandbits(1)), level, bool(rng.getrandbits(1)))


def test_deeply_nested_site_values_are_bounded():
    nested = {"sites": [{"callee": {"a": 1}, "site": [1, 2, 3], "authn_level": {"k": "v"},
                         "server_princ_name": ["x"], "attacker_reachable": {"deep": True}}]}
    result = audit_server_pinning(nested, limits=_SMALL)
    assert isinstance(result, dict) and len(result["rows"]) == 1


_DECOR = ["", "__imp_", "__imp__", "imp_", "j_", "_", "RPCRT4!", "ole32.dll!", "@", "@8", "@12", "x"]
_SERVICE_ATOMS = [None, True, 0, 10, 9, 16, -1, 0xFFFFFFFF, 10 ** 5000, "RPC_C_AUTHN_WINNT", "0xa", "0x",
                  "winnt", "ntlm", "none", "", "1" * 5000, "A" * 20000, ["x"], {"k": 10}, 2.5,
                  "default", "RPC_C_AUTHN_DEFAULT", "rpc-c-authn-winnt", "ntlmssp", "-10", 10.0,
                  float("nan"), float("inf"), "10 (RPC_C_AUTHN_WINNT)", "0xffffffff"]


def test_fuzz_decorated_callees_and_service_folders_never_raise():
    from rpc_dcom_server_identity_pin_gap.core.qos import spn_verified_by_service

    rng = random.Random(0x5112)
    for _ in range(MUTATIONS):
        base = rng.choice(["RpcBindingFromStringBindingW", "CoUnmarshalInterface", "CoCreateInstance", ""])
        name = "".join(rng.choice(_DECOR) for _ in range(rng.randint(0, 3))) + base
        name += "".join(rng.choice(_DECOR) for _ in range(rng.randint(0, 2)))
        name = _mutate(rng, name) if name and rng.random() < 0.5 else name
        classify_callee(name)
        service = rng.choice(_SERVICE_ATOMS)
        if isinstance(service, str) and service and rng.random() < 0.5:
            service = _mutate(rng, service)
        assert isinstance(spn_verified_by_service(service), bool)
        site = {"callee": name if len(name) <= _SMALL.max_name_len else "x", "authn_service": service,
                "server_princ_name": rng.choice(["", "host/a", None]), "set_auth_info": True,
                "authn_level": "pkt_privacy", "reaches_privileged": rng.choice([True, None])}
        try:
            _check_result(audit_server_pinning({"sites": [site]}, limits=_SMALL))
        except ParseError:
            pass
