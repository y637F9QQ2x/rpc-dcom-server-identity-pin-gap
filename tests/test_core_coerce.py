"""Tests for the bounded scalar coercion helpers."""

from __future__ import annotations

import sys

import pytest

from rpc_dcom_server_identity_pin_gap.core.coerce import bounded_text, fold_text, opt_int
from rpc_dcom_server_identity_pin_gap.core.errors import ParseError

BIG_INT = 10 ** 5000
BIG_HEX = "0x" + "f" * 5000


def test_bounded_text_basic():
    assert bounded_text("hello", 64) == "hello"
    assert bounded_text(5, 64) == "5"
    assert bounded_text(None, 64) == ""


def test_bounded_text_folds_bool_and_containers():
    assert bounded_text(True, 64) == ""
    assert bounded_text([1, 2], 64) == ""
    assert bounded_text({"a": 1}, 64) == ""
    assert bounded_text(b"bytes", 64) == ""


def test_bounded_text_rejects_oversize_string():
    with pytest.raises(ParseError):
        bounded_text("A" * 65, 64)


def test_bounded_text_rejects_huge_int():
    with pytest.raises(ParseError):
        bounded_text(BIG_INT, 64)


def test_fold_text_never_raises():
    assert fold_text("x") == "x"
    assert fold_text(None) == ""
    assert fold_text(True) == ""
    assert fold_text([1]) == ""
    assert fold_text(BIG_INT) == ""
    assert fold_text("A" * 10000, max_len=64) == ""


def test_opt_int_decimal_and_hex():
    assert opt_int(7) == 7
    assert opt_int("7") == 7
    assert opt_int("0x10") == 16
    assert opt_int("nope") is None
    assert opt_int(None) is None
    assert opt_int(True) is None
    assert opt_int([1]) is None


def test_opt_int_rejects_huge():
    with pytest.raises(ParseError):
        opt_int(BIG_INT, 64)
    with pytest.raises(ParseError):
        opt_int(BIG_HEX, 64)


def test_rejects_int_above_interpreter_cap_even_when_max_len_is_higher():
    # Regression: with max_len raised past CPython's int-to-str cap, an integer whose digit
    # count sits between the cap and max_len must still be refused with ParseError, never let
    # through to a str() that would raise a bare ValueError.
    cap = sys.get_int_max_str_digits()  # 4300 by default
    value = 10 ** (cap + 100)  # more digits than the cap, fewer than max_len below
    big_len = cap + 500
    with pytest.raises(ParseError):
        bounded_text(value, big_len)
    assert fold_text(value, max_len=big_len) == ""
    with pytest.raises(ParseError):
        opt_int(value, big_len)


def test_respects_a_lowered_interpreter_cap():
    # Regression: if the host lowers the int-to-str cap below the default max_name_len, the
    # guard must track it so the shipped default path still raises ParseError, not ValueError.
    original = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(640)  # 640 is the minimum CPython permits
        value = 10 ** 700  # 701 digits: above the lowered cap, below max_len
        with pytest.raises(ParseError):
            bounded_text(value, 4096)
        assert fold_text(value, max_len=4096) == ""
        with pytest.raises(ParseError):
            opt_int(value, 4096)
    finally:
        sys.set_int_max_str_digits(original)
