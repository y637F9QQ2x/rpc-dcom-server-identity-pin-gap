"""Tests for the core exception types."""

from __future__ import annotations

import pytest

from rpc_dcom_server_identity_pin_gap.core.errors import LimitError, ParseError, PinGapError


def test_hierarchy():
    assert issubclass(ParseError, PinGapError)
    assert issubclass(LimitError, ParseError)


def test_parse_error_without_where():
    exc = ParseError("bad input")
    assert exc.where is None
    assert str(exc) == "bad input"
    assert exc.message == "bad input"


def test_parse_error_with_where():
    exc = ParseError("bad value", where="sites[2]")
    assert exc.where == "sites[2]"
    assert str(exc) == "bad value (at sites[2])"


def test_limit_error_is_a_parse_error():
    with pytest.raises(ParseError):
        raise LimitError("too many", where="sites")
