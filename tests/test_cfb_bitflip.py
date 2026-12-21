import pytest

from modecrypt.attacks.cfb.oracle import (
    MAC_LEN,
    AuthenticatedCFBTokenOracle,
    CFBTokenOracle,
)
from modecrypt.attacks.cfb.attack import flip_byte, forge_admin
from modecrypt.attacks.cfb.analyze import analyze_bit_flip, classify


def test_round_trip():
    o = CFBTokenOracle()
    blob = o.make_token("guest")
    assert o.fields(blob)["user"] == "guest"
    assert o.is_admin(blob) is False


def test_forge_admin_escalates():
    o = CFBTokenOracle()
    forged = forge_admin(o.make_token("guest"))
    assert o.is_admin(forged) is True


def test_forge_leaves_username_intact():
    o = CFBTokenOracle()
    forged = forge_admin(o.make_token("guest"))
    assert o.fields(forged)["user"] == "guest"


def test_flip_byte_formula():
    assert flip_byte(bytes([0x30]), 0, ord("0"), ord("1")) == bytes([0x31])


def test_oracle_sanitizes_injection():
    o = CFBTokenOracle()
    blob = o.make_token("x&admin=1")
    assert o.is_admin(blob) is False


def test_malleability_targeted_and_collateral():
    pt = b"A" * 16 + b"B" * 16 + b"C" * 16
    r = analyze_bit_flip(pt, flip_index=2)
    assert r["targeted_change"] is True
    assert r["next_block_corrupted_bytes"] > 0
    assert classify(r).startswith("CFB malleability observed")


def test_flip_in_last_block_has_no_collateral():
    pt = b"A" * 16 + b"hello"
    r = analyze_bit_flip(pt, flip_index=16)
    assert r["targeted_change"] is True
    assert r["next_block_exists"] is False
    assert r["next_block_corrupted_bytes"] == 0


def test_analyze_rejects_bad_index():
    with pytest.raises(ValueError):
        analyze_bit_flip(b"short", flip_index=999)


def test_authenticated_round_trip_ok():
    o = AuthenticatedCFBTokenOracle()
    blob = o.make_token("guest")
    assert o.is_admin(blob) is False


def test_authenticated_oracle_rejects_tampering():
    o = AuthenticatedCFBTokenOracle()
    blob = o.make_token("guest")
    body_end = len(blob) - MAC_LEN
    tampered = bytearray(blob)
    tampered[body_end - 1] ^= ord("0") ^ ord("1")
    with pytest.raises(ValueError):
        o.is_admin(bytes(tampered))
