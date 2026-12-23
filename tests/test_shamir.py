"""Tests for Shamir Secret Sharing."""

import itertools
import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from encode import WORD_BYTES, decode_share
from field import PRIME, eval_poly, lagrange_at_zero, mod_inv
from shamir import combine_shares, split_secret


def test_field_inverse_and_horner_eval():
    for _ in range(25):
        a = secrets.randbelow(PRIME - 1) + 1
        assert (a * mod_inv(a, PRIME)) % PRIME == 1

    # f(x) = 7 + 3x + 5x^2 mod 97 at x = 4 -> 7 + 12 + 80 = 99 == 2 mod 97
    assert eval_poly([7, 3, 5], 4, p=97) == 2
    pts = [(1, eval_poly([7, 3, 5], 1, 97)), (2, eval_poly([7, 3, 5], 2, 97)), (4, 2)]
    assert lagrange_at_zero(pts, p=97) == 7

    with pytest.raises(ValueError, match="x = 0"):
        lagrange_at_zero([(0, 5), (1, 8)], p=97)


def test_all_k_subsets_long_empty_and_leading_zero_secrets():
    for secret in (b"", b"\x00" * 32, b"\x00hello\x00", secrets.token_bytes(200)):
        shares = split_secret(secret, k=3, n=5)
        for subset in itertools.combinations(shares, 3):
            assert combine_shares(list(subset)) == secret

        with pytest.raises(ValueError, match="Need at least 3"):
            combine_shares(shares[:2])


def test_k_minus_1_raw_interpolation_does_not_reveal_secret():
    secret = b"top-secret-nuclear-codes"
    shares = split_secret(secret, k=3, n=4)
    pts = []
    for s in shares[:2]:
        _, idx, data = decode_share(s)
        pts.append((idx, int.from_bytes(data[:WORD_BYTES], "big")))
    wrong_val = lagrange_at_zero(pts, PRIME)
    expected_chunk0 = int.from_bytes(
        b"\x01" + __import__("hashlib").sha256(secret).digest()[:16] + secret, "big"
    )
    assert wrong_val != expected_chunk0


def test_duplicate_wrong_set_and_mistyped_shares_rejected():
    shares_a = split_secret(b"secret-alpha", k=2, n=3)
    shares_b = split_secret(b"secret-bravo", k=2, n=3)

    # Duplicate share rejected cleanly
    with pytest.raises(ValueError, match="Duplicate share index"):
        combine_shares([shares_a[0], shares_a[0]])

    # Mixing shares from two different splits fails reconstruction/authenticity
    with pytest.raises(ValueError):
        combine_shares([shares_a[0], shares_b[1]])

    # Mistyped character caught by checksum
    bad = shares_a[0][:-1] + ("0" if shares_a[0][-1] != "0" else "1")
    with pytest.raises(ValueError, match="checksum"):
        combine_shares([bad, shares_a[1]])
