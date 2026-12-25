"""Tests for Shamir Secret Sharing."""

import hashlib
import io
import itertools
import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cli
from encode import WORD_BYTES, decode_share, encode_share
from field import PRIME, eval_poly, lagrange_at_zero, mod_inv
from shamir import combine_shares, split_secret


def test_field_inverse_horner_and_edge_errors():
    for _ in range(25):
        a = secrets.randbelow(PRIME - 1) + 1
        assert (a * mod_inv(a, PRIME)) % PRIME == 1

    with pytest.raises(ValueError, match="no multiplicative inverse"):
        mod_inv(0, PRIME)
    with pytest.raises(ValueError, match="no multiplicative inverse"):
        mod_inv(PRIME, PRIME)

    with pytest.raises(ValueError, match="must not be empty"):
        eval_poly([], 1, PRIME)

    # f(x) = 7 + 3x + 5x^2 mod 97 at x = 4 -> 7 + 12 + 80 = 99 == 2 mod 97
    assert eval_poly([7, 3, 5], 4, p=97) == 2
    pts = [(1, eval_poly([7, 3, 5], 1, 97)), (2, eval_poly([7, 3, 5], 2, 97)), (4, 2)]
    assert lagrange_at_zero(pts, p=97) == 7

    with pytest.raises(ValueError, match="x = 0"):
        lagrange_at_zero([(0, 5), (1, 8)], p=97)


def test_all_k_subsets_and_more_than_k_valid_and_corrupted_extra_shares():
    for secret in (b"", b"\x00" * 32, b"\x00hello\x00", secrets.token_bytes(200)):
        shares = split_secret(secret, k=3, n=5)
        for subset in itertools.combinations(shares, 3):
            assert combine_shares(list(subset)) == secret
        # All > k valid shares also reconstruct cleanly
        assert combine_shares(shares) == secret
        assert combine_shares(shares[:4]) == secret

        with pytest.raises(ValueError, match="Need at least 3"):
            combine_shares(shares[:2])

    # Extra share beyond k with corrupted value (valid checksum, wrong polynomial point) MUST fail
    shares = split_secret(b"consistency-check-secret", k=3, n=5)
    k_val, idx4, data4 = decode_share(shares[3])
    tampered_data = bytearray(data4)
    tampered_data[-1] ^= 0x01
    forged_extra = encode_share(k_val, idx4, bytes(tampered_data))
    with pytest.raises(ValueError, match="Inconsistent share"):
        combine_shares([shares[0], shares[1], shares[2], forged_extra])

    # Extra share beyond k with y >= PRIME MUST fail
    out_of_range_word = PRIME.to_bytes(WORD_BYTES, "big")
    bad_range_extra = encode_share(k_val, idx4, out_of_range_word)
    with pytest.raises(ValueError, match="out of range"):
        combine_shares([shares[0], shares[1], shares[2], bad_range_extra])

    # Primary share with y >= PRIME MUST fail
    bad_range_primary = encode_share(k_val, 1, out_of_range_word)
    with pytest.raises(ValueError, match="out of range"):
        combine_shares([bad_range_primary, shares[1], shares[2]])


def test_k_minus_1_raw_interpolation_does_not_reveal_secret():
    secret = b"top-secret-nuclear-codes"
    shares = split_secret(secret, k=3, n=4)
    pts = []
    for s in shares[:2]:
        _, idx, data = decode_share(s)
        pts.append((idx, int.from_bytes(data[:WORD_BYTES], "big")))
    wrong_val = lagrange_at_zero(pts, PRIME)
    expected_chunk0 = int.from_bytes(
        b"\x01" + hashlib.sha256(secret).digest()[:16] + secret, "big"
    )
    assert wrong_val != expected_chunk0


def test_encode_decode_validation_and_duplicate_wrong_set_rejected():
    shares_a = split_secret(b"secret-alpha", k=2, n=3)
    shares_b = split_secret(b"secret-bravo", k=2, n=3)

    with pytest.raises(ValueError, match="Threshold K"):
        encode_share(1, 1, b"\x00" * WORD_BYTES)
    with pytest.raises(ValueError, match="Share index"):
        encode_share(2, 0, b"\x00" * WORD_BYTES)
    with pytest.raises(ValueError, match="multiple of 66"):
        encode_share(2, 1, b"short")

    # Strict Base64URL character and length % 4 == 0 enforcement (even with matching checksum)
    bad_b64_body = "v1:2:1:abc+def="
    bad_b64_csum = hashlib.sha256(bad_b64_body.encode("ascii")).hexdigest()[:8]
    with pytest.raises(ValueError, match="Invalid Base64URL"):
        decode_share(f"{bad_b64_body}:{bad_b64_csum}")

    bad_len_body = "v1:2:1:ABC"
    bad_len_csum = hashlib.sha256(bad_len_body.encode("ascii")).hexdigest()[:8]
    with pytest.raises(ValueError, match="Invalid Base64URL"):
        decode_share(f"{bad_len_body}:{bad_len_csum}")

    # Duplicate share rejected cleanly
    with pytest.raises(ValueError, match="Duplicate share index"):
        combine_shares([shares_a[0], shares_a[0]])

    # Mixing shares from two different splits fails
    with pytest.raises(ValueError):
        combine_shares([shares_a[0], shares_b[1]])

    # Mistyped character caught by checksum
    bad = shares_a[0][:-1] + ("0" if shares_a[0][-1] != "0" else "1")
    with pytest.raises(ValueError, match="checksum"):
        combine_shares([bad, shares_a[1]])


def test_cli_split_and_combine_via_stdin_and_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    secret = b"cli-binary-\x00-secret"

    # Split from stdin
    out_buf = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(secret)))
    monkeypatch.setattr(sys, "stdout", out_buf)
    assert cli.main(["split", "-k", "2", "-n", "3"]) == 0
    shares = [line.strip() for line in out_buf.getvalue().splitlines() if line.strip()]
    assert len(shares) == 3

    # Combine via --stdin
    raw_out = io.BytesIO()
    class _FakeStdout:
        def __init__(self, buf: io.BytesIO) -> None:
            self.buffer = buf

    monkeypatch.setattr(sys, "stdin", io.StringIO("\n".join(shares[:2]) + "\n"))
    monkeypatch.setattr(sys, "stdout", _FakeStdout(raw_out))
    assert cli.main(["combine", "--stdin"]) == 0
    assert raw_out.getvalue() == secret

    # Combine via --file
    share_file = tmp_path / "shares.txt"
    share_file.write_text("\n".join(shares[1:]) + "\n", encoding="utf-8")
    raw_out2 = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", _FakeStdout(raw_out2))
    assert cli.main(["combine", "--file", str(share_file)]) == 0
    assert raw_out2.getvalue() == secret

    # Combine error returns exit code 1
    monkeypatch.setattr(sys, "stdin", io.StringIO(shares[0] + "\n"))
    assert cli.main(["combine", "--stdin"]) == 1
