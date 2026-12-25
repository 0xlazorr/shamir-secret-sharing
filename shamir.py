"""Shamir Secret Sharing over GF(2^521 - 1) with chunking, checksums, consistency checks, and zeroization."""

import hashlib
import hmac
import secrets

from encode import WORD_BYTES, decode_share, encode_share
from field import PRIME, eval_poly, lagrange_at_zero, lagrange_interpolate_at

CHUNK_SIZE = 64
AUTH_TAG_LEN = 16


def _zeroize(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def split_secret(secret: bytes, k: int, n: int) -> list[str]:
    if not (2 <= k <= n <= 255):
        raise ValueError("Require 2 <= k <= n <= 255")

    digest = hashlib.sha256(secret).digest()[:AUTH_TAG_LEN]
    payload_buf = bytearray(digest)
    payload_buf.extend(secret)
    raw_shares: list[bytearray] = [bytearray() for _ in range(n)]
    chunk_buf = bytearray()
    try:
        for i in range(0, len(payload_buf), CHUNK_SIZE):
            chunk_buf = bytearray(b"\x01")
            chunk_buf.extend(payload_buf[i : i + CHUNK_SIZE])
            # Prefix with 0x01 so chunk length and leading zero bytes are preserved unambiguously.
            val = int.from_bytes(chunk_buf, "big")
            _zeroize(chunk_buf)
            coeffs = [val] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
            try:
                for idx in range(1, n + 1):
                    y = eval_poly(coeffs, idx, PRIME)
                    raw_shares[idx - 1].extend(y.to_bytes(WORD_BYTES, "big"))
            finally:
                for c_idx in range(len(coeffs)):
                    coeffs[c_idx] = 0
        return [encode_share(k, idx, bytes(data)) for idx, data in enumerate(raw_shares, start=1)]
    finally:
        _zeroize(payload_buf)
        _zeroize(chunk_buf)
        for rs in raw_shares:
            _zeroize(rs)


def combine_shares(shares: list[str]) -> bytes:
    if not shares:
        raise ValueError("No shares provided")

    parsed: list[tuple[int, bytearray]] = []
    seen_indices: set[int] = set()
    k_req: int | None = None
    expected_len: int | None = None
    out = bytearray()

    try:
        for s in shares:
            k_val, idx, data = decode_share(s)
            if k_req is None:
                k_req = k_val
                expected_len = len(data)
            else:
                if k_val != k_req:
                    raise ValueError("Mismatched threshold K across shares")
                if len(data) != expected_len:
                    raise ValueError("Mismatched share payload lengths")
            if idx in seen_indices:
                raise ValueError(f"Duplicate share index: {idx}")
            seen_indices.add(idx)
            parsed.append((idx, bytearray(data)))

        assert k_req is not None and expected_len is not None
        if len(parsed) < k_req:
            raise ValueError(f"Need at least {k_req} distinct shares, got {len(parsed)}")

        num_chunks = expected_len // WORD_BYTES
        active_shares = parsed[:k_req]
        extra_shares = parsed[k_req:]

        for c in range(num_chunks):
            start = c * WORD_BYTES
            end = start + WORD_BYTES
            pts: list[tuple[int, int]] = []
            for idx, data in active_shares:
                y = int.from_bytes(data[start:end], "big")
                if y >= PRIME:
                    raise ValueError("Share field element out of range")
                pts.append((idx, y))

            # Validate ALL extra shares: field bounds AND membership on the degree-(k-1) polynomial.
            for idx_extra, data_extra in extra_shares:
                y_extra = int.from_bytes(data_extra[start:end], "big")
                if y_extra >= PRIME:
                    raise ValueError("Share field element out of range")
                expected_y = lagrange_interpolate_at(pts, idx_extra, PRIME)
                if y_extra != expected_y:
                    raise ValueError(f"Inconsistent share detected at index {idx_extra}")

            val = lagrange_at_zero(pts, PRIME)
            byte_len = (val.bit_length() + 7) // 8
            raw = bytearray(val.to_bytes(byte_len, "big")) if byte_len > 0 else bytearray()
            try:
                if not raw or raw[0] != 1 or len(raw) - 1 > CHUNK_SIZE:
                    raise ValueError("Reconstruction failed (wrong or insufficient shares)")
                if c < num_chunks - 1 and len(raw) - 1 != CHUNK_SIZE:
                    raise ValueError("Reconstruction failed (chunk boundary mismatch)")
                out.extend(raw[1:])
            finally:
                _zeroize(raw)

        if len(out) < AUTH_TAG_LEN:
            raise ValueError("Reconstructed payload shorter than authenticity tag")

        digest = bytes(out[:AUTH_TAG_LEN])
        secret = bytes(out[AUTH_TAG_LEN:])
        expected_digest = hashlib.sha256(secret).digest()[:AUTH_TAG_LEN]
        if not hmac.compare_digest(digest, expected_digest):
            raise ValueError("Secret authenticity check failed")
        return secret
    finally:
        _zeroize(out)
        for _, buf in parsed:
            _zeroize(buf)
