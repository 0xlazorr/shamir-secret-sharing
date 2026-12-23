"""Shamir Secret Sharing over GF(2^521 - 1) with chunking, checksums, and authenticity check."""

import hashlib
import hmac
import secrets

from encode import WORD_BYTES, decode_share, encode_share
from field import PRIME, eval_poly, lagrange_at_zero

CHUNK_SIZE = 64
AUTH_TAG_LEN = 16


def split_secret(secret: bytes, k: int, n: int) -> list[str]:
    if not (2 <= k <= n <= 255):
        raise ValueError("Require 2 <= k <= n <= 255")

    digest = hashlib.sha256(secret).digest()[:AUTH_TAG_LEN]
    payload = digest + secret
    chunks = [payload[i : i + CHUNK_SIZE] for i in range(0, len(payload), CHUNK_SIZE)]

    raw_shares: list[bytearray] = [bytearray() for _ in range(n)]
    for chunk in chunks:
        # Prefix with 0x01 so chunk length and leading zero bytes are preserved unambiguously.
        val = int.from_bytes(b"\x01" + chunk, "big")
        coeffs = [val] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
        for idx in range(1, n + 1):
            y = eval_poly(coeffs, idx, PRIME)
            raw_shares[idx - 1].extend(y.to_bytes(WORD_BYTES, "big"))

    return [encode_share(k, idx, bytes(data)) for idx, data in enumerate(raw_shares, start=1)]


def combine_shares(shares: list[str]) -> bytes:
    if not shares:
        raise ValueError("No shares provided")

    parsed: list[tuple[int, bytes]] = []
    seen_indices: set[int] = set()
    k_req: int | None = None
    expected_len: int | None = None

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
        parsed.append((idx, data))

    assert k_req is not None and expected_len is not None
    if len(parsed) < k_req:
        raise ValueError(f"Need at least {k_req} distinct shares, got {len(parsed)}")

    num_chunks = expected_len // WORD_BYTES
    out = bytearray()
    active_shares = parsed[:k_req]

    for c in range(num_chunks):
        pts: list[tuple[int, int]] = []
        for idx, data in active_shares:
            y = int.from_bytes(data[c * WORD_BYTES : (c + 1) * WORD_BYTES], "big")
            if y >= PRIME:
                raise ValueError("Share field element out of range")
            pts.append((idx, y))
        val = lagrange_at_zero(pts, PRIME)
        byte_len = (val.bit_length() + 7) // 8
        raw = val.to_bytes(byte_len, "big") if byte_len > 0 else b""
        if not raw or raw[0] != 1 or len(raw) - 1 > CHUNK_SIZE:
            raise ValueError("Reconstruction failed (wrong or insufficient shares)")
        if c < num_chunks - 1 and len(raw) - 1 != CHUNK_SIZE:
            raise ValueError("Reconstruction failed (chunk boundary mismatch)")
        out.extend(raw[1:])

    if len(out) < AUTH_TAG_LEN:
        raise ValueError("Reconstructed payload shorter than authenticity tag")

    digest = bytes(out[:AUTH_TAG_LEN])
    secret = bytes(out[AUTH_TAG_LEN:])
    expected_digest = hashlib.sha256(secret).digest()[:AUTH_TAG_LEN]
    if not hmac.compare_digest(digest, expected_digest):
        raise ValueError("Secret authenticity check failed")
    return secret
