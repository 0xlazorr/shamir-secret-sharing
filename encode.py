"""Share serialization format with version, threshold K, index, Base64URL data, and checksum."""

import base64
import binascii
import hashlib
import hmac

SHARE_VERSION = "v1"
WORD_BYTES = 66  # ceil(521 / 8) = 66 bytes per GF(2^521 - 1) element


def encode_share(k: int, index: int, raw_data: bytes) -> str:
    if not (2 <= k <= 255):
        raise ValueError("Threshold K must be in 2..255")
    if not (1 <= index <= 255):
        raise ValueError("Share index must be in 1..255")
    if not raw_data or len(raw_data) % WORD_BYTES != 0:
        raise ValueError("Share payload must be a positive multiple of 66 bytes")

    b64 = base64.urlsafe_b64encode(raw_data).decode("ascii")
    body = f"{SHARE_VERSION}:{k}:{index}:{b64}"
    checksum = hashlib.sha256(body.encode("ascii")).hexdigest()[:8]
    return f"{body}:{checksum}"


def decode_share(share: str) -> tuple[int, int, bytes]:
    """Decode share text into (k, index, raw_data) after verifying checksum."""
    parts = share.strip().split(":")
    if len(parts) != 5 or parts[0] != SHARE_VERSION:
        raise ValueError("Invalid share format or version")

    body = ":".join(parts[:4])
    expected_csum = hashlib.sha256(body.encode("ascii")).hexdigest()[:8]
    if not hmac.compare_digest(parts[4], expected_csum):
        raise ValueError("Share checksum mismatch")

    try:
        k = int(parts[1])
        index = int(parts[2])
    except ValueError as exc:
        raise ValueError("Non-integer threshold or share index") from exc

    if not (2 <= k <= 255):
        raise ValueError("Invalid threshold K in share")
    if not (1 <= index <= 255):
        raise ValueError("Invalid share index (must be 1..255)")

    try:
        raw_data = base64.urlsafe_b64decode(parts[3].encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64URL data in share") from exc

    if not raw_data or len(raw_data) % WORD_BYTES != 0:
        raise ValueError("Corrupted share payload length")

    return k, index, raw_data
