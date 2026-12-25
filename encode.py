"""Share serialization format with version, threshold K, index, Base64URL data, and checksum."""

import base64
import binascii
import hashlib
import hmac
import re

SHARE_VERSION = "v1"
WORD_BYTES = 66  # ceil(521 / 8) = 66 bytes per GF(2^521 - 1) element
_B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")
_UINT_RE = re.compile(r"\A[0-9]+\Z")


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
    """Decode share text into (k, index, raw_data) after verifying checksum and strict Base64URL."""
    if not isinstance(share, str):
        raise ValueError("Share must be a string")
    parts = share.strip().split(":")
    if len(parts) != 5 or parts[0] != SHARE_VERSION:
        raise ValueError("Invalid share format or version")

    body = ":".join(parts[:4])
    expected_csum = hashlib.sha256(body.encode("ascii")).hexdigest()[:8]
    if not hmac.compare_digest(parts[4], expected_csum):
        raise ValueError("Share checksum mismatch")

    if not _UINT_RE.fullmatch(parts[1]) or not _UINT_RE.fullmatch(parts[2]):
        raise ValueError("Non-integer threshold or share index")
    k = int(parts[1])
    index = int(parts[2])

    if not (2 <= k <= 255):
        raise ValueError("Invalid threshold K in share")
    if not (1 <= index <= 255):
        raise ValueError("Invalid share index (must be 1..255)")

    b64_part = parts[3]
    if not _B64URL_RE.fullmatch(b64_part) or len(b64_part) % 4 != 0:
        raise ValueError("Invalid Base64URL data in share")

    try:
        raw_data = base64.urlsafe_b64decode(b64_part.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64URL data in share") from exc

    if not raw_data or len(raw_data) % WORD_BYTES != 0:
        raise ValueError("Corrupted share payload length")

    return k, index, raw_data
