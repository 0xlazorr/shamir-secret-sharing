# shamir-secret-sharing

Threshold secret splitting and Lagrange reconstruction over GF(2^521 - 1).

## Architecture

Splits arbitrary-length secrets into N checksummed shares with threshold K using cryptographically random polynomials over Mersenne prime field GF(2^521 - 1), reconstructs via Lagrange interpolation at x = 0, and verifies a 128-bit SHA-256 authenticity tag.

## Usage & Verification

```bash
pytest -q tests/test_shamir.py
```
