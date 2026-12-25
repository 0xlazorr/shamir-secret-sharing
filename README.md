# shamir-secret-sharing

Threshold secret splitting and Lagrange reconstruction over GF(2^521 - 1).

## Architecture

Splits arbitrary-length secrets into N checksummed shares with threshold K using cryptographically random polynomials over Mersenne prime field GF(2^521 - 1), reconstructs via Lagrange interpolation at x = 0, verifies polynomial consistency across all provided shares (including extra shares beyond K), zeroizes temporary buffers, and validates a 128-bit SHA-256 authenticity tag.

## Usage & Verification

Pass secrets and shares via stdin or `--file` rather than command-line arguments so sensitive share material does not appear in shell history or process listings:

```bash
# Split secret from stdin into 5 shares with threshold 3
printf 'my-secret' | python3 cli.py split -k 3 -n 5 > shares.txt

# Reconstruct by piping shares via stdin
head -n 3 shares.txt | python3 cli.py combine --stdin

# Or read shares directly from a file
python3 cli.py combine --file shares.txt

# Run tests
pytest -q tests/test_shamir.py
```
