"""Finite field GF(2^521 - 1) arithmetic, Horner evaluation, and Lagrange interpolation."""

PRIME = (1 << 521) - 1  # 521-bit Mersenne prime


def mod_add(a: int, b: int, p: int = PRIME) -> int:
    return (a + b) % p


def mod_sub(a: int, b: int, p: int = PRIME) -> int:
    return (a - b) % p


def mod_mul(a: int, b: int, p: int = PRIME) -> int:
    return (a * b) % p


def mod_inv(a: int, p: int = PRIME) -> int:
    a_mod = a % p
    if a_mod == 0:
        raise ValueError("Zero has no multiplicative inverse")
    return pow(a_mod, -1, p)


def eval_poly(coeffs: list[int], x: int, p: int = PRIME) -> int:
    """Evaluate polynomial sum(coeffs[i] * x^i) mod p using Horner's method."""
    if not coeffs:
        raise ValueError("Polynomial coefficients must not be empty")
    if x % p == 0:
        raise ValueError("Share x-coordinate must never be 0 mod p")
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % p
    return acc


def lagrange_interpolate_at(points: list[tuple[int, int]], x: int, p: int = PRIME) -> int:
    """Interpolate f(x) mod p from distinct non-zero points (x_i, y_i)."""
    if not points:
        raise ValueError("At least one point is required")

    xs = [xi % p for xi, _ in points]
    if any(xi == 0 for xi in xs):
        raise ValueError("Invalid share coordinate x = 0")
    if len(set(xs)) != len(xs):
        raise ValueError("Duplicate share indices provided")

    x_mod = x % p
    total = 0
    for i, (xi_raw, yi) in enumerate(points):
        xi = xi_raw % p
        num = 1
        den = 1
        for j, (xj_raw, _) in enumerate(points):
            if i != j:
                xj = xj_raw % p
                num = (num * (x_mod - xj)) % p
                den = (den * (xi - xj)) % p
        term = (yi % p) * num % p
        total = (total + term * mod_inv(den, p)) % p
    return total


def lagrange_at_zero(points: list[tuple[int, int]], p: int = PRIME) -> int:
    """Interpolate f(0) mod p from distinct non-zero points (x_i, y_i)."""
    return lagrange_interpolate_at(points, 0, p=p)
