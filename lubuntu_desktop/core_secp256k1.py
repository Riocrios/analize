"""
secp256k1 Research & Recovery Lab — Arbitrary-Precision Mathematical Core (Python 3)
Uses exact integer arithmetic (gmpy2 if available, otherwise native Python big ints).
No floating-point arithmetic is permitted in cryptographic operations.
"""

from __future__ import annotations
from dataclasses import dataclass
import hashlib
import math
from typing import Optional, Tuple

try:
    import gmpy2  # type: ignore
    HAS_GMPY2 = True
except ImportError:
    HAS_GMPY2 = False

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
H = 1
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
LAMBDA_GLV = 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72
BETA_GLV = 0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE


@dataclass(frozen=True)
class Point:
    x: int
    y: int
    infinity: bool = False


INFINITY = Point(0, 0, True)
G = Point(GX, GY, False)


def mod_inv(a: int, m: int) -> int:
    a = a % m
    if a == 0:
        raise ZeroDivisionError("Modular inverse does not exist for 0")
    if HAS_GMPY2:
        return int(gmpy2.invert(a, m))
    return pow(a, -1, m)


def mod_sqrt_secp256k1(z: int) -> Optional[int]:
    z = z % P
    if z == 0:
        return 0
    cand = pow(z, (P + 1) >> 2, P)
    if (cand * cand) % P != z:
        return None
    return cand


def is_on_curve(pt: Point, p: int = P, a: int = A, b: int = B) -> bool:
    if pt.infinity:
        return True
    if not (0 <= pt.x < p and 0 <= pt.y < p):
        return False
    return (pt.y * pt.y - (pt.x * pt.x * pt.x + a * pt.x + b)) % p == 0


def point_negate(pt: Point, p: int = P) -> Point:
    if pt.infinity:
        return INFINITY
    return Point(pt.x, (-pt.y) % p, False)


def point_double(pt: Point, p: int = P, a: int = A) -> Point:
    if pt.infinity or pt.y == 0:
        return INFINITY
    lam = ((3 * pt.x * pt.x + a) * mod_inv(2 * pt.y, p)) % p
    x3 = (lam * lam - 2 * pt.x) % p
    y3 = (lam * (pt.x - x3) - pt.y) % p
    return Point(x3, y3, False)


def point_add(p1: Point, p2: Point, p: int = P, a: int = A) -> Point:
    if p1.infinity:
        return p2
    if p2.infinity:
        return p1
    if p1.x == p2.x:
        if (p1.y + p2.y) % p == 0:
            return INFINITY
        return point_double(p1, p, a)
    lam = ((p2.y - p1.y) * mod_inv(p2.x - p1.x, p)) % p
    x3 = (lam * lam - p1.x - p2.x) % p
    y3 = (lam * (p1.x - x3) - p1.y) % p
    return Point(x3, y3, False)


def scalar_mul(k: int, pt: Point = G, p: int = P, a: int = A, n: int = N) -> Point:
    k = k % n
    if k == 0 or pt.infinity:
        return INFINITY
    res = INFINITY
    addend = pt
    while k > 0:
        if k & 1:
            res = point_add(res, addend, p, a)
        k >>= 1
        if k > 0:
            addend = point_double(addend, p, a)
    return res


def verify_group_order(pt: Point, p: int = P, a: int = A, b: int = B, n: int = N) -> bool:
    if pt.infinity or not is_on_curve(pt, p, a, b):
        return False
    return scalar_mul(n, pt, p, a, n).infinity


def verify_candidate_scalar(k_cand: int, target_q: Point, p: int = P, a: int = A, n: int = N, gen: Point = G) -> bool:
    k_norm = k_cand % n
    if k_norm == 0:
        return False
    return scalar_mul(k_norm, gen, p, a, n) == target_q


def serialize_compressed(pt: Point) -> str:
    if pt.infinity:
        raise ValueError("Cannot serialize infinity")
    prefix = "02" if (pt.y & 1) == 0 else "03"
    return prefix + f"{pt.x:064x}"


def serialize_uncompressed(pt: Point) -> str:
    if pt.infinity:
        raise ValueError("Cannot serialize infinity")
    return "04" + f"{pt.x:064x}{pt.y:064x}"


def parse_public_key(hex_str: str) -> Point:
    clean = hex_str.strip().lower().removeprefix("0x")
    if len(clean) == 66 and clean[:2] in ("02", "03"):
        x = int(clean[2:], 16)
        if x >= P:
            raise ValueError("X >= p")
        y = mod_sqrt_secp256k1(x * x * x + B)
        if y is None:
            raise ValueError("Point not on curve")
        want_odd = clean[:2] == "03"
        if (y & 1 == 1) != want_odd:
            y = P - y
        pt = Point(x, y, False)
    elif len(clean) == 130 and clean.startswith("04"):
        x = int(clean[2:66], 16)
        y = int(clean[66:130], 16)
        pt = Point(x, y, False)
        if not is_on_curve(pt):
            raise ValueError("Uncompressed point not on curve")
    else:
        raise ValueError("Invalid SEC public key length or prefix")
    if not verify_group_order(pt):
        raise ValueError("Group order verification failed")
    return pt


BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    out = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(BASE58_ALPHABET[rem])
    leading = 0
    for b in data:
        if b == 0:
            leading += 1
        else:
            break
    return ("1" * leading) + "".join(reversed(out))


def base58check_encode(version: int, payload: bytes) -> str:
    body = bytes([version]) + payload
    chk = hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4]
    return base58_encode(body + chk)


def sign_ecdsa(priv_k: int, z_hash: int, nonce_k: int) -> Tuple[int, int]:
    r_pt = scalar_mul(nonce_k, G)
    r = r_pt.x % N
    if r == 0:
        raise ValueError("r == 0")
    s = (mod_inv(nonce_k, N) * ((z_hash % N) + r * (priv_k % N))) % N
    if s == 0:
        raise ValueError("s == 0")
    return r, s


def verify_ecdsa(pub_q: Point, z_hash: int, r: int, s: int) -> bool:
    if not is_on_curve(pub_q) or pub_q.infinity:
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    w = mod_inv(s, N)
    u1 = ((z_hash % N) * w) % N
    u2 = (r * w) % N
    pt = point_add(scalar_mul(u1, G), scalar_mul(u2, pub_q))
    return (not pt.infinity) and (pt.x % N == r)
