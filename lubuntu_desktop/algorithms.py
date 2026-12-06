"""
Discrete Logarithm Algorithms & ECDSA Research Engine (Python 3)
"""

from __future__ import annotations
import math
import time
from typing import Dict, Optional, Tuple
from core_secp256k1 import (
    G,
    INFINITY,
    N,
    P,
    Point,
    mod_inv,
    point_add,
    point_negate,
    scalar_mul,
    verify_candidate_scalar,
)


def solve_bsgs(
    target_q: Point,
    k_min: int,
    k_max: int,
    p: int = P,
    a: int = 0,
    n: int = N,
    gen: Point = G,
    max_steps: int = 500_000,
) -> Tuple[Optional[int], int, float]:
    t0 = time.perf_counter()
    width = k_max - k_min + 1
    m = math.isqrt(width)
    if m * m < width:
        m += 1
    if m > max_steps:
        return None, 0, (time.perf_counter() - t0) * 1000.0

    table: Dict[Tuple[int, int], int] = {}
    ops = 0
    cur = INFINITY
    for j in range(m):
        key = (-1, -1) if cur.infinity else (cur.x, cur.y & 1)
        table.setdefault(key, j)
        cur = point_add(cur, gen, p, a)
        ops += 1

    offset = INFINITY if k_min == 0 else scalar_mul(k_min, gen, p, a, n)
    gamma = point_add(target_q, point_negate(offset, p), p, a)
    neg_mg = point_negate(scalar_mul(m, gen, p, a, n), p)

    for i in range(m + 1):
        key = (-1, -1) if gamma.infinity else (gamma.x, gamma.y & 1)
        if key in table:
            cand = k_min + i * m + table[key]
            if k_min <= cand <= k_max and verify_candidate_scalar(cand, target_q, p, a, n, gen):
                return cand, ops, (time.perf_counter() - t0) * 1000.0
        gamma = point_add(gamma, neg_mg, p, a)
        ops += 1

    return None, ops, (time.perf_counter() - t0) * 1000.0


def solve_pollard_kangaroo(
    target_q: Point,
    k_min: int,
    k_max: int,
    dp_bits: int = 0,
    p: int = P,
    a: int = 0,
    n: int = N,
    gen: Point = G,
    max_steps: int = 500_000,
) -> Tuple[Optional[int], int, float]:
    t0 = time.perf_counter()
    width = k_max - k_min + 1
    sqrt_w = max(4, math.isqrt(width))
    max_exp = max(2, min(40, (sqrt_w // 2).bit_length()))
    jumps = [1 << (i % max_exp) for i in range(32)]
    jump_pts = [scalar_mul(j, gen, p, a, n) for j in jumps]

    dp_mask = (1 << dp_bits) - 1 if dp_bits > 0 else 0
    tame_tbl: Dict[int, int] = {}
    wild_tbl: Dict[int, int] = {}

    tame_pos = k_max
    tame_pt = scalar_mul(tame_pos, gen, p, a, n)
    wild_dist = 0
    wild_pt = target_q
    ops = 2

    for _ in range(min(max_steps, sqrt_w * 12 + 2000)):
        if dp_bits == 0 or (not tame_pt.infinity and (tame_pt.x & dp_mask) == 0):
            if tame_pt.x in wild_tbl:
                cand = tame_pos - wild_tbl[tame_pt.x]
                if verify_candidate_scalar(cand, target_q, p, a, n, gen):
                    return cand, ops, (time.perf_counter() - t0) * 1000.0
            tame_tbl[tame_pt.x] = tame_pos

        ti = tame_pt.x & 31
        tame_pt = point_add(tame_pt, jump_pts[ti], p, a)
        tame_pos += jumps[ti]
        ops += 1

        if dp_bits == 0 or (not wild_pt.infinity and (wild_pt.x & dp_mask) == 0):
            if wild_pt.x in tame_tbl:
                cand = tame_tbl[wild_pt.x] - wild_dist
                if verify_candidate_scalar(cand, target_q, p, a, n, gen):
                    return cand, ops, (time.perf_counter() - t0) * 1000.0
            wild_tbl[wild_pt.x] = wild_dist

        wi = wild_pt.x & 31
        wild_pt = point_add(wild_pt, jump_pts[wi], p, a)
        wild_dist += jumps[wi]
        ops += 1

    return None, ops, (time.perf_counter() - t0) * 1000.0


def recover_ecdsa_nonce_reuse(
    pub_q: Point, r: int, s1: int, z1: int, s2: int, z2: int
) -> Optional[int]:
    s_diff = (s1 - s2) % N
    if s_diff == 0:
        return None
    k = ((z1 - z2) * mod_inv(s_diff, N)) % N
    r_inv = mod_inv(r, N)
    for k_cand in (k, (-k) % N):
        d_cand = ((s1 * k_cand - z1) * r_inv) % N
        if verify_candidate_scalar(d_cand, pub_q):
            return d_cand
    return None
