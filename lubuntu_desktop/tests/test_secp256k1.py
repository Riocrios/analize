import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core_secp256k1 import (  # noqa: E402
    G,
    N,
    P,
    Point,
    base58check_encode,
    is_on_curve,
    parse_public_key,
    point_add,
    point_negate,
    scalar_mul,
    serialize_compressed,
    sign_ecdsa,
    verify_candidate_scalar,
    verify_ecdsa,
    verify_group_order,
)
from algorithms import (  # noqa: E402
    recover_ecdsa_nonce_reuse,
    solve_bsgs,
    solve_pollard_kangaroo,
)
import hashlib


class TestSecp256k1Suite(unittest.TestCase):
    def test_curve_and_generator(self):
        self.assertEqual(P, (1 << 256) - (1 << 32) - 977)
        self.assertTrue(is_on_curve(G))
        self.assertTrue(verify_group_order(G))
        self.assertTrue(scalar_mul(N, G).infinity)
        self.assertEqual(scalar_mul(N - 1, G), point_negate(G))
        self.assertEqual(scalar_mul(2, G), point_add(G, G))

    def test_off_curve_rejection(self):
        self.assertFalse(is_on_curve(Point(1, 1, False)))
        self.assertFalse(is_on_curve(Point(P + 1, 7, False)))
        with self.assertRaises(ValueError):
            parse_public_key("05" + "00" * 32)

    def test_known_address_k1(self):
        comp = serialize_compressed(G)
        self.assertEqual(comp, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
        h160 = hashlib.new("ripemd160", hashlib.sha256(bytes.fromhex(comp)).digest()).digest()
        addr = base58check_encode(0x00, h160)
        self.assertEqual(addr, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")

    def test_bsgs_and_kangaroo(self):
        secret = 131_077
        q = scalar_mul(secret, G)
        k_bsgs, _, _ = solve_bsgs(q, 100_000, 165_536)
        self.assertEqual(k_bsgs, secret)
        self.assertTrue(verify_candidate_scalar(k_bsgs, q))

        k_kang, _, _ = solve_pollard_kangaroo(q, 120_000, 140_000, dp_bits=2)
        self.assertEqual(k_kang, secret)
        self.assertTrue(verify_candidate_scalar(k_kang, q))

    def test_ecdsa_nonce_reuse(self):
        d = 0x9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D3E2F1A0B9C8D7E6F5A4B3C2D1E0F1234
        q = scalar_mul(d, G)
        k = 0xDEADBEEFCAFEBABE1234567890ABCDEF112233445566778899AABBCCDDEEFF01
        z1 = 0x1111111111111111111111111111111111111111111111111111111111111111
        z2 = 0x2222222222222222222222222222222222222222222222222222222222222222
        r, s1 = sign_ecdsa(d, z1, k)
        r2, s2 = sign_ecdsa(d, z2, k)
        self.assertEqual(r, r2)
        self.assertTrue(verify_ecdsa(q, z1, r, s1))
        recovered = recover_ecdsa_nonce_reuse(q, r, s1, z1, s2, z2)
        self.assertEqual(recovered, d)


if __name__ == "__main__":
    unittest.main()
