// secp256k1 Research & Recovery Lab — C++17 High-Speed Modular Benchmark Module
// Compile: g++ -O3 -std=c++17 fast_ec.cpp -o fast_ec

#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <array>

struct u256 {
    std::array<uint64_t, 4> d{}; // little-endian limbs

    static u256 from_u64(uint64_t v) {
        return {{v, 0, 0, 0}};
    }
};

// secp256k1 field prime p = 2^256 - 2^32 - 977
static const u256 SECP256K1_P = {{
    0xFFFFFFFEFFFFFC2FULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL
}};

bool gte_p(const u256& a, const u256& p) {
    for (int i = 3; i >= 0; --i) {
        if (a.d[i] > p.d[i]) return true;
        if (a.d[i] < p.d[i]) return false;
    }
    return true;
}

u256 sub_raw(const u256& a, const u256& b) {
    u256 res{};
    unsigned __int128 borrow = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned __int128 ai = a.d[i];
        unsigned __int128 bi = static_cast<unsigned __int128>(b.d[i]) + borrow;
        if (ai >= bi) {
            res.d[i] = static_cast<uint64_t>(ai - bi);
            borrow = 0;
        } else {
            res.d[i] = static_cast<uint64_t>((static_cast<unsigned __int128>(1) << 64) + ai - bi);
            borrow = 1;
        }
    }
    return res;
}

u256 add_mod_p(const u256& a, const u256& b) {
    u256 res{};
    unsigned __int128 carry = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned __int128 sum = static_cast<unsigned __int128>(a.d[i]) + b.d[i] + carry;
        res.d[i] = static_cast<uint64_t>(sum);
        carry = sum >> 64;
    }
    if (carry || gte_p(res, SECP256K1_P)) {
        res = sub_raw(res, SECP256K1_P);
    }
    return res;
}

// Fast reduction modulo p = 2^256 - 0x1000003D1
u256 mul_mod_p(const u256& a, const u256& b) {
    std::array<uint64_t, 8> prod{};
    for (int i = 0; i < 4; ++i) {
        unsigned __int128 carry = 0;
        for (int j = 0; j < 4; ++j) {
            unsigned __int128 cur = static_cast<unsigned __int128>(a.d[i]) * b.d[j] + prod[i + j] + carry;
            prod[i + j] = static_cast<uint64_t>(cur);
            carry = cur >> 64;
        }
        prod[i + 4] = static_cast<uint64_t>(carry);
    }

    // Reduce high 256 bits using 2^256 ≡ 2^32 + 977 (0x1000003D1) mod p
    const uint64_t C = 0x1000003D1ULL;
    std::array<uint64_t, 5> acc{};
    for (int i = 0; i < 4; ++i) acc[i] = prod[i];

    unsigned __int128 carry = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned __int128 term = static_cast<unsigned __int128>(prod[i + 4]) * C + acc[i] + carry;
        acc[i] = static_cast<uint64_t>(term);
        carry = term >> 64;
    }
    acc[4] = static_cast<uint64_t>(carry);

    while (acc[4] > 0) {
        unsigned __int128 hi = static_cast<unsigned __int128>(acc[4]) * C;
        acc[4] = 0;
        unsigned __int128 sum = static_cast<unsigned __int128>(acc[0]) + static_cast<uint64_t>(hi);
        acc[0] = static_cast<uint64_t>(sum);
        unsigned __int128 c2 = (sum >> 64) + (hi >> 64);
        for (int i = 1; i < 4 && c2 > 0; ++i) {
            unsigned __int128 s2 = static_cast<unsigned __int128>(acc[i]) + c2;
            acc[i] = static_cast<uint64_t>(s2);
            c2 = s2 >> 64;
        }
        acc[4] = static_cast<uint64_t>(c2);
    }

    u256 res{{acc[0], acc[1], acc[2], acc[3]}};
    if (gte_p(res, SECP256K1_P)) {
        res = sub_raw(res, SECP256K1_P);
    }
    return res;
}

int main() {
    // Verify Gx^3 + 7 == Gy^2 mod p
    const u256 gx = {{0x59F2815B16F81798ULL, 0x029BFCDB2DCE28D9ULL, 0x55A06295CE870B07ULL, 0x79BE667EF9DCBBACULL}};
    const u256 gy = {{0x9C47D08FFB10D4B8ULL, 0xFD17B448A6855419ULL, 0x5DA4FBFC0E1108A8ULL, 0x483ADA7726A3C465ULL}};

    u256 lhs = mul_mod_p(gy, gy);
    u256 rhs = add_mod_p(mul_mod_p(mul_mod_p(gx, gx), gx), u256::from_u64(7));
    bool on_curve = (lhs.d == rhs.d);

    // Run 1,000,000 exact 256-bit modular multiplications benchmark
    auto t0 = std::chrono::steady_clock::now();
    u256 acc = gx;
    for (int i = 0; i < 1000000; ++i) {
        acc = mul_mod_p(acc, gy);
    }
    auto t1 = std::chrono::steady_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    std::cout << "secp256k1 C++17 Field Kernel Verification\n";
    std::cout << "G on curve: " << (on_curve ? "PASS" : "FAIL") << "\n";
    std::cout << "1,000,000 mul_mod_p ops: " << std::fixed << std::setprecision(2) << ms << " ms\n";
    std::cout << "Checksum limb[0]: 0x" << std::hex << acc.d[0] << "\n";
    return on_curve ? 0 : 1;
}
