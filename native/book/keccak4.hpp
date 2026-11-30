// native/book/keccak4.hpp — four Keccak-256 hashes at once with AVX2: the batch roots' leaves are independent and of
// one length (every order leaf is 289 bytes, every fill leaf 257, every signature 65, every tree node 65), so four of
// them can share one permutation's instructions, a 64-bit lane of each in one 256-bit register.
//
// The SAME function as keccak.hpp's, lane by lane (the round below is KECCAK_ROUND with each 64-bit operation turned
// into its 4-wide form), so a digest never depends on which path computed it: native-core.test.mjs and the
// differential hold every root built here to merkle.js's. Chosen at RUN time (__builtin_cpu_supports), compiled with a
// target attribute rather than -mavx2, so one rollbook.node runs on any x86-64 and uses AVX2 where the CPU has it;
// elsewhere (and on other architectures) hash_many falls back to keccak::hash256 one message at a time.
#pragma once
#include "keccak.hpp"
#include <cstdint>
#include <cstddef>
#include <cstring>
#if defined(__x86_64__) && defined(__GNUC__)
#include <immintrin.h>
#define KECCAK4_X86 1
#endif

namespace keccak4 {

#ifdef KECCAK4_X86
#define K4X(a, b) _mm256_xor_si256(a, b)
#define K4ROL(x, n) _mm256_or_si256(_mm256_slli_epi64(x, n), _mm256_srli_epi64(x, 64 - (n)))
#define K4CHI(a, b, c) _mm256_xor_si256(a, _mm256_andnot_si256(b, c))      /* a ^ (~b & c) */
#define K4ROUND(A, E, rc) do { \
  __m256i C0 = K4X(K4X(K4X(A##00, A##05), K4X(A##10, A##15)), A##20), C1 = K4X(K4X(K4X(A##01, A##06), K4X(A##11, A##16)), A##21), \
          C2 = K4X(K4X(K4X(A##02, A##07), K4X(A##12, A##17)), A##22), C3 = K4X(K4X(K4X(A##03, A##08), K4X(A##13, A##18)), A##23), \
          C4 = K4X(K4X(K4X(A##04, A##09), K4X(A##14, A##19)), A##24); \
  __m256i D0 = K4X(C4, K4ROL(C1, 1)), D1 = K4X(C0, K4ROL(C2, 1)), D2 = K4X(C1, K4ROL(C3, 1)), D3 = K4X(C2, K4ROL(C4, 1)), D4 = K4X(C3, K4ROL(C0, 1)); \
  __m256i B0, B1, B2, B3, B4; \
  B0 = K4X(A##00, D0); B1 = K4ROL(K4X(A##06, D1), 44); B2 = K4ROL(K4X(A##12, D2), 43); B3 = K4ROL(K4X(A##18, D3), 21); B4 = K4ROL(K4X(A##24, D4), 14); \
  E##00 = K4X(K4CHI(B0, B1, B2), rc); E##01 = K4CHI(B1, B2, B3); E##02 = K4CHI(B2, B3, B4); E##03 = K4CHI(B3, B4, B0); E##04 = K4CHI(B4, B0, B1); \
  B0 = K4ROL(K4X(A##03, D3), 28); B1 = K4ROL(K4X(A##09, D4), 20); B2 = K4ROL(K4X(A##10, D0), 3); B3 = K4ROL(K4X(A##16, D1), 45); B4 = K4ROL(K4X(A##22, D2), 61); \
  E##05 = K4CHI(B0, B1, B2); E##06 = K4CHI(B1, B2, B3); E##07 = K4CHI(B2, B3, B4); E##08 = K4CHI(B3, B4, B0); E##09 = K4CHI(B4, B0, B1); \
  B0 = K4ROL(K4X(A##01, D1), 1); B1 = K4ROL(K4X(A##07, D2), 6); B2 = K4ROL(K4X(A##13, D3), 25); B3 = K4ROL(K4X(A##19, D4), 8); B4 = K4ROL(K4X(A##20, D0), 18); \
  E##10 = K4CHI(B0, B1, B2); E##11 = K4CHI(B1, B2, B3); E##12 = K4CHI(B2, B3, B4); E##13 = K4CHI(B3, B4, B0); E##14 = K4CHI(B4, B0, B1); \
  B0 = K4ROL(K4X(A##04, D4), 27); B1 = K4ROL(K4X(A##05, D0), 36); B2 = K4ROL(K4X(A##11, D1), 10); B3 = K4ROL(K4X(A##17, D2), 15); B4 = K4ROL(K4X(A##23, D3), 56); \
  E##15 = K4CHI(B0, B1, B2); E##16 = K4CHI(B1, B2, B3); E##17 = K4CHI(B2, B3, B4); E##18 = K4CHI(B3, B4, B0); E##19 = K4CHI(B4, B0, B1); \
  B0 = K4ROL(K4X(A##02, D2), 62); B1 = K4ROL(K4X(A##08, D3), 55); B2 = K4ROL(K4X(A##14, D4), 39); B3 = K4ROL(K4X(A##15, D0), 41); B4 = K4ROL(K4X(A##21, D1), 2); \
  E##20 = K4CHI(B0, B1, B2); E##21 = K4CHI(B1, B2, B3); E##22 = K4CHI(B2, B3, B4); E##23 = K4CHI(B3, B4, B0); E##24 = K4CHI(B4, B0, B1); \
} while (0)

__attribute__((target("avx2"))) inline void f1600x4(__m256i s[25]) noexcept {
  __m256i a00 = s[0], a01 = s[1], a02 = s[2], a03 = s[3], a04 = s[4], a05 = s[5], a06 = s[6], a07 = s[7], a08 = s[8], a09 = s[9],
          a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13], a14 = s[14], a15 = s[15], a16 = s[16], a17 = s[17], a18 = s[18], a19 = s[19],
          a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23], a24 = s[24];
  __m256i e00, e01, e02, e03, e04, e05, e06, e07, e08, e09, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19, e20, e21, e22, e23, e24;
  for (int r = 0; r < 24; r += 2) {
    K4ROUND(a, e, _mm256_set1_epi64x((long long)keccak::detail::RC[r]));
    K4ROUND(e, a, _mm256_set1_epi64x((long long)keccak::detail::RC[r + 1]));
  }
  s[0] = a00; s[1] = a01; s[2] = a02; s[3] = a03; s[4] = a04; s[5] = a05; s[6] = a06; s[7] = a07; s[8] = a08; s[9] = a09;
  s[10] = a10; s[11] = a11; s[12] = a12; s[13] = a13; s[14] = a14; s[15] = a15; s[16] = a16; s[17] = a17; s[18] = a18; s[19] = a19;
  s[20] = a20; s[21] = a21; s[22] = a22; s[23] = a23; s[24] = a24;
}
#undef K4ROUND
#undef K4CHI
#undef K4ROL
#undef K4X

/// keccak256 of four messages of the same length n → four digests (Ethereum padding, as keccak.hpp)
__attribute__((target("avx2"))) inline void hash256x4(const uint8_t* const in[4], size_t n, uint8_t* const out[4]) noexcept {
  __m256i s[25];
  for (int i = 0; i < 25; ++i) s[i] = _mm256_setzero_si256();
  const size_t R = keccak::RATE;
  size_t off = 0;
  for (; n - off >= R; off += R) {                          // whole blocks, straight from the messages
    for (size_t k = 0; k < R / 8; ++k) {
      uint64_t l0, l1, l2, l3;
      std::memcpy(&l0, in[0] + off + 8 * k, 8); std::memcpy(&l1, in[1] + off + 8 * k, 8);
      std::memcpy(&l2, in[2] + off + 8 * k, 8); std::memcpy(&l3, in[3] + off + 8 * k, 8);
      s[k] = _mm256_xor_si256(s[k], _mm256_set_epi64x((long long)l3, (long long)l2, (long long)l1, (long long)l0));
    }
    f1600x4(s);
  }
  // the last, padded block of each (little-endian lanes: the hosts this builds for are x86-64)
  uint8_t last[4][136];
  const size_t rem = n - off;
  for (int j = 0; j < 4; ++j) {
    std::memset(last[j], 0, R);
    if (rem) std::memcpy(last[j], in[j] + off, rem);
    last[j][rem] ^= 0x01; last[j][R - 1] ^= 0x80;
  }
  for (size_t k = 0; k < R / 8; ++k) {
    uint64_t l0, l1, l2, l3;
    std::memcpy(&l0, last[0] + 8 * k, 8); std::memcpy(&l1, last[1] + 8 * k, 8); std::memcpy(&l2, last[2] + 8 * k, 8); std::memcpy(&l3, last[3] + 8 * k, 8);
    s[k] = _mm256_xor_si256(s[k], _mm256_set_epi64x((long long)l3, (long long)l2, (long long)l1, (long long)l0));
  }
  f1600x4(s);
  alignas(32) uint64_t lanes[4];
  for (int i = 0; i < 4; ++i) {
    _mm256_store_si256((__m256i*)lanes, s[i]);
    for (int j = 0; j < 4; ++j) std::memcpy(out[j] + 8 * i, &lanes[j], 8);
  }
}
inline bool available() noexcept { static const bool ok = __builtin_cpu_supports("avx2"); return ok; }
#else
inline bool available() noexcept { return false; }
#endif

/// keccak256 of `count` messages of one length `len` at in + i * in_stride → out + i * out_stride, four at a time
/// where AVX2 is there (and `wide` allows it), one at a time for the rest
inline void hash_many(const uint8_t* in, size_t in_stride, size_t len, size_t count, uint8_t* out, size_t out_stride, bool wide = true) noexcept {
  size_t i = 0;
#ifdef KECCAK4_X86
  if (wide && available())
    for (; i + 4 <= count; i += 4) {
      const uint8_t* const ins[4] = { in + i * in_stride, in + (i + 1) * in_stride, in + (i + 2) * in_stride, in + (i + 3) * in_stride };
      uint8_t* const outs[4] = { out + i * out_stride, out + (i + 1) * out_stride, out + (i + 2) * out_stride, out + (i + 3) * out_stride };
      hash256x4(ins, len, outs);
    }
#else
  (void)wide;
#endif
  for (; i < count; ++i) keccak::hash256(in + i * in_stride, len, out + i * out_stride);
}
/// the same over arbitrary pointers (messages of one length that do not sit at a fixed stride)
inline void hash_ptrs(const uint8_t* const* in, size_t len, uint8_t* const* out, size_t count, bool wide = true) noexcept {
  size_t i = 0;
#ifdef KECCAK4_X86
  if (wide && available()) for (; i + 4 <= count; i += 4) hash256x4(in + i, len, out + i);
#else
  (void)wide;
#endif
  for (; i < count; ++i) keccak::hash256(in[i], len, out[i]);
}

}  // namespace keccak4
