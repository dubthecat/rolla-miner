// native/book/keccak.hpp — Keccak-256, header-only, no dependencies. The ETHEREUM variant: the original Keccak
// padding (0x01 … 0x80), not SHA3-256's 0x06 — so keccak256("") = c5d2…a470, the value every EVM contract and
// merkle.js's `keccak` binding produce. keccak-f[1600] over 25 little-endian 64-bit lanes, rate 136 bytes.
//
// Written for this repository from the Keccak specification (the round constants, rotation offsets and lane
// permutation are the standard's); nothing is borrowed. The permutation is the plain four-step form —
// theta, rho+pi, chi, iota — with the lane indices written out (see f1600 for why). A 97-byte node encoding
// is one permutation, a 193-byte leaf two: the number of permutations per tree operation is the cost.
//
//   keccak::hash256(in, n, out32)                       one shot
//   keccak::Hasher h; h.update(p, n); h.finish(out32);  incremental, for the tagged encodings
//
// commit_test.cpp pins it to the published vectors for "" and "abc", to a two-block message, and to a
// restingLeaf computed by merkle.js; commit_diff.mjs compares every root with the JavaScript tree.
#pragma once
#include <cstdint>
#include <cstddef>
#include <cstring>

namespace keccak {

constexpr size_t RATE = 136;   // (1600 - 2·256) / 8 bytes per block

namespace detail {
constexpr uint64_t RC[24] = {
  0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull,
  0x000000000000808bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
  0x000000000000008aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
  0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull, 0x8000000000008003ull,
  0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800aull, 0x800000008000000aull,
  0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull,
};
inline uint64_t rotl(uint64_t x, int n) noexcept { return (x << n) | (x >> (64 - n)); }

// The permutation with its 25 lanes in LOCAL variables and two rounds per loop iteration (A → E, then E → A), so
// nothing is copied between rounds and the compiler can keep the state in registers. The first version (lanes in
// the caller's array, a b[25] scratch, "every lane index written out" because g++ 11 -O2 left the textbook `% 5`
// loops rolled at 3.6 µs) was ~1.1 µs; this form measured 25–40 % faster again on the bench box, on par with
// XKCP's opt64 (what the `keccak` npm binding compiles), interleaved in one process — and it is the same function:
// native-core.test.mjs and commit_test.cpp pin the published vectors and merkle.js's leaves. The rho offsets and
// the pi lane map are the standard's, (x, y) at index x + 5y; each line of the round takes the five lanes that
// land in one output row after rho + pi, then chi mixes the row; iota is folded into lane 0.
// one round from lanes A.. into lanes E.., then the next from E.. into A.. (no copy between rounds)
#define KECCAK_ROUND(A, E, rc) do { \
  uint64_t C0 = A##00 ^ A##05 ^ A##10 ^ A##15 ^ A##20, C1 = A##01 ^ A##06 ^ A##11 ^ A##16 ^ A##21, \
           C2 = A##02 ^ A##07 ^ A##12 ^ A##17 ^ A##22, C3 = A##03 ^ A##08 ^ A##13 ^ A##18 ^ A##23, \
           C4 = A##04 ^ A##09 ^ A##14 ^ A##19 ^ A##24; \
  uint64_t D0 = C4 ^ rotl(C1, 1), D1 = C0 ^ rotl(C2, 1), D2 = C1 ^ rotl(C3, 1), D3 = C2 ^ rotl(C4, 1), D4 = C3 ^ rotl(C0, 1); \
  uint64_t B0, B1, B2, B3, B4; \
  B0 = A##00 ^ D0; B1 = rotl(A##06 ^ D1, 44); B2 = rotl(A##12 ^ D2, 43); B3 = rotl(A##18 ^ D3, 21); B4 = rotl(A##24 ^ D4, 14); \
  E##00 = B0 ^ (~B1 & B2) ^ (rc); E##01 = B1 ^ (~B2 & B3); E##02 = B2 ^ (~B3 & B4); E##03 = B3 ^ (~B4 & B0); E##04 = B4 ^ (~B0 & B1); \
  B0 = rotl(A##03 ^ D3, 28); B1 = rotl(A##09 ^ D4, 20); B2 = rotl(A##10 ^ D0, 3); B3 = rotl(A##16 ^ D1, 45); B4 = rotl(A##22 ^ D2, 61); \
  E##05 = B0 ^ (~B1 & B2); E##06 = B1 ^ (~B2 & B3); E##07 = B2 ^ (~B3 & B4); E##08 = B3 ^ (~B4 & B0); E##09 = B4 ^ (~B0 & B1); \
  B0 = rotl(A##01 ^ D1, 1); B1 = rotl(A##07 ^ D2, 6); B2 = rotl(A##13 ^ D3, 25); B3 = rotl(A##19 ^ D4, 8); B4 = rotl(A##20 ^ D0, 18); \
  E##10 = B0 ^ (~B1 & B2); E##11 = B1 ^ (~B2 & B3); E##12 = B2 ^ (~B3 & B4); E##13 = B3 ^ (~B4 & B0); E##14 = B4 ^ (~B0 & B1); \
  B0 = rotl(A##04 ^ D4, 27); B1 = rotl(A##05 ^ D0, 36); B2 = rotl(A##11 ^ D1, 10); B3 = rotl(A##17 ^ D2, 15); B4 = rotl(A##23 ^ D3, 56); \
  E##15 = B0 ^ (~B1 & B2); E##16 = B1 ^ (~B2 & B3); E##17 = B2 ^ (~B3 & B4); E##18 = B3 ^ (~B4 & B0); E##19 = B4 ^ (~B0 & B1); \
  B0 = rotl(A##02 ^ D2, 62); B1 = rotl(A##08 ^ D3, 55); B2 = rotl(A##14 ^ D4, 39); B3 = rotl(A##15 ^ D0, 41); B4 = rotl(A##21 ^ D1, 2); \
  E##20 = B0 ^ (~B1 & B2); E##21 = B1 ^ (~B2 & B3); E##22 = B2 ^ (~B3 & B4); E##23 = B3 ^ (~B4 & B0); E##24 = B4 ^ (~B0 & B1); \
} while (0)
inline void f1600(uint64_t s[25]) noexcept {
  uint64_t a00 = s[0], a01 = s[1], a02 = s[2], a03 = s[3], a04 = s[4], a05 = s[5], a06 = s[6], a07 = s[7], a08 = s[8], a09 = s[9],
           a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13], a14 = s[14], a15 = s[15], a16 = s[16], a17 = s[17], a18 = s[18], a19 = s[19],
           a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23], a24 = s[24];
  uint64_t e00, e01, e02, e03, e04, e05, e06, e07, e08, e09, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19, e20, e21, e22, e23, e24;
  for (int r = 0; r < 24; r += 2) { KECCAK_ROUND(a, e, RC[r]); KECCAK_ROUND(e, a, RC[r + 1]); }
  s[0] = a00; s[1] = a01; s[2] = a02; s[3] = a03; s[4] = a04; s[5] = a05; s[6] = a06; s[7] = a07; s[8] = a08; s[9] = a09;
  s[10] = a10; s[11] = a11; s[12] = a12; s[13] = a13; s[14] = a14; s[15] = a15; s[16] = a16; s[17] = a17; s[18] = a18; s[19] = a19;
  s[20] = a20; s[21] = a21; s[22] = a22; s[23] = a23; s[24] = a24;
}
#undef KECCAK_ROUND

inline uint64_t load64(const uint8_t* p) noexcept {
  uint64_t v = 0;
  for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
  return v;
}
inline void store64(uint8_t* p, uint64_t v) noexcept { for (int i = 0; i < 8; ++i) { p[i] = (uint8_t)v; v >>= 8; } }
}  // namespace detail

class Hasher {
 public:
  Hasher() noexcept { reset(); }
  void reset() noexcept { std::memset(st_, 0, sizeof st_); pos_ = 0; }
  void update(const uint8_t* p, size_t n) noexcept {
    while (n) {
      size_t take = RATE - pos_; if (take > n) take = n;
      std::memcpy(buf_ + pos_, p, take); pos_ += take; p += take; n -= take;
      if (pos_ == RATE) { absorb(); pos_ = 0; }
    }
  }
  /// pad and squeeze 32 bytes; the hasher is reset afterwards so it can be reused
  void finish(uint8_t out[32]) noexcept {
    std::memset(buf_ + pos_, 0, RATE - pos_);
    buf_[pos_] ^= 0x01;             // Keccak's pad10*1: the 0x01 domain byte …
    buf_[RATE - 1] ^= 0x80;         // … and the final 1 bit, which may share the same byte
    absorb();
    for (int i = 0; i < 4; ++i) detail::store64(out + 8 * i, st_[i]);
    reset();
  }
 private:
  void absorb() noexcept {
    for (size_t i = 0; i < RATE / 8; ++i) st_[i] ^= detail::load64(buf_ + 8 * i);
    detail::f1600(st_);
  }
  uint64_t st_[25];
  uint8_t buf_[RATE];
  size_t pos_;
};

inline void hash256(const uint8_t* in, size_t n, uint8_t out[32]) noexcept { Hasher h; h.update(in, n); h.finish(out); }

}  // namespace keccak
