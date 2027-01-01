#include "kbproto/crypto.hpp"

#include <array>
#include <cstring>

#include "kbproto/error.hpp"

namespace kbproto {
namespace {

inline std::uint32_t rotr(std::uint32_t value, int count) {
  return (value >> count) | (value << (32 - count));
}

void sha256_transform(std::array<std::uint32_t, 8> &state,
                      const std::uint8_t *block) {
  static constexpr std::array<std::uint32_t, 64> k = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
      0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
      0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
      0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
      0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
      0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

  std::array<std::uint32_t, 64> w{};
  for (std::size_t i = 0; i < 16; ++i) {
    w[i] = (static_cast<std::uint32_t>(block[4 * i]) << 24) |
           (static_cast<std::uint32_t>(block[4 * i + 1]) << 16) |
           (static_cast<std::uint32_t>(block[4 * i + 2]) << 8) |
           static_cast<std::uint32_t>(block[4 * i + 3]);
  }
  for (std::size_t i = 16; i < 64; ++i) {
    const std::uint32_t s0 =
        rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
    const std::uint32_t s1 =
        rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  std::uint32_t a = state[0];
  std::uint32_t b = state[1];
  std::uint32_t c = state[2];
  std::uint32_t d = state[3];
  std::uint32_t e = state[4];
  std::uint32_t f = state[5];
  std::uint32_t g = state[6];
  std::uint32_t h = state[7];
  for (std::size_t i = 0; i < 64; ++i) {
    const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    const std::uint32_t ch = (e & f) ^ (~e & g);
    const std::uint32_t temp1 = h + s1 + ch + k[i] + w[i];
    const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const std::uint32_t temp2 = s0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

} // namespace

Bytes sha256(ByteView data) {
  std::array<std::uint32_t, 8> state = {0x6a09e667, 0xbb67ae85, 0x3c6ef372,
                                        0xa54ff53a, 0x510e527f, 0x9b05688c,
                                        0x1f83d9ab, 0x5be0cd19};
  Bytes padded(data.begin(), data.end());
  const std::uint64_t bit_length =
      static_cast<std::uint64_t>(padded.size()) * 8ULL;
  padded.push_back(0x80);
  while (padded.size() % 64 != 56) {
    padded.push_back(0);
  }
  for (int i = 7; i >= 0; --i) {
    padded.push_back(static_cast<std::uint8_t>((bit_length >> (8 * i)) & 0xff));
  }
  for (std::size_t offset = 0; offset < padded.size(); offset += 64) {
    sha256_transform(state, padded.data() + offset);
  }
  Bytes out;
  out.reserve(32);
  for (std::uint32_t word : state) {
    out.push_back(static_cast<std::uint8_t>((word >> 24) & 0xff));
    out.push_back(static_cast<std::uint8_t>((word >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((word >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(word & 0xff));
  }
  return out;
}

Bytes hmac_sha256(ByteView key, ByteView data) {
  constexpr std::size_t kBlockSize = 64;
  Bytes normalized;
  if (key.size() > kBlockSize) {
    Bytes hashed = sha256(key);
    normalized.assign(hashed.begin(), hashed.end());
    secure_wipe(hashed);
  } else {
    normalized.assign(key.begin(), key.end());
  }
  normalized.resize(kBlockSize, 0);
  Bytes inner;
  inner.reserve(kBlockSize + data.size());
  Bytes outer;
  outer.reserve(kBlockSize + 32);
  for (std::size_t i = 0; i < kBlockSize; ++i) {
    inner.push_back(static_cast<std::uint8_t>(normalized[i] ^ 0x36));
    outer.push_back(static_cast<std::uint8_t>(normalized[i] ^ 0x5c));
  }
  inner.insert(inner.end(), data.begin(), data.end());
  Bytes inner_hash = sha256(view(inner));
  outer.insert(outer.end(), inner_hash.begin(), inner_hash.end());
  Bytes result = sha256(view(outer));
  secure_wipe(normalized);
  secure_wipe(inner);
  secure_wipe(outer);
  secure_wipe(inner_hash);
  return result;
}

Bytes hkdf_sha256(ByteView salt, ByteView ikm, ByteView info,
                  std::size_t output_length) {
  if (output_length > 255 * 32) {
    throw Error(ErrorKind::InvalidArgument, "HKDF output length is too large");
  }
  Bytes actual_salt;
  if (salt.empty()) {
    actual_salt.assign(32, 0);
  } else {
    actual_salt.assign(salt.begin(), salt.end());
  }
  Bytes prk = hmac_sha256(view(actual_salt), ikm);
  Bytes okm;
  okm.reserve(output_length);
  Bytes previous;
  for (std::size_t counter = 1; okm.size() < output_length; ++counter) {
    Bytes input;
    input.reserve(previous.size() + info.size() + 1);
    input.insert(input.end(), previous.begin(), previous.end());
    input.insert(input.end(), info.begin(), info.end());
    input.push_back(static_cast<std::uint8_t>(counter));
    Bytes next = hmac_sha256(view(prk), view(input));
    secure_wipe(input);
    secure_wipe(previous);
    previous = std::move(next);
    const std::size_t remaining = output_length - okm.size();
    const std::size_t take =
        remaining < previous.size() ? remaining : previous.size();
    okm.insert(okm.end(), previous.begin(),
               previous.begin() + static_cast<std::ptrdiff_t>(take));
  }
  secure_wipe(prk);
  secure_wipe(previous);
  return okm;
}

} // namespace kbproto
