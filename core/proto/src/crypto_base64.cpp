#include "kbproto/crypto.hpp"

#include <cctype>

#include "kbproto/error.hpp"

namespace kbproto {

Bytes from_hex(std::string_view hex) {
  if (hex.size() % 2 != 0) {
    throw Error(ErrorKind::Crypto, "hex string has odd length");
  }
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
      return c - 'A' + 10;
    }
    return -1;
  };
  Bytes out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int hi = nibble(hex[i]);
    const int lo = nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      throw Error(ErrorKind::Crypto, "invalid hex character");
    }
    out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::string base64url_encode(ByteView data, bool padding) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 3 <= data.size()) {
    const std::uint32_t group = (static_cast<std::uint32_t>(data[i]) << 16) |
                                (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                                static_cast<std::uint32_t>(data[i + 2]);
    out.push_back(kAlphabet[(group >> 18) & 0x3f]);
    out.push_back(kAlphabet[(group >> 12) & 0x3f]);
    out.push_back(kAlphabet[(group >> 6) & 0x3f]);
    out.push_back(kAlphabet[group & 0x3f]);
    i += 3;
  }
  const std::size_t remaining = data.size() - i;
  if (remaining == 1) {
    const std::uint32_t group = static_cast<std::uint32_t>(data[i]) << 16;
    out.push_back(kAlphabet[(group >> 18) & 0x3f]);
    out.push_back(kAlphabet[(group >> 12) & 0x3f]);
    if (padding) {
      out.append("==");
    }
  } else if (remaining == 2) {
    const std::uint32_t group = (static_cast<std::uint32_t>(data[i]) << 16) |
                                (static_cast<std::uint32_t>(data[i + 1]) << 8);
    out.push_back(kAlphabet[(group >> 18) & 0x3f]);
    out.push_back(kAlphabet[(group >> 12) & 0x3f]);
    out.push_back(kAlphabet[(group >> 6) & 0x3f]);
    if (padding) {
      out.push_back('=');
    }
  }
  return out;
}

Bytes base64url_decode(std::string_view text) {
  auto value = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') {
      return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
      return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
      return c - '0' + 52;
    }
    if (c == '-' || c == '+') {
      return 62;
    }
    if (c == '_' || c == '/') {
      return 63;
    }
    return -1;
  };

  std::string clean;
  clean.reserve(text.size());
  for (char c : text) {
    if (std::isspace(static_cast<unsigned char>(c)) != 0) {
      continue;
    }
    clean.push_back(c);
  }
  std::size_t padding = 0;
  while (!clean.empty() && clean.back() == '=') {
    clean.pop_back();
    ++padding;
  }
  if (clean.size() % 4 == 1) {
    throw Error(ErrorKind::Crypto, "invalid base64 length");
  }
  if (padding > 2 || (padding > 0 && (clean.size() + padding) % 4 != 0)) {
    throw Error(ErrorKind::Crypto, "invalid base64 padding");
  }

  Bytes out;
  out.reserve((clean.size() * 3) / 4);
  std::size_t i = 0;
  while (i + 4 <= clean.size()) {
    int v[4];
    for (int j = 0; j < 4; ++j) {
      v[j] = value(clean[i + static_cast<std::size_t>(j)]);
      if (v[j] < 0) {
        throw Error(ErrorKind::Crypto, "invalid base64 character");
      }
    }
    const std::uint32_t group = (static_cast<std::uint32_t>(v[0]) << 18) |
                                (static_cast<std::uint32_t>(v[1]) << 12) |
                                (static_cast<std::uint32_t>(v[2]) << 6) |
                                static_cast<std::uint32_t>(v[3]);
    out.push_back(static_cast<std::uint8_t>((group >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((group >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(group & 0xff));
    i += 4;
  }
  const std::size_t remaining = clean.size() - i;
  if (remaining == 1) {
    throw Error(ErrorKind::Crypto, "invalid base64 trailing data");
  }
  if (remaining == 2) {
    const int v0 = value(clean[i]);
    const int v1 = value(clean[i + 1]);
    if (v0 < 0 || v1 < 0) {
      throw Error(ErrorKind::Crypto, "invalid base64 character");
    }
    out.push_back(
        static_cast<std::uint8_t>(((static_cast<std::uint32_t>(v0) << 2) |
                                   (static_cast<std::uint32_t>(v1) >> 4)) &
                                  0xff));
  } else if (remaining == 3) {
    const int v0 = value(clean[i]);
    const int v1 = value(clean[i + 1]);
    const int v2 = value(clean[i + 2]);
    if (v0 < 0 || v1 < 0 || v2 < 0) {
      throw Error(ErrorKind::Crypto, "invalid base64 character");
    }
    const std::uint32_t group = (static_cast<std::uint32_t>(v0) << 12) |
                                (static_cast<std::uint32_t>(v1) << 6) |
                                static_cast<std::uint32_t>(v2);
    out.push_back(static_cast<std::uint8_t>((group >> 10) & 0xff));
    out.push_back(static_cast<std::uint8_t>((group >> 2) & 0xff));
  }
  return out;
}

} // namespace kbproto
