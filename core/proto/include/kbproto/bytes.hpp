#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <iosfwd>
#include <string>
#include <string_view>
#include <vector>

namespace kbproto {

using Bytes = std::vector<std::uint8_t>;

// libc++ (Android) does not provide std::char_traits<unsigned char>, so
// basic_string_view<std::uint8_t> needs an explicit byte traits type to stay
// portable across libstdc++ and libc++.
struct ByteTraits {
  using char_type = std::uint8_t;
  using int_type = std::uint32_t;
  using off_type = std::ptrdiff_t;
  using pos_type = std::streampos;
  using state_type = std::mbstate_t;

  static constexpr void assign(char_type &left,
                               const char_type &right) noexcept {
    left = right;
  }
  static char_type *assign(char_type *out, std::size_t count,
                           char_type value) noexcept {
    for (std::size_t i = 0; i < count; ++i) {
      out[i] = value;
    }
    return out;
  }
  static constexpr bool eq(char_type left, char_type right) noexcept {
    return left == right;
  }
  static constexpr bool lt(char_type left, char_type right) noexcept {
    return left < right;
  }
  static constexpr int compare(const char_type *left, const char_type *right,
                               std::size_t count) noexcept {
    for (std::size_t i = 0; i < count; ++i) {
      if (left[i] < right[i]) {
        return -1;
      }
      if (right[i] < left[i]) {
        return 1;
      }
    }
    return 0;
  }
  static constexpr std::size_t length(const char_type *text) noexcept {
    std::size_t count = 0;
    while (text[count] != 0) {
      ++count;
    }
    return count;
  }
  static constexpr const char_type *find(const char_type *text,
                                         std::size_t count,
                                         const char_type &value) noexcept {
    for (std::size_t i = 0; i < count; ++i) {
      if (eq(text[i], value)) {
        return text + i;
      }
    }
    return nullptr;
  }
  static char_type *move(char_type *out, const char_type *in,
                         std::size_t count) noexcept {
    return static_cast<char_type *>(std::memmove(out, in, count));
  }
  static char_type *copy(char_type *out, const char_type *in,
                         std::size_t count) noexcept {
    return static_cast<char_type *>(std::memcpy(out, in, count));
  }
  static constexpr int_type not_eof(int_type value) noexcept {
    return eq_int_type(value, eof()) ? int_type(0) : value;
  }
  static constexpr char_type to_char_type(int_type value) noexcept {
    return static_cast<char_type>(value);
  }
  static constexpr int_type to_int_type(char_type value) noexcept {
    return static_cast<int_type>(value);
  }
  static constexpr bool eq_int_type(int_type left, int_type right) noexcept {
    return left == right;
  }
  static constexpr int_type eof() noexcept { return ~int_type(0); }
};

using ByteView = std::basic_string_view<std::uint8_t, ByteTraits>;

inline ByteView view(const Bytes &bytes) {
  return ByteView(bytes.data(), bytes.size());
}

inline ByteView view(std::string_view text) {
  return ByteView(reinterpret_cast<const std::uint8_t *>(text.data()),
                  text.size());
}

template <std::size_t N>
inline ByteView view(const std::array<std::uint8_t, N> &bytes) {
  return ByteView(bytes.data(), bytes.size());
}

inline Bytes copy_bytes(ByteView data) {
  return Bytes(data.begin(), data.end());
}

inline Bytes bytes_from_string(std::string_view text) {
  return Bytes(text.begin(), text.end());
}

inline std::string string_from_bytes(ByteView data) {
  return std::string(reinterpret_cast<const char *>(data.data()), data.size());
}

inline std::string to_hex(ByteView data) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.resize(data.size() * 2);
  for (std::size_t i = 0; i < data.size(); ++i) {
    const auto byte = data[i];
    out[2 * i] = kDigits[byte >> 4];
    out[2 * i + 1] = kDigits[byte & 0x0f];
  }
  return out;
}

inline std::string to_hex(const Bytes &data) { return to_hex(view(data)); }

Bytes from_hex(std::string_view hex);

// Best-effort overwrite of sensitive buffers before clearing. The compiler is
// prevented from optimizing the writes away by using volatile stores. This
// does not protect against copies already made elsewhere, swap/core dumps or
// process-level inspection.
void secure_wipe(Bytes &data);
void secure_wipe(std::string &text);

} // namespace kbproto
