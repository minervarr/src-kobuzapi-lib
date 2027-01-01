#include "kbproto/json.hpp"

#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <sstream>
#include <string_view>
#include <utility>

#include "kbproto/error.hpp"

namespace kbproto {
namespace {

constexpr std::size_t kMaxJsonBytes = 64U * 1024U * 1024U;
constexpr std::size_t kMaxJsonDepth = 256;

struct DepthGuard {
  std::size_t &depth;
  ~DepthGuard() { --depth; }
};

void append_utf8(std::string &out, std::uint32_t codepoint) {
  if (codepoint <= 0x7f) {
    out.push_back(static_cast<char>(codepoint));
  } else if (codepoint <= 0x7ff) {
    out.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
    out.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
  } else if (codepoint <= 0xffff) {
    out.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
    out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
  } else {
    out.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
    out.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
  }
}

class Parser {
public:
  explicit Parser(std::string_view text) : text_(text) {}

  Json parse() {
    skip_whitespace();
    Json value = parse_value();
    skip_whitespace();
    if (pos_ != text_.size()) {
      fail("trailing characters after JSON value");
    }
    return value;
  }

private:
  [[noreturn]] void fail(const std::string &message) const {
    throw Error(ErrorKind::Json, message + " at byte " + std::to_string(pos_));
  }

  void skip_whitespace() {
    while (pos_ < text_.size()) {
      const char c = text_[pos_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  char peek() const {
    if (pos_ >= text_.size()) {
      throw Error(ErrorKind::Json, "unexpected end of JSON input");
    }
    return text_[pos_];
  }

  bool consume(char expected) {
    if (pos_ < text_.size() && text_[pos_] == expected) {
      ++pos_;
      return true;
    }
    return false;
  }

  void expect(char expected) {
    if (!consume(expected)) {
      fail(std::string("expected '") + expected + "'");
    }
  }

  Json parse_value() {
    skip_whitespace();
    const char c = peek();
    if (c == '{') {
      return parse_object();
    }
    if (c == '[') {
      return parse_array();
    }
    if (c == '"') {
      return Json(parse_string());
    }
    if (c == 't') {
      expect_literal("true");
      return Json(true);
    }
    if (c == 'f') {
      expect_literal("false");
      return Json(false);
    }
    if (c == 'n') {
      expect_literal("null");
      return Json();
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return parse_number();
    }
    fail("unexpected character in JSON value");
  }

  void expect_literal(std::string_view literal) {
    if (text_.substr(pos_, literal.size()) != literal) {
      fail("invalid JSON literal");
    }
    pos_ += literal.size();
  }

  Json parse_object() {
    if (depth_ >= kMaxJsonDepth) {
      fail("JSON nesting is too deep");
    }
    ++depth_;
    DepthGuard guard{depth_};
    expect('{');
    Json::Object object;
    skip_whitespace();
    if (consume('}')) {
      return Json(std::move(object));
    }
    while (true) {
      skip_whitespace();
      if (peek() != '"') {
        fail("expected object key string");
      }
      std::string key = parse_string();
      skip_whitespace();
      expect(':');
      Json value = parse_value();
      object[std::move(key)] = std::move(value);
      skip_whitespace();
      if (consume('}')) {
        break;
      }
      expect(',');
    }
    return Json(std::move(object));
  }

  Json parse_array() {
    if (depth_ >= kMaxJsonDepth) {
      fail("JSON nesting is too deep");
    }
    ++depth_;
    DepthGuard guard{depth_};
    expect('[');
    Json::Array array;
    skip_whitespace();
    if (consume(']')) {
      return Json(std::move(array));
    }
    while (true) {
      array.push_back(parse_value());
      skip_whitespace();
      if (consume(']')) {
        break;
      }
      expect(',');
    }
    return Json(std::move(array));
  }

  std::uint32_t parse_hex4() {
    if (pos_ + 4 > text_.size()) {
      fail("truncated unicode escape");
    }
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = text_[pos_++];
      int digit = -1;
      if (c >= '0' && c <= '9') {
        digit = c - '0';
      } else if (c >= 'a' && c <= 'f') {
        digit = c - 'a' + 10;
      } else if (c >= 'A' && c <= 'F') {
        digit = c - 'A' + 10;
      }
      if (digit < 0) {
        fail("invalid unicode escape");
      }
      value = (value << 4) | static_cast<std::uint32_t>(digit);
    }
    return value;
  }

  std::string parse_string() {
    expect('"');
    std::string out;
    while (true) {
      if (pos_ >= text_.size()) {
        fail("unterminated string");
      }
      const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
      if (c == '"') {
        break;
      }
      if (c == '\\') {
        if (pos_ >= text_.size()) {
          fail("unterminated escape sequence");
        }
        const char escape = text_[pos_++];
        switch (escape) {
        case '"':
          out.push_back('"');
          break;
        case '\\':
          out.push_back('\\');
          break;
        case '/':
          out.push_back('/');
          break;
        case 'b':
          out.push_back('\b');
          break;
        case 'f':
          out.push_back('\f');
          break;
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case 'u': {
          std::uint32_t codepoint = parse_hex4();
          if (codepoint >= 0xd800 && codepoint <= 0xdbff) {
            if (pos_ + 2 > text_.size() || text_[pos_] != '\\' ||
                text_[pos_ + 1] != 'u') {
              fail("unpaired high surrogate");
            }
            pos_ += 2;
            const std::uint32_t low = parse_hex4();
            if (low < 0xdc00 || low > 0xdfff) {
              fail("invalid low surrogate");
            }
            codepoint = 0x10000 + ((codepoint - 0xd800) << 10) + (low - 0xdc00);
          } else if (codepoint >= 0xdc00 && codepoint <= 0xdfff) {
            fail("unpaired low surrogate");
          }
          append_utf8(out, codepoint);
          break;
        }
        default:
          fail("invalid escape sequence");
        }
      } else if (c < 0x20) {
        fail("unescaped control character in string");
      } else {
        out.push_back(static_cast<char>(c));
      }
    }
    return out;
  }

  Json parse_number() {
    const std::size_t start = pos_;
    bool is_integer = true;
    if (consume('-')) {
      // sign consumed
    }
    if (pos_ >= text_.size()) {
      fail("invalid number");
    }
    if (text_[pos_] == '0') {
      ++pos_;
    } else if (text_[pos_] >= '1' && text_[pos_] <= '9') {
      while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
        ++pos_;
      }
    } else {
      fail("invalid number");
    }
    if (pos_ < text_.size() && text_[pos_] == '.') {
      is_integer = false;
      ++pos_;
      if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
        fail("invalid fractional number");
      }
      while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
        ++pos_;
      }
    }
    if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
      is_integer = false;
      ++pos_;
      if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) {
        ++pos_;
      }
      if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
        fail("invalid exponent");
      }
      while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
        ++pos_;
      }
    }
    const std::string token(text_.substr(start, pos_ - start));
    if (is_integer) {
      errno = 0;
      char *end = nullptr;
      const long long value = std::strtoll(token.c_str(), &end, 10);
      if (errno == 0 && end != nullptr && *end == '\0') {
        return Json(static_cast<std::int64_t>(value));
      }
    }
    errno = 0;
    char *end = nullptr;
    const double value = std::strtod(token.c_str(), &end);
    if (errno != 0 || end == nullptr || *end != '\0' || !std::isfinite(value)) {
      fail("invalid number");
    }
    return Json(value);
  }

  std::string_view text_;
  std::size_t pos_ = 0;
  std::size_t depth_ = 0;
};

void append_escaped(std::string &out, std::string_view text) {
  static constexpr char kHex[] = "0123456789abcdef";
  out.push_back('"');
  for (unsigned char c : text) {
    switch (c) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\b':
      out += "\\b";
      break;
    case '\f':
      out += "\\f";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
    default:
      if (c < 0x20) {
        out += "\\u00";
        out.push_back(kHex[c >> 4]);
        out.push_back(kHex[c & 0x0f]);
      } else {
        out.push_back(static_cast<char>(c));
      }
      break;
    }
  }
  out.push_back('"');
}

void dump_value(std::string &out, const Json &value) {
  switch (value.type()) {
  case Json::Type::Null:
    out += "null";
    break;
  case Json::Type::Bool:
    out += value.as_bool() ? "true" : "false";
    break;
  case Json::Type::Number: {
    try {
      out += std::to_string(value.as_int64());
    } catch (const Error &) {
      std::ostringstream number;
      number.precision(17);
      number << value.as_double();
      out += number.str();
    }
    break;
  }
  case Json::Type::String:
    append_escaped(out, value.as_string());
    break;
  case Json::Type::Array: {
    out.push_back('[');
    const auto &array = value.as_array();
    for (std::size_t i = 0; i < array.size(); ++i) {
      if (i != 0) {
        out.push_back(',');
      }
      dump_value(out, array[i]);
    }
    out.push_back(']');
    break;
  }
  case Json::Type::Object: {
    out.push_back('{');
    bool first = true;
    for (const auto &[key, child] : value.as_object()) {
      if (!first) {
        out.push_back(',');
      }
      first = false;
      append_escaped(out, key);
      out.push_back(':');
      dump_value(out, child);
    }
    out.push_back('}');
    break;
  }
  }
}

} // namespace

Json::Json() = default;
Json::Json(std::nullptr_t) : type_(Type::Null) {}
Json::Json(bool value) : type_(Type::Bool), bool_(value) {}
Json::Json(int value)
    : type_(Type::Number), integer_(true), int64_(value), number_(value) {}
Json::Json(std::int64_t value)
    : type_(Type::Number), integer_(true), int64_(value),
      number_(static_cast<double>(value)) {}
Json::Json(double value)
    : type_(Type::Number), integer_(false), number_(value) {}
Json::Json(std::string value)
    : type_(Type::String), string_(std::move(value)) {}
Json::Json(const char *value) : type_(Type::String), string_(value) {}
Json::Json(Array value) : type_(Type::Array), array_(std::move(value)) {}
Json::Json(Object value) : type_(Type::Object), object_(std::move(value)) {}

Json Json::parse(std::string_view text) {
  if (text.size() > kMaxJsonBytes) {
    throw Error(ErrorKind::Json, "JSON input is too large");
  }
  return Parser(text).parse();
}

std::string Json::dump() const {
  std::string out;
  dump_value(out, *this);
  return out;
}

bool Json::as_bool() const {
  if (type_ != Type::Bool) {
    throw Error(ErrorKind::Json, "JSON value is not a boolean");
  }
  return bool_;
}

std::int64_t Json::as_int64() const {
  if (type_ != Type::Number) {
    throw Error(ErrorKind::Json, "JSON value is not a number");
  }
  if (integer_) {
    return int64_;
  }
  if (std::floor(number_) != number_ ||
      number_ < static_cast<double>(std::numeric_limits<std::int64_t>::min()) ||
      number_ > static_cast<double>(std::numeric_limits<std::int64_t>::max())) {
    throw Error(ErrorKind::Json, "JSON number is not an int64");
  }
  return static_cast<std::int64_t>(number_);
}

double Json::as_double() const {
  if (type_ != Type::Number) {
    throw Error(ErrorKind::Json, "JSON value is not a number");
  }
  return integer_ ? static_cast<double>(int64_) : number_;
}

const std::string &Json::as_string() const {
  if (type_ != Type::String) {
    throw Error(ErrorKind::Json, "JSON value is not a string");
  }
  return string_;
}

const Json::Array &Json::as_array() const {
  if (type_ != Type::Array) {
    throw Error(ErrorKind::Json, "JSON value is not an array");
  }
  return array_;
}

const Json::Object &Json::as_object() const {
  if (type_ != Type::Object) {
    throw Error(ErrorKind::Json, "JSON value is not an object");
  }
  return object_;
}

bool Json::contains(std::string_view key) const {
  return type_ == Type::Object &&
         object_.find(std::string(key)) != object_.end();
}

const Json &Json::at(std::string_view key) const {
  if (type_ != Type::Object) {
    throw Error(ErrorKind::Json, "JSON value is not an object");
  }
  const auto it = object_.find(std::string(key));
  if (it == object_.end()) {
    throw Error(ErrorKind::Json, "missing JSON key: " + std::string(key));
  }
  return it->second;
}

const Json *Json::find(std::string_view key) const {
  if (type_ != Type::Object) {
    return nullptr;
  }
  const auto it = object_.find(std::string(key));
  return it == object_.end() ? nullptr : &it->second;
}

std::string Json::string_or(std::string_view key,
                            std::string_view fallback) const {
  const Json *value = find(key);
  if (value == nullptr || !value->is_string()) {
    return std::string(fallback);
  }
  return value->as_string();
}

std::int64_t Json::int64_or(std::string_view key, std::int64_t fallback) const {
  const Json *value = find(key);
  if (value == nullptr || !value->is_number()) {
    return fallback;
  }
  try {
    return value->as_int64();
  } catch (const Error &) {
    return fallback;
  }
}

} // namespace kbproto
