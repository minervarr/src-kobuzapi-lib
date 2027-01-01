#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace kbproto {

class Json {
public:
  enum class Type { Null, Bool, Number, String, Array, Object };
  using Array = std::vector<Json>;
  using Object = std::map<std::string, Json>;

  Json();
  Json(std::nullptr_t);
  Json(bool value);
  Json(int value);
  Json(std::int64_t value);
  Json(double value);
  Json(std::string value);
  Json(const char *value);
  Json(Array value);
  Json(Object value);

  static Json parse(std::string_view text);
  std::string dump() const;

  Type type() const noexcept { return type_; }
  bool is_null() const noexcept { return type_ == Type::Null; }
  bool is_bool() const noexcept { return type_ == Type::Bool; }
  bool is_number() const noexcept { return type_ == Type::Number; }
  bool is_string() const noexcept { return type_ == Type::String; }
  bool is_array() const noexcept { return type_ == Type::Array; }
  bool is_object() const noexcept { return type_ == Type::Object; }

  bool as_bool() const;
  std::int64_t as_int64() const;
  double as_double() const;
  const std::string &as_string() const;
  const Array &as_array() const;
  const Object &as_object() const;

  bool contains(std::string_view key) const;
  const Json &at(std::string_view key) const;
  const Json *find(std::string_view key) const;
  std::string string_or(std::string_view key,
                        std::string_view fallback = {}) const;
  std::int64_t int64_or(std::string_view key, std::int64_t fallback = 0) const;

private:
  Type type_ = Type::Null;
  bool bool_ = false;
  bool integer_ = false;
  std::int64_t int64_ = 0;
  double number_ = 0.0;
  std::string string_;
  Array array_;
  Object object_;
};

} // namespace kbproto
