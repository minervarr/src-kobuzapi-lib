#include "kbproto/http.hpp"

#include <algorithm>
#include <cctype>

namespace kbproto {

const std::string *
find_header(const std::vector<std::pair<std::string, std::string>> &headers,
            std::string_view name) {
  auto equals_ignore_case = [](std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
      return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
      if (std::tolower(static_cast<unsigned char>(a[i])) !=
          std::tolower(static_cast<unsigned char>(b[i]))) {
        return false;
      }
    }
    return true;
  };
  for (const auto &header : headers) {
    if (equals_ignore_case(header.first, name)) {
      return &header.second;
    }
  }
  return nullptr;
}

} // namespace kbproto
