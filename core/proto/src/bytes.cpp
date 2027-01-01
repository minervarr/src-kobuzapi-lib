#include "kbproto/bytes.hpp"

#include <cstddef>

namespace kbproto {

void secure_wipe(Bytes &data) {
  if (!data.empty()) {
    volatile std::uint8_t *pointer = data.data();
    for (std::size_t i = 0; i < data.size(); ++i) {
      pointer[i] = 0;
    }
  }
  data.clear();
}

void secure_wipe(std::string &text) {
  if (!text.empty()) {
    volatile char *pointer = text.data();
    for (std::size_t i = 0; i < text.size(); ++i) {
      pointer[i] = 0;
    }
  }
  text.clear();
}

} // namespace kbproto
