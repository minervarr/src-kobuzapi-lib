#pragma once

#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kbproto {

struct HttpRequest {
  std::string method;
  std::string url;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
};

struct HttpResponse {
  int status = 0;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
};

class Transport {
public:
  virtual ~Transport() = default;
  virtual HttpResponse execute(const HttpRequest &request) = 0;
};

const std::string *
find_header(const std::vector<std::pair<std::string, std::string>> &headers,
            std::string_view name);

} // namespace kbproto
