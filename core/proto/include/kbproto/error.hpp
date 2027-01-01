#pragma once

#include <stdexcept>
#include <string>
#include <utility>

namespace kbproto {

enum class ErrorKind {
  Configuration,
  InvalidArgument,
  Transport,
  Http,
  Api,
  Json,
  Crypto,
  InvalidCredentials,
  ExpiredRequest,
  UserAuthRequired,
  AccessTokenExpired,
  SessionAuthRequired,
  RefreshTokenInvalid,
  MalformedResponse,
  UnsupportedMedia,
};

class Error : public std::runtime_error {
public:
  Error(ErrorKind kind, std::string message, int http_status = 0,
        std::string code = {})
      : std::runtime_error(std::move(message)), kind_(kind),
        http_status_(http_status), code_(std::move(code)) {}

  ErrorKind kind() const noexcept { return kind_; }
  int http_status() const noexcept { return http_status_; }
  const std::string &code() const noexcept { return code_; }

private:
  ErrorKind kind_;
  int http_status_;
  std::string code_;
};

} // namespace kbproto
