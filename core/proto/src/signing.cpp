#include "kbproto/signing.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <string>
#include <vector>

#include "kbproto/crypto.hpp"
#include "kbproto/error.hpp"

namespace kbproto {
namespace {

int hex_value(char c) {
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
}

bool is_unreserved(unsigned char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
}

std::string encode_pairs(const std::vector<NameValue> &pairs,
                         bool plus_for_space) {
  std::string out;
  for (std::size_t i = 0; i < pairs.size(); ++i) {
    if (i != 0) {
      out.push_back('&');
    }
    out += percent_encode(pairs[i].name, plus_for_space);
    out.push_back('=');
    out += percent_encode(pairs[i].value, plus_for_space);
  }
  return out;
}

} // namespace

std::string percent_encode(std::string_view decoded, bool plus_for_space) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(decoded.size());
  for (unsigned char c : decoded) {
    if (is_unreserved(c)) {
      out.push_back(static_cast<char>(c));
    } else if (plus_for_space && c == ' ') {
      out.push_back('+');
    } else {
      out.push_back('%');
      out.push_back(kHex[c >> 4]);
      out.push_back(kHex[c & 0x0f]);
    }
  }
  return out;
}

std::string percent_decode(std::string_view encoded, bool plus_as_space) {
  std::string out;
  out.reserve(encoded.size());
  for (std::size_t i = 0; i < encoded.size(); ++i) {
    const char c = encoded[i];
    if (c == '%') {
      if (i + 2 >= encoded.size()) {
        throw Error(ErrorKind::InvalidArgument,
                    "truncated percent escape in URL component");
      }
      const int hi = hex_value(encoded[i + 1]);
      const int lo = hex_value(encoded[i + 2]);
      if (hi < 0 || lo < 0) {
        throw Error(ErrorKind::InvalidArgument,
                    "invalid percent escape in URL component");
      }
      out.push_back(static_cast<char>((hi << 4) | lo));
      i += 2;
    } else if (plus_as_space && c == '+') {
      out.push_back(' ');
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string encode_query_pairs(const std::vector<NameValue> &pairs) {
  return encode_pairs(pairs, false);
}

std::string encode_form_pairs(const std::vector<NameValue> &pairs) {
  return encode_pairs(pairs, true);
}

bool is_https_url(std::string_view url) {
  static constexpr std::string_view kScheme = "https://";
  if (url.size() <= kScheme.size() ||
      url.compare(0, kScheme.size(), kScheme) != 0) {
    return false;
  }
  const std::string_view remainder = url.substr(kScheme.size());
  if (remainder.empty() || remainder.front() == '/' ||
      remainder.front() == '?' || remainder.front() == '#') {
    return false;
  }
  for (unsigned char c : remainder) {
    if (c <= 0x20 || c == 0x7f) {
      return false;
    }
  }
  return true;
}

std::string signing_path(std::string_view endpoint) {
  std::string path;
  std::size_t start = 0;
  while (start <= endpoint.size()) {
    const std::size_t slash = endpoint.find('/', start);
    const std::size_t end =
        slash == std::string_view::npos ? endpoint.size() : slash;
    if (end > start) {
      path += percent_decode(endpoint.substr(start, end - start), false);
    }
    if (slash == std::string_view::npos) {
      break;
    }
    start = slash + 1;
  }
  return path;
}

std::string canonical_signing_string(std::string_view method,
                                     std::string_view endpoint,
                                     const std::vector<NameValue> &query,
                                     const std::vector<NameValue> &form,
                                     std::int64_t timestamp_seconds,
                                     std::string_view app_secret) {
  std::string canonical = signing_path(endpoint);
  std::vector<std::string> parts;
  std::set<std::string> seen_query_names;
  for (const auto &item : query) {
    if (!seen_query_names.insert(item.name).second) {
      continue;
    }
    parts.push_back(item.name + item.value);
  }
  std::string upper_method(method);
  std::transform(
      upper_method.begin(), upper_method.end(), upper_method.begin(),
      [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  if (upper_method == "POST") {
    for (const auto &item : form) {
      parts.push_back(item.name + item.value);
    }
  }
  std::sort(parts.begin(), parts.end());
  for (const auto &part : parts) {
    canonical += part;
  }
  canonical += std::to_string(timestamp_seconds);
  canonical.append(app_secret.data(), app_secret.size());
  return canonical;
}

std::string compute_request_signature(std::string_view method,
                                      std::string_view endpoint,
                                      const std::vector<NameValue> &query,
                                      const std::vector<NameValue> &form,
                                      std::int64_t timestamp_seconds,
                                      std::string_view app_secret) {
  return md5_hex(canonical_signing_string(method, endpoint, query, form,
                                          timestamp_seconds, app_secret));
}

} // namespace kbproto
