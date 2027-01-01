#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace kbproto {

struct NameValue {
  std::string name;
  std::string value;
};

std::string percent_encode(std::string_view decoded,
                           bool plus_for_space = false);
std::string percent_decode(std::string_view encoded,
                           bool plus_as_space = false);

std::string encode_query_pairs(const std::vector<NameValue> &pairs);
std::string encode_form_pairs(const std::vector<NameValue> &pairs);

// Requires the https:// scheme, a non-empty host, and no ASCII control or
// whitespace characters.
bool is_https_url(std::string_view url);

// Joins the decoded path segments after the API base prefix without slashes.
std::string signing_path(std::string_view endpoint);

// All NameValue values are logical, decoded strings. Query names are
// deduplicated keeping the first value; form entries are used only for POST.
std::string canonical_signing_string(std::string_view method,
                                     std::string_view endpoint,
                                     const std::vector<NameValue> &query,
                                     const std::vector<NameValue> &form,
                                     std::int64_t timestamp_seconds,
                                     std::string_view app_secret);

std::string compute_request_signature(std::string_view method,
                                      std::string_view endpoint,
                                      const std::vector<NameValue> &query,
                                      const std::vector<NameValue> &form,
                                      std::int64_t timestamp_seconds,
                                      std::string_view app_secret);

} // namespace kbproto
