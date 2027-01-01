#pragma once

// Qobuz request signing for the current application generation.
//
// Canonical string: decoded path without leading slash + sorted decoded
// key/value pairs (query plus form fields for POST; query names deduplicated
// keeping the first value) + decimal epoch timestamp + app secret. The MD5 is
// lowercase hex. app_id, request_ts and request_sig are added to the query
// after signing; app_id is never part of the canonical string.

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arc/hash.hh"

namespace kb {

inline std::string percent_encode(std::string_view decoded, bool plus_for_space = false) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    auto is_unreserved = [](unsigned char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
    };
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

inline std::string percent_decode(std::string_view encoded, bool plus_as_space = false) {
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(encoded.size());
    for (std::size_t i = 0; i < encoded.size(); ++i) {
        const char c = encoded[i];
        if (c == '%') {
            if (i + 2 >= encoded.size()) return out; // tolerant, like URLDecoder
            const int hi = nibble(encoded[i + 1]);
            const int lo = nibble(encoded[i + 2]);
            if (hi < 0 || lo < 0) return out;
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

inline bool is_https_url(std::string_view url) {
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
        if (c <= 0x20 || c == 0x7f) return false;
    }
    return true;
}

// Joins decoded path segments after the API base prefix without slashes.
inline std::string signing_path(std::string_view endpoint) {
    std::string path;
    std::size_t start = 0;
    while (start <= endpoint.size()) {
        const std::size_t slash = endpoint.find('/', start);
        const std::size_t end =
            slash == std::string_view::npos ? endpoint.size() : slash;
        if (end > start) {
            path += percent_decode(endpoint.substr(start, end - start), false);
        }
        if (slash == std::string_view::npos) break;
        start = slash + 1;
    }
    return path;
}

using Params = std::vector<std::pair<std::string, std::string>>;

inline std::string canonical_signing_string(
    std::string_view method, std::string_view endpoint,
    const Params &query, const Params &form, std::int64_t timestamp_seconds,
    std::string_view app_secret) {
    std::string canonical = signing_path(endpoint);
    std::vector<std::string> parts;
    std::set<std::string> seen_query_names;
    for (const auto &item : query) {
        if (!seen_query_names.insert(item.first).second) continue;
        parts.push_back(item.first + item.second);
    }
    std::string upper_method(method);
    std::transform(upper_method.begin(), upper_method.end(), upper_method.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    if (upper_method == "POST") {
        for (const auto &item : form) parts.push_back(item.first + item.second);
    }
    std::sort(parts.begin(), parts.end());
    for (const auto &part : parts) canonical += part;
    canonical += std::to_string(timestamp_seconds);
    canonical.append(app_secret.data(), app_secret.size());
    return canonical;
}

inline std::string compute_request_signature(
    std::string_view method, std::string_view endpoint,
    const Params &query, const Params &form, std::int64_t timestamp_seconds,
    std::string_view app_secret) {
    return arc::md5_hex(canonical_signing_string(method, endpoint, query, form,
                                                 timestamp_seconds, app_secret));
}

// Legacy convenience for callers that only have flat query parameters and do
// not need a custom timestamp. The timestamp is taken from the current clock
// by the caller in the request layer; this overload uses the canonical signing
// string with timestamp 0. Prefer compute_request_signature().
inline std::string sign_request(const std::string &method,
                                const std::string &endpoint,
                                Params &params,
                                const std::string &app_secret) {
    return compute_request_signature(method, endpoint, params, {}, 0, app_secret);
}

} // namespace kb
