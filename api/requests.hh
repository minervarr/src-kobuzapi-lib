#pragma once

// Low-level request helpers kept for callers that drive the HTTP client
// directly (for example Streamer's album/artist extras) plus the shared
// response/error mapping. QobuzApiService itself uses the modern OAuth/session
// client in core/proto.

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "arc/http.hh"
#include "../core/errors.hh"
#include "../core/json.hh"
#include "../core/signing.hh"

namespace kb::api {

using Params = std::vector<std::pair<std::string, std::string>>;

// Application credentials and user access token for signed API requests.
struct RequestAuth {
    std::string app_id;
    std::string app_secret;
    std::string user_auth_token;
};

// Global API rate limit; 0 = unlimited (rely on 429 backoff).
void set_requests_per_minute(uint32_t rpm);

// Current Unix timestamp string for request signing.
std::string timestamp();

// Truncates with ellipsis (error-message contexts).
std::string truncate(const std::string &s, size_t max_len);

// Builds base_url + endpoint + ?query using RFC 3986 percent encoding.
std::string build_url_with_params(const std::string &base_url,
                                  const std::string &endpoint,
                                  const Params &params);

// Status-handling part of response parsing: success -> body; 404 ->
// ResourceNotFound; 401/403 -> Authentication; 429 -> RateLimit; other errors
// -> ApiErrorResponse (decoding the API's JSON error body when present).
Result<std::string> handle_response(const arc::HttpResponse &response,
                                    const std::string &endpoint);

// Signed GET with strong-auth signing (current canonical algorithm),
// Authorization: Bearer, optional throttle and 429 backoff.
Result<std::string> signed_get_raw(const arc::HttpClient &client,
                                   const std::string &base_url,
                                   const std::string &endpoint, Params params,
                                   const RequestAuth &auth);

// Unsigned POST form (kept for compatibility with legacy callers).
Result<std::string> post_raw(const arc::HttpClient &client,
                             const std::string &base_url,
                             const std::string &endpoint, Params params,
                             const std::string &app_id,
                             const std::string &user_auth_token);

// Signed POST form (canonical signature includes form fields).
Result<std::string> signed_post_raw(const arc::HttpClient &client,
                                    const std::string &base_url,
                                    const std::string &endpoint, Params params,
                                    const RequestAuth &auth);

// Legacy direct-file endpoint wrapper. Prefer QobuzApiService::get_media_file()
// and the modern downloader: the current API serves encrypted DASH media.
Result<FileUrl> get_track_file_url_raw(const arc::HttpClient &client,
                                       const std::string &base_url,
                                       const RequestAuth &auth,
                                       std::int64_t track_id, int format_id);

template <typename T>
Result<T> signed_get(const arc::HttpClient &client, const std::string &base_url,
                     const std::string &endpoint, Params params,
                     const RequestAuth &auth) {
    auto raw = signed_get_raw(client, base_url, endpoint, std::move(params), auth);
    if (!raw.ok()) return raw.error();
    return parse_json<T>(raw.value());
}

template <typename T>
Result<T> post(const arc::HttpClient &client, const std::string &base_url,
               const std::string &endpoint, Params params,
               const std::string &app_id, const std::string &user_auth_token) {
    auto raw = post_raw(client, base_url, endpoint, std::move(params), app_id,
                        user_auth_token);
    if (!raw.ok()) return raw.error();
    return parse_json<T>(raw.value());
}

template <typename T>
Result<T> signed_post(const arc::HttpClient &client,
                      const std::string &base_url,
                      const std::string &endpoint, Params params,
                      const RequestAuth &auth) {
    auto raw = signed_post_raw(client, base_url, endpoint, std::move(params), auth);
    if (!raw.ok()) return raw.error();
    return parse_json<T>(raw.value());
}

} // namespace kb::api
