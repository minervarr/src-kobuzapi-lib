#pragma once

// Small libcurl transport with explicit safety limits: HTTPS-only requests
// and redirects, a bounded redirect count, bounded response size, total
// request timeout, connect timeout, optional CA bundle and a shared DNS/TLS/
// connection cache for concurrent requests. Used by the modern protocol core
// and CDN helpers; the legacy arc::HttpClient facade remains for source
// compatibility with existing consumers.

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "arc/http.hh"
#include "../core/errors.hh"

namespace kb {

class CurlHttpClient {
public:
    struct Options {
        std::string ca_bundle_path;
        std::string user_agent;
        std::vector<std::string> default_headers;
        long connect_timeout_ms = 10000;
        long timeout_ms = 60000;
        long max_redirects = 5;
        uint64_t max_response_bytes = 64ull * 1024 * 1024;
    };

    explicit CurlHttpClient(Options options);
    ~CurlHttpClient();
    CurlHttpClient(CurlHttpClient &&) noexcept;
    CurlHttpClient &operator=(CurlHttpClient &&) noexcept;
    CurlHttpClient(const CurlHttpClient &) = delete;
    CurlHttpClient &operator=(const CurlHttpClient &) = delete;

    // method is GET or POST; url must be https; headers are "Name: value";
    // body is sent verbatim for POST. HTTP error statuses are returned as a
    // normal response (status/body), transport failures as Error. When cancel
    // is non-null the transfer is aborted as soon as it becomes true and
    // ErrorCode::Canceled is returned.
    Result<arc::HttpResponse> request(
        const std::string &method, const std::string &url,
        const std::vector<std::string> &headers, const std::string &body,
        const std::atomic<bool> *cancel = nullptr) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace kb
