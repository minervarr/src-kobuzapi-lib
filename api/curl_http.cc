#include "curl_http.hh"

#include <array>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <utility>

#include <curl/curl.h>

#include "../core/signing.hh"

namespace kb {

namespace {

void ensure_global_init() {
    static std::once_flag once;
    std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

bool has_control(std::string_view text) {
    for (unsigned char c : text) {
        if (c < 0x20 || c == 0x7f) return true;
    }
    return false;
}

struct Capture {
    std::string body;
    uint64_t max_bytes = 0;
    bool overflow = false;
};

size_t write_callback(char *ptr, size_t size, size_t nmemb, void *userdata) {
    auto *capture = static_cast<Capture *>(userdata);
    const size_t incoming = size * nmemb;
    if (incoming > capture->max_bytes ||
        capture->body.size() > capture->max_bytes - incoming) {
        capture->overflow = true;
        return 0;
    }
    capture->body.append(ptr, incoming);
    return incoming;
}

int xferinfo_callback(void *userdata, curl_off_t, curl_off_t, curl_off_t,
                      curl_off_t) {
    const auto *cancel = static_cast<const std::atomic<bool> *>(userdata);
    return cancel && cancel->load(std::memory_order_relaxed) ? 1 : 0;
}

struct HeaderList {
    curl_slist *list = nullptr;
    ~HeaderList() {
        if (list) curl_slist_free_all(list);
    }
    bool append(const std::string &line) {
        curl_slist *next = curl_slist_append(list, line.c_str());
        if (!next) return false;
        list = next;
        return true;
    }
};

} // namespace

struct CurlHttpClient::Impl {
    Options options;
    CURLSH *share = nullptr;
    std::array<std::mutex, CURL_LOCK_DATA_LAST> locks;

    explicit Impl(Options opts) : options(std::move(opts)) {
        ensure_global_init();
        share = curl_share_init();
        if (!share) return;
        curl_share_setopt(share, CURLSHOPT_LOCKFUNC, &Impl::lock_cb);
        curl_share_setopt(share, CURLSHOPT_UNLOCKFUNC, &Impl::unlock_cb);
        curl_share_setopt(share, CURLSHOPT_USERDATA, this);
        curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
        curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
        curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
    }
    ~Impl() {
        if (share) curl_share_cleanup(share);
    }
    Impl(const Impl &) = delete;
    Impl &operator=(const Impl &) = delete;

    static void lock_cb(CURL *, curl_lock_data data, curl_lock_access, void *userp) {
        auto *self = static_cast<Impl *>(userp);
        if (static_cast<size_t>(data) < self->locks.size()) {
            self->locks[static_cast<size_t>(data)].lock();
        }
    }
    static void unlock_cb(CURL *, curl_lock_data data, void *userp) {
        auto *self = static_cast<Impl *>(userp);
        if (static_cast<size_t>(data) < self->locks.size()) {
            self->locks[static_cast<size_t>(data)].unlock();
        }
    }
};

CurlHttpClient::CurlHttpClient(Options options)
    : impl_(std::make_unique<Impl>(std::move(options))) {}

CurlHttpClient::~CurlHttpClient() = default;
CurlHttpClient::CurlHttpClient(CurlHttpClient &&) noexcept = default;
CurlHttpClient &CurlHttpClient::operator=(CurlHttpClient &&) noexcept = default;

Result<arc::HttpResponse> CurlHttpClient::request(
    const std::string &method, const std::string &url,
    const std::vector<std::string> &headers, const std::string &body,
    const std::atomic<bool> *cancel) const {
    if (!impl_) return initialization_error("HTTP client is not initialized");
    if (cancel && cancel->load(std::memory_order_relaxed)) return canceled_error();
    if (method != "GET" && method != "POST") {
        return invalid_parameter_error("unsupported HTTP method");
    }
    if (!is_https_url(url)) {
        return invalid_parameter_error("HTTP URL must use https");
    }
    if (method == "GET" && !body.empty()) {
        return invalid_parameter_error("GET request must not have a body");
    }
    if (static_cast<uint64_t>(impl_->options.connect_timeout_ms) <= 0 ||
        static_cast<uint64_t>(impl_->options.timeout_ms) <= 0 ||
        impl_->options.max_redirects < 0 ||
        impl_->options.max_response_bytes == 0) {
        return initialization_error("invalid HTTP client options");
    }

    CURL *curl = curl_easy_init();
    if (!curl) return make_error(ErrorCode::Http, "curl_easy_init failed");
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl,
                                                               &curl_easy_cleanup);

    HeaderList header_list;
    bool has_user_agent = false;
    auto add_header = [&](const std::string &line) -> bool {
        const size_t colon = line.find(':');
        if (colon == std::string::npos || colon == 0) return false;
        const std::string name = line.substr(0, colon);
        if (has_control(name) || name.find(':') != std::string::npos) return false;
        for (unsigned char c : line.substr(colon + 1)) {
            if (c == '\r' || c == '\n') return false;
        }
        if (name == "User-Agent" || name == "user-agent") has_user_agent = true;
        return header_list.append(line);
    };
    for (const auto &line : impl_->options.default_headers) {
        if (!add_header(line)) {
            return invalid_parameter_error("invalid default HTTP header");
        }
    }
    for (const auto &line : headers) {
        if (!add_header(line)) {
            return invalid_parameter_error("invalid HTTP header");
        }
    }

    Capture capture;
    capture.max_bytes = impl_->options.max_response_bytes;
    char error_buffer[CURL_ERROR_SIZE] = {};

    curl_easy_setopt(handle.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(handle.get(), CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(handle.get(), CURLOPT_CONNECTTIMEOUT_MS,
                     impl_->options.connect_timeout_ms);
    curl_easy_setopt(handle.get(), CURLOPT_TIMEOUT_MS,
                     impl_->options.timeout_ms);
    curl_easy_setopt(handle.get(), CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(handle.get(), CURLOPT_MAXREDIRS,
                     impl_->options.max_redirects);
    curl_easy_setopt(handle.get(), CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(handle.get(), CURLOPT_SSL_VERIFYHOST, 2L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(handle.get(), CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(handle.get(), CURLOPT_REDIR_PROTOCOLS_STR, "https");
#else
    curl_easy_setopt(handle.get(), CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
    curl_easy_setopt(handle.get(), CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
#endif
    curl_easy_setopt(handle.get(), CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(handle.get(), CURLOPT_SHARE, impl_->share);
    if (!impl_->options.ca_bundle_path.empty()) {
        curl_easy_setopt(handle.get(), CURLOPT_CAINFO,
                         impl_->options.ca_bundle_path.c_str());
    }
    if (!has_user_agent && !impl_->options.user_agent.empty()) {
        curl_easy_setopt(handle.get(), CURLOPT_USERAGENT,
                         impl_->options.user_agent.c_str());
    }
    if (header_list.list) {
        curl_easy_setopt(handle.get(), CURLOPT_HTTPHEADER, header_list.list);
    }
    curl_easy_setopt(handle.get(), CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(handle.get(), CURLOPT_WRITEDATA, &capture);
    curl_easy_setopt(handle.get(), CURLOPT_ERRORBUFFER, error_buffer);
    if (cancel) {
        curl_easy_setopt(handle.get(), CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(handle.get(), CURLOPT_XFERINFOFUNCTION,
                         xferinfo_callback);
        curl_easy_setopt(handle.get(), CURLOPT_XFERINFODATA,
                         const_cast<std::atomic<bool> *>(cancel));
    }

    if (method == "GET") {
        curl_easy_setopt(handle.get(), CURLOPT_HTTPGET, 1L);
    } else {
        curl_easy_setopt(handle.get(), CURLOPT_POST, 1L);
        curl_easy_setopt(handle.get(), CURLOPT_POSTFIELDSIZE_LARGE,
                         static_cast<curl_off_t>(body.size()));
        curl_easy_setopt(handle.get(), CURLOPT_POSTFIELDS,
                         body.empty() ? "" : body.data());
    }

    const CURLcode code = curl_easy_perform(handle.get());
    if (code != CURLE_OK) {
        if (cancel && cancel->load(std::memory_order_relaxed)) {
            return canceled_error();
        }
        if (capture.overflow) {
            Error error = make_error(ErrorCode::Http,
                                     "HTTP response exceeds configured size limit");
            return error;
        }
        const std::string detail =
            error_buffer[0] != '\0' ? error_buffer : curl_easy_strerror(code);
        arc::Error engine;
        engine.kind = code == CURLE_OPERATION_TIMEDOUT || code == CURLE_COULDNT_CONNECT ||
                              code == CURLE_COULDNT_RESOLVE_HOST ||
                              code == CURLE_COULDNT_RESOLVE_PROXY ||
                              code == CURLE_SEND_ERROR || code == CURLE_RECV_ERROR ||
                              code == CURLE_PARTIAL_FILE || code == CURLE_GOT_NOTHING ||
                              code == CURLE_SSL_CONNECT_ERROR
                          ? arc::ErrorKind::Network
                          : arc::ErrorKind::Other;
        engine.code = static_cast<int>(code);
        engine.message = "HTTP transport failed: " + detail;
        return from_engine(engine);
    }

    char *effective_url = nullptr;
    if (curl_easy_getinfo(handle.get(), CURLINFO_EFFECTIVE_URL, &effective_url) ==
            CURLE_OK &&
        effective_url && !is_https_url(effective_url)) {
        return make_error(ErrorCode::Http,
                          "HTTP transport redirected to a non-https URL");
    }
    long status = 0;
    curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &status);
    if (status <= 0) {
        return make_error(ErrorCode::Http, "HTTP transport received no response status");
    }
    arc::HttpResponse response;
    response.status = status;
    response.body = std::move(capture.body);
    return response;
}

} // namespace kb
