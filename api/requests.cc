#include "requests.hh"

#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>
#include <thread>

namespace kb::api {

namespace {

constexpr uint32_t MAX_RETRIES = 3;
constexpr uint64_t BASE_BACKOFF_MS = 500;

std::atomic<uint32_t> g_requests_per_minute{0};
std::mutex g_last_call_mutex;
std::optional<std::chrono::steady_clock::time_point> g_last_call;

void throttle() {
    uint32_t rpm = g_requests_per_minute.load(std::memory_order_relaxed);
    if (rpm == 0) return;

    auto interval = std::chrono::microseconds(60'000'000 / rpm);
    std::chrono::steady_clock::duration sleep_dur{};
    {
        std::lock_guard<std::mutex> lock(g_last_call_mutex);
        auto now = std::chrono::steady_clock::now();
        auto next_slot = now;
        if (g_last_call) {
            auto next = *g_last_call + interval;
            if (next > now) next_slot = next;
        }
        g_last_call = next_slot;
        sleep_dur = next_slot - now;
    }
    if (sleep_dur > std::chrono::steady_clock::duration::zero()) {
        std::this_thread::sleep_for(sleep_dur);
    }
}

std::string join_url(const std::string &base_url, const std::string &endpoint) {
    if (endpoint.empty()) return base_url;
    if (base_url.empty()) return endpoint;
    const bool base_slash = base_url.back() == '/';
    const bool endpoint_slash = endpoint.front() == '/';
    if (base_slash && endpoint_slash) return base_url + endpoint.substr(1);
    if (!base_slash && !endpoint_slash) return base_url + "/" + endpoint;
    return base_url + endpoint;
}

struct SignedRequest {
    std::string url;
    std::vector<std::pair<std::string, std::string>> form;
    std::vector<std::string> headers;
};

SignedRequest prepare_request(const std::string &method,
                              const std::string &base_url,
                              const std::string &endpoint,
                              Params params,
                              Params form,
                              const RequestAuth &auth) {
    const std::string ts = timestamp();
    const std::string sig =
        compute_request_signature(method, endpoint, params, form,
                                  std::stoll(ts), auth.app_secret);
    Params query = params;
    query.emplace_back("app_id", auth.app_id);
    query.emplace_back("request_ts", ts);
    query.emplace_back("request_sig", sig);

    SignedRequest out;
    out.url = build_url_with_params(join_url(base_url, endpoint), "", query);
    out.form = std::move(form);
    if (!auth.user_auth_token.empty()) {
        out.headers.push_back("Authorization: Bearer " + auth.user_auth_token);
    }
    return out;
}

Result<arc::HttpResponse> get_with_retry(const arc::HttpClient &client,
                                         const std::string &method,
                                         const std::string &base_url,
                                         const std::string &endpoint,
                                         Params params, Params form,
                                         const RequestAuth &auth) {
    std::optional<Error> last_error;
    for (uint32_t attempt = 0; attempt <= MAX_RETRIES; ++attempt) {
        throttle();
        SignedRequest request =
            prepare_request(method, base_url, endpoint, params, form, auth);
        auto response = client.get(request.url, {}, request.headers);
        if (!response.ok()) return from_engine(response.error());
        if (response.value().status == 429) {
            if (attempt < MAX_RETRIES) {
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(BASE_BACKOFF_MS << attempt));
            }
            last_error = rate_limit_error("Rate limited, retry " +
                                          std::to_string(attempt) + "/" +
                                          std::to_string(MAX_RETRIES));
            continue;
        }
        return response.take();
    }
    return last_error ? *last_error
                      : rate_limit_error("retries exhausted");
}

std::string extract_error_message(const arc::json::Value &body,
                                  std::string &code) {
    if (!body.is_object()) return {};
    auto scalar = [](const arc::json::Value &v) -> std::string {
        if (v.is_string()) return v.get<std::string>();
        if (v.is_number()) return v.dump();
        return {};
    };
    std::string detail;
    for (const char *key : {"message", "error_description", "error", "code", "status"}) {
        if (const auto *v = body.find(key); v && !v->is_null()) {
            if (std::string(key) == "code" && code.empty()) code = scalar(*v);
            if (detail.empty()) detail = scalar(*v);
        }
    }
    if (detail.empty()) {
        if (const auto *errors = body.find("errors"); errors && !errors->is_null()) {
            // Flatten nested error objects/arrays in a readable way.
            if (errors->is_string()) detail = errors->get<std::string>();
            else detail = errors->dump();
        }
    }
    if (code.empty() && detail.empty() && body.contains("message")) {
        detail = scalar(body.at("message"));
    }
    return detail;
}

Result<std::string> execute_post(const arc::HttpClient &client,
                                 const std::string &url,
                                 const Params &form,
                                 const std::vector<std::string> &headers,
                                 const std::string &endpoint) {
    auto response = client.post_form(url, form, headers);
    if (!response.ok()) return from_engine(response.error());
    return handle_response(response.value(), endpoint);
}

} // namespace

void set_requests_per_minute(uint32_t rpm) {
    g_requests_per_minute.store(rpm, std::memory_order_relaxed);
}

std::string timestamp() {
    auto secs = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count();
    return std::to_string(secs);
}

std::string truncate(const std::string &s, size_t max_len) {
    if (s.size() <= max_len) return s;
    return s.substr(0, max_len) + "...";
}

std::string build_url_with_params(const std::string &base_url,
                                  const std::string &endpoint,
                                  const Params &params) {
    std::string url = join_url(base_url, endpoint);
    if (!params.empty()) {
        url += url.find('?') == std::string::npos ? '?' : '&';
        bool first = true;
        for (const auto &[key, value] : params) {
            if (!first) url += '&';
            first = false;
            url += percent_encode(key, false);
            url += '=';
            url += percent_encode(value, false);
        }
    }
    return url;
}

Result<std::string> handle_response(const arc::HttpResponse &response,
                                    const std::string &endpoint) {
    long status = response.status;
    const std::string &body = response.body;
    if (status >= 200 && status < 300) return body;

    arc::json::Value err = arc::json::Value::parse(body, false);
    std::string code;
    std::string message;
    if (!err.is_discarded() && err.is_object()) {
        message = extract_error_message(err, code);
        if (message.empty()) message = truncate(body, 200);
    } else {
        message = truncate(body, 200);
    }
    if (message.empty()) message = "HTTP " + std::to_string(status);

    if (status == 404) {
        return not_found_error(endpoint, message);
    }
    if (status == 429) {
        Error e = rate_limit_error(message);
        e.api_code = static_cast<int>(status);
        return e;
    }
    if (status == 401 || status == 403) {
        Error e = auth_error(message);
        e.api_code = static_cast<int>(status);
        return e;
    }
    int api_code = 0;
    if (!code.empty()) {
        try { api_code = std::stoi(code); } catch (...) {}
    }
    if (api_code == 0) api_code = static_cast<int>(status);
    return api_error_response(api_code, message, std::to_string(status));
}

Result<std::string> signed_get_raw(const arc::HttpClient &client,
                                   const std::string &base_url,
                                   const std::string &endpoint, Params params,
                                   const RequestAuth &auth) {
    auto response = get_with_retry(client, "GET", base_url, endpoint,
                                   std::move(params), {}, auth);
    if (!response.ok()) return response.error();
    return handle_response(response.value(), endpoint);
}

Result<std::string> post_raw(const arc::HttpClient &client,
                             const std::string &base_url,
                             const std::string &endpoint, Params params,
                             const std::string &app_id,
                             const std::string &user_auth_token) {
    Params query{{"app_id", app_id}};
    if (!user_auth_token.empty()) query.emplace_back("user_auth_token", user_auth_token);
    std::string url = build_url_with_params(join_url(base_url, endpoint), "", query);
    return execute_post(client, url, params, {}, endpoint);
}

Result<std::string> signed_post_raw(const arc::HttpClient &client,
                                    const std::string &base_url,
                                    const std::string &endpoint, Params params,
                                    const RequestAuth &auth) {
    SignedRequest request =
        prepare_request("POST", base_url, endpoint, {}, params, auth);
    return execute_post(client, request.url, request.form, request.headers,
                        endpoint);
}

Result<FileUrl> get_track_file_url_raw(const arc::HttpClient &client,
                                       const std::string &base_url,
                                       const RequestAuth &auth,
                                       std::int64_t track_id, int format_id) {
    Params params{
        {"track_id", std::to_string(track_id)},
        {"format_id", std::to_string(format_id)},
        {"intent", "stream"},
    };
    auto raw = signed_get_raw(client, base_url, "/track/getFileUrl",
                              std::move(params), auth);
    if (!raw.ok()) return raw.error();
    return parse_json<FileUrl>(raw.value());
}

} // namespace kb::api
