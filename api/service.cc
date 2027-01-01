#include "service.hh"

#include <cctype>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

#include "arc/log.hh"
#include "../core/credentials.hh"
#include "../core/json.hh"
#include "../core/signing.hh"
#include "kbproto/client.hpp"
#include "kbproto/error.hpp"
#include "kbproto/models.hpp"
#include "kbproto/signing.hpp"
#include "transport.hh"

namespace kb {

struct QobuzServiceState {
    mutable std::recursive_mutex mutex;
    std::string base_url;
    std::string ca_bundle_path;
    std::string env_path;
    std::string app_id;
    std::string app_secret;
    std::string oauth_secret;
    std::string device_platform;
    std::string device_model;
    std::string device_os_version;
    std::string device_manufacturer_id;
    std::string user_agent_prefix;
    std::shared_ptr<arc::HttpClient> api_client;
    std::shared_ptr<arc::HttpClient> cdn_client;
    std::shared_ptr<CurlHttpClient> transport_client;
    std::shared_ptr<CurlHttpClient> safe_cdn_client;
    std::unique_ptr<ArcTransport> transport;
    std::unique_ptr<kbproto::QobuzClient> client;
    std::function<void(const std::string &, const std::string &)> listener;
    bool healed = false;
};

namespace {

std::string lower_copy(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool contains_icase(const std::string &haystack, const char *needle) {
    return lower_copy(haystack).find(lower_copy(needle)) != std::string::npos;
}

bool is_signature_error(const kbproto::Error &error) {
    const int status = error.http_status();
    if (status != 0 && status != 400 && status != 401) return false;
    const std::string message = error.what();
    return contains_icase(message, "signature") ||
           contains_icase(message, "request_sig");
}

Error map_proto_error(const kbproto::Error &error) {
    const int status = error.http_status();
    const std::string message = error.what();
    switch (error.kind()) {
        case kbproto::ErrorKind::Configuration:
            return initialization_error(message);
        case kbproto::ErrorKind::InvalidArgument:
            return invalid_parameter_error(message);
        case kbproto::ErrorKind::Transport: {
            Error out = make_error(ErrorCode::Http, "HTTP request failed: " + message,
                                   status);
            out.retryable_network = true;
            return out;
        }
        case kbproto::ErrorKind::Json:
            return parse_error(message);
        case kbproto::ErrorKind::Crypto:
            return crypto_error(message);
        case kbproto::ErrorKind::MalformedResponse:
            return unexpected_response_error(message);
        case kbproto::ErrorKind::UnsupportedMedia:
            return unsupported_media_error(message);
        case kbproto::ErrorKind::InvalidCredentials: {
            Error out = auth_error(message);
            out.api_code = status != 0 ? status : 401;
            return out;
        }
        case kbproto::ErrorKind::ExpiredRequest:
            return make_error(ErrorCode::ApiErrorResponse,
                              "API error 400: " + message + " (status 400)", 400);
        case kbproto::ErrorKind::UserAuthRequired:
        case kbproto::ErrorKind::AccessTokenExpired:
        case kbproto::ErrorKind::SessionAuthRequired:
        case kbproto::ErrorKind::RefreshTokenInvalid: {
            Error out = auth_error(message);
            out.api_code = status != 0 ? status : 401;
            return out;
        }
        case kbproto::ErrorKind::Api:
        default: {
            if (status == 404) return not_found_error("resource", message);
            if (status == 429) {
                Error out = rate_limit_error(message);
                out.api_code = status;
                return out;
            }
            if (status == 401 || status == 403) {
                Error out = auth_error(message);
                out.api_code = status;
                return out;
            }
            int code = status;
            if (!error.code().empty()) {
                try { code = std::stoi(error.code()); } catch (...) {}
            }
            return api_error_response(code, message,
                                      std::to_string(status == 0 ? code : status));
        }
    }
}

std::string normalize_base_url(std::string url) {
    while (!url.empty() && url.back() == '/') url.pop_back();
    return url;
}

std::string join_user_agent(const std::string &prefix,
                            const std::string &suffix) {
    if (prefix.empty()) return suffix;
    if (suffix.empty()) return prefix;
    return prefix + " " + suffix;
}

kbproto::ClientConfig make_client_config(const QobuzServiceState &state) {
    kbproto::ClientConfig cfg = kbproto::ClientConfig::official();
    cfg.base_url = normalize_base_url(state.base_url) + "/";
    cfg.app_id = state.app_id;
    cfg.app_secret = state.app_secret;
    cfg.oauth_secret = state.oauth_secret;
    if (!state.device_platform.empty()) cfg.device.platform = state.device_platform;
    if (!state.device_model.empty()) cfg.device.model = state.device_model;
    cfg.device.os_version = state.device_os_version;
    cfg.device.manufacturer_id = state.device_manufacturer_id;
    cfg.device.user_agent_prefix = state.user_agent_prefix;
    return cfg;
}

void create_client_locked(QobuzServiceState &state) {
    state.transport = std::make_unique<ArcTransport>(state.transport_client);
    state.client = std::make_unique<kbproto::QobuzClient>(
        *state.transport, make_client_config(state));
}

bool heal_credentials_locked(QobuzServiceState &state) {
    if (state.healed) return false;
    const bool already_official =
        state.app_id == kOfficialAppId &&
        state.app_secret == kOfficialAppSecret &&
        state.oauth_secret == kOfficialOAuthSecret;
    if (already_official) {
        state.healed = true;
        return false;
    }

    const std::optional<kbproto::OAuthTokens> tokens =
        state.client ? state.client->tokens() : std::nullopt;
    const std::optional<kbproto::UserInfo> user =
        state.client ? state.client->user() : std::nullopt;

    state.app_id = kOfficialAppId;
    state.app_secret = kOfficialAppSecret;
    state.oauth_secret = kOfficialOAuthSecret;
    create_client_locked(state);
    if (tokens) state.client->set_tokens(*tokens);
    if (user) state.client->set_user(*user);
    state.healed = true;

    if (!state.env_path.empty()) {
        auto saved = save_app_credentials(state.env_path, state.app_id,
                                          state.app_secret);
        if (!saved.ok()) {
            ARC_LOGW("could not persist refreshed app credentials: %s",
                     saved.error().message.c_str());
        }
    }
    if (state.listener) state.listener(state.app_id, state.app_secret);
    ARC_LOGI("adopted current official Qobuz application credentials");
    return true;
}

template <typename T, typename Fn>
Result<T> call_proto(const std::shared_ptr<QobuzServiceState> &state, Fn &&fn) {
    std::lock_guard<std::recursive_mutex> lock(state->mutex);
    try {
        return Result<T>(fn(*state->client));
    } catch (const kbproto::Error &error) {
        if (is_signature_error(error) && heal_credentials_locked(*state)) {
            try {
                return Result<T>(fn(*state->client));
            } catch (const kbproto::Error &second) {
                return map_proto_error(second);
            }
        }
        return map_proto_error(error);
    } catch (const std::exception &error) {
        return unexpected_response_error(error.what());
    }
}

template <typename Fn>
Result<void> call_proto_void(const std::shared_ptr<QobuzServiceState> &state,
                             Fn &&fn) {
    auto result = call_proto<bool>(state, [&](kbproto::QobuzClient &client) {
        fn(client);
        return true;
    });
    if (!result.ok()) return result.error();
    return {};
}

template <typename T>
Result<T> parse_kb_json(const kbproto::Json &json) {
    return parse_json<T>(json.dump());
}

OAuthTokens convert_tokens(const kbproto::OAuthTokens &t) {
    OAuthTokens out;
    out.token_type = t.token_type;
    out.access_token = t.access_token;
    out.refresh_token = t.refresh_token;
    out.expires_in = t.expires_in;
    return out;
}

kbproto::OAuthTokens convert_tokens(const OAuthTokens &t) {
    kbproto::OAuthTokens out;
    out.token_type = t.token_type;
    out.access_token = t.access_token;
    out.refresh_token = t.refresh_token;
    out.expires_in = t.expires_in;
    return out;
}

SessionInfo convert_session(const kbproto::SessionInfo &s) {
    SessionInfo out;
    out.session_id = s.session_id;
    out.profile = s.profile;
    out.info = s.info;
    out.expires_at = s.expires_at;
    return out;
}

LyricsWord convert_lyrics_word(const kbproto::LyricsWord &w) {
    return LyricsWord{w.text, w.start, w.end};
}

LyricsLine convert_lyrics_line(const kbproto::LyricsLine &l) {
    LyricsLine out;
    out.text = l.text;
    out.start = l.start;
    out.end = l.end;
    for (const auto &w : l.words) out.words.push_back(convert_lyrics_word(w));
    return out;
}

LyricsDocument convert_lyrics_document(const kbproto::LyricsDocument &d) {
    LyricsDocument out;
    out.type = d.type;
    out.lang = d.lang;
    for (const auto &l : d.lines) out.lines.push_back(convert_lyrics_line(l));
    for (const auto &w : d.words) out.words.push_back(convert_lyrics_word(w));
    return out;
}

LyricsResponse convert_lyrics_response(const kbproto::LyricsResponse &r) {
    LyricsResponse out;
    out.album_id = r.album_id;
    out.track_id = r.track_id;
    out.translation_langs = r.translation_langs;
    if (r.original) out.original = convert_lyrics_document(*r.original);
    if (r.translation) out.translation = convert_lyrics_document(*r.translation);
    out.writers = r.writers;
    for (const auto &p : r.publishers) {
        out.publishers.push_back(LyricsPublisher{p.zones, p.copyright});
    }
    return out;
}

LyricsUrlInfo convert_lyrics_urls(const kbproto::LyricsUrlInfo &u) {
    LyricsUrlInfo out;
    out.track_id = u.track_id;
    out.album_id = u.album_id;
    out.lyrics_url = u.lyrics_url;
    if (u.translation) {
        out.translation = TranslationRequest{u.translation->lyrics_url,
                                             u.translation->lang};
    }
    return out;
}

FullMediaFile convert_full_media(const kbproto::FullMediaFile &f) {
    FullMediaFile out;
    out.format_id = f.format_id;
    out.bits_depth = f.bits_depth;
    out.channels_count = f.channels_count;
    out.sampling_rate = f.sampling_rate;
    out.segments_count = f.segments_count;
    out.track_id = f.track_id;
    out.duration = f.duration;
    out.mime_type = f.mime_type;
    out.audio_file_id = f.audio_file_id;
    out.codec = f.codec;
    out.secret_key_hex = f.secret_key_hex;
    out.secret_key = f.secret_key;
    out.url_template = f.url_template;
    out.tracking_blob = f.tracking_blob;
    return out;
}

PreviewMediaResult convert_preview_media(const kbproto::PreviewMediaResult &p) {
    PreviewMediaResult out;
    out.track_id = p.track_id;
    out.format_id = p.format_id;
    out.duration = p.duration;
    out.mime_type = p.mime_type;
    out.url = p.url;
    out.blob = p.blob;
    return out;
}

MediaFileResult convert_media_result(const kbproto::MediaFileResult &result) {
    if (const auto *full = std::get_if<kbproto::FullMediaFile>(&result)) {
        return convert_full_media(*full);
    }
    if (const auto *preview = std::get_if<kbproto::PreviewMediaResult>(&result)) {
        return convert_preview_media(*preview);
    }
    if (const auto *unknown = std::get_if<kbproto::UnknownMediaFile>(&result)) {
        return UnknownMediaFile{unknown->file_type};
    }
    return UnknownMediaFile{};
}

UserInfo user_info_from_json(const arc::json::Value &root) {
    UserInfo info;
    auto get_str = [&](const char *key) -> std::string {
        if (!root.is_object()) return {};
        const auto *v = root.find(key);
        if (!v || v->is_null()) return {};
        if (v->is_string()) return v->get<std::string>();
        if (v->is_number()) return v->dump();
        return {};
    };
    info.id = get_str("id");
    info.email = get_str("email");
    info.login = get_str("login");
    info.display_name = get_str("display_name");
    if (info.display_name.empty()) info.display_name = get_str("login");
    info.country_code = get_str("country_code");
    if (info.country_code.empty()) info.country_code = get_str("country");
    info.language_code = get_str("language_code");
    info.zone = get_str("zone");
    info.store = get_str("store");
    return info;
}

std::optional<std::string> favorite_query_key(const std::string &item_type) {
    const std::string t = lower_copy(item_type);
    if (t == "album" || t == "albums") return std::string("album_ids");
    if (t == "track" || t == "tracks") return std::string("track_ids");
    if (t == "artist" || t == "artists") return std::string("artist_ids");
    if (t == "label" || t == "labels") return std::string("label_ids");
    if (t == "award" || t == "awards") return std::string("award_ids");
    return std::nullopt;
}

} // namespace

// --- Construction ---------------------------------------------------------

Result<QobuzApiService> QobuzApiService::build_service(Config config) {
    auto state = std::make_shared<QobuzServiceState>();
    state->base_url = config.base_url.empty() ? std::string(kOfficialBaseUrl)
                                              : normalize_base_url(std::move(config.base_url));
    state->ca_bundle_path = std::move(config.ca_bundle_path);
    state->env_path = std::move(config.env_path);
    state->app_id = config.app_id.empty() ? std::string(kOfficialAppId)
                                          : std::move(config.app_id);
    state->app_secret = config.app_secret.empty()
                            ? std::string(kOfficialAppSecret)
                            : std::move(config.app_secret);
    state->oauth_secret = config.oauth_secret.empty()
                              ? std::string(kOfficialOAuthSecret)
                              : std::move(config.oauth_secret);
    state->device_platform = config.device_platform.empty()
                                 ? std::string("android")
                                 : std::move(config.device_platform);
    state->device_model = config.device_model.empty()
                              ? std::string("Android")
                              : std::move(config.device_model);
    state->device_os_version = std::move(config.device_os_version);
    state->device_manufacturer_id = std::move(config.device_manufacturer_id);
    state->user_agent_prefix = std::move(config.user_agent_prefix);

    if (!is_https_url(state->base_url)) {
        return initialization_error("base_url must be an https URL");
    }

    const std::string user_agent =
        join_user_agent(state->user_agent_prefix, kOfficialUserAgentSuffix);

    std::vector<std::string> default_api_headers = {
        "X-Device-Platform: " + state->device_platform,
        "X-Device-Model: " + state->device_model,
        "X-App-Version: " + std::string(kOfficialAppVersion),
    };
    if (!state->device_os_version.empty()) {
        default_api_headers.push_back("X-Device-Os-Version: " +
                                      state->device_os_version);
    }
    if (!state->device_manufacturer_id.empty()) {
        default_api_headers.push_back("X-Device-Manufacturer-Id: " +
                                      state->device_manufacturer_id);
    }

    arc::HttpClient::Options api_opts;
    api_opts.user_agent = user_agent;
    api_opts.default_headers = std::move(default_api_headers);
    api_opts.ca_bundle_path = state->ca_bundle_path;
    api_opts.connect_timeout_ms = 10000;

    CurlHttpClient::Options transport_opts;
    transport_opts.ca_bundle_path = state->ca_bundle_path;
    transport_opts.connect_timeout_ms = 10000;
    transport_opts.timeout_ms = 60000;
    transport_opts.max_redirects = 5;
    transport_opts.max_response_bytes = 32ull * 1024 * 1024;

    CurlHttpClient::Options safe_cdn_opts;
    safe_cdn_opts.user_agent = user_agent;
    safe_cdn_opts.ca_bundle_path = state->ca_bundle_path;
    safe_cdn_opts.connect_timeout_ms = 10000;
    safe_cdn_opts.timeout_ms = 300000;
    safe_cdn_opts.max_redirects = 6;
    safe_cdn_opts.max_response_bytes = 64ull * 1024 * 1024;

    arc::HttpClient::Options cdn_opts;
    cdn_opts.user_agent = user_agent;
    cdn_opts.ca_bundle_path = state->ca_bundle_path;
    cdn_opts.connect_timeout_ms = 10000;
    cdn_opts.max_segments = 8;

    state->api_client = std::make_shared<arc::HttpClient>(std::move(api_opts));
    state->transport_client =
        std::make_shared<CurlHttpClient>(std::move(transport_opts));
    state->safe_cdn_client =
        std::make_shared<CurlHttpClient>(std::move(safe_cdn_opts));
    state->cdn_client = std::make_shared<arc::HttpClient>(std::move(cdn_opts));

    try {
        std::lock_guard<std::recursive_mutex> lock(state->mutex);
        create_client_locked(*state);
    } catch (const kbproto::Error &error) {
        return initialization_error(error.what());
    }

    QobuzApiService service;
    service.state_ = state;
    service.base_url_ = state->base_url;
    return service;
}

Result<QobuzApiService> QobuzApiService::with_credentials(Config config) {
    return build_service(std::move(config));
}

Result<QobuzApiService> QobuzApiService::create(Config config) {
    if (config.app_id.empty() || config.app_secret.empty()) {
        std::optional<std::pair<std::string, std::string>> loaded;
        if (!config.env_path.empty()) {
            auto result = load_app_credentials(config.env_path);
            if (!result.ok()) return result.error();
            loaded = result.take();
        }
        if (loaded) {
            if (config.app_id.empty()) config.app_id = loaded->first;
            if (config.app_secret.empty()) config.app_secret = loaded->second;
        }
    }
    return build_service(std::move(config));
}

// --- Credentials / state --------------------------------------------------

void QobuzApiService::set_credentials_listener(
    std::function<void(const std::string &, const std::string &)> cb) {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    state_->listener = std::move(cb);
}

std::string QobuzApiService::app_id() const {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    return state_->app_id;
}

std::string QobuzApiService::app_secret() const {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    return state_->app_secret;
}

std::string QobuzApiService::oauth_secret() const {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    return state_->oauth_secret;
}

const arc::HttpClient &QobuzApiService::http_client() const {
    return *state_->api_client;
}

const arc::HttpClient &QobuzApiService::cdn_client() const {
    return *state_->cdn_client;
}

Result<arc::HttpResponse> QobuzApiService::cdn_get(
    const std::string &url, const std::vector<std::string> &headers,
    const std::atomic<bool> *cancel) const {
    return state_->safe_cdn_client->request("GET", url, headers, "", cancel);
}

api::RequestAuth QobuzApiService::request_auth(const std::string &token) const {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    return api::RequestAuth{state_->app_id, state_->app_secret, token};
}

void QobuzApiService::set_tokens(OAuthTokens tokens) {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    state_->client->set_tokens(convert_tokens(tokens));
}

std::optional<OAuthTokens> QobuzApiService::tokens() const {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    if (!state_->client->tokens()) return std::nullopt;
    return convert_tokens(*state_->client->tokens());
}

Result<OAuthTokens> QobuzApiService::refresh_tokens() {
    auto result = call_proto<kbproto::OAuthTokens>(
        state_, [](kbproto::QobuzClient &client) { return client.refresh_tokens(); });
    if (!result.ok()) return result.error();
    return convert_tokens(result.value());
}

Result<SessionInfo> QobuzApiService::start_session() {
    auto result = call_proto<kbproto::SessionInfo>(
        state_, [](kbproto::QobuzClient &client) { return client.start_session(); });
    if (!result.ok()) return result.error();
    return convert_session(result.value());
}

void QobuzApiService::clear_session() {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    state_->client->clear_session();
}

void QobuzApiService::set_auth_token(std::string token) {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    kbproto::OAuthTokens tokens;
    tokens.token_type = "Bearer";
    tokens.access_token = std::move(token);
    state_->client->set_tokens(std::move(tokens));
}

Result<std::string> QobuzApiService::require_auth_token() const {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    const auto &tokens = state_->client->tokens();
    if (!tokens || tokens->access_token.empty()) {
        return auth_error(
            "Not authenticated. Call authenticate_with_getter() or login() first.");
    }
    return tokens->access_token;
}

bool QobuzApiService::is_authenticated() const {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    const auto &tokens = state_->client->tokens();
    return tokens && !tokens->access_token.empty();
}

Result<void> QobuzApiService::refresh_app_credentials() {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    const auto tokens = state_->client ? state_->client->tokens() : std::nullopt;
    const auto user = state_->client ? state_->client->user() : std::nullopt;
    const bool changed = state_->app_id != kOfficialAppId ||
                         state_->app_secret != kOfficialAppSecret ||
                         state_->oauth_secret != kOfficialOAuthSecret;
    state_->app_id = kOfficialAppId;
    state_->app_secret = kOfficialAppSecret;
    state_->oauth_secret = kOfficialOAuthSecret;
    state_->healed = true;
    create_client_locked(*state_);
    if (tokens) state_->client->set_tokens(*tokens);
    if (user) state_->client->set_user(*user);
    if (!state_->env_path.empty()) {
        auto saved = save_app_credentials(state_->env_path, state_->app_id,
                                          state_->app_secret);
        if (!saved.ok()) return saved.error();
    }
    if (changed && state_->listener) {
        state_->listener(state_->app_id, state_->app_secret);
    }
    return {};
}

Result<void> QobuzApiService::refresh_app_credentials(std::int64_t,
                                                      int) {
    return refresh_app_credentials();
}

// --- Authentication -------------------------------------------------------

Result<std::pair<std::string, int64_t>> QobuzApiService::login(
    const std::string &email, const std::string &password) {
    auto result = call_proto<kbproto::LoginResponse>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.login(email, password);
        });
    if (!result.ok()) return result.error();
    const auto &login = result.value();
    if (!login.tokens || login.tokens->access_token.empty()) {
        return auth_error("Login succeeded but no OAuth access token was returned");
    }
    int64_t user_id = 0;
    if (login.user && !login.user->id.empty()) {
        try { user_id = std::stoll(login.user->id); } catch (...) {}
    }
    return std::make_pair(login.tokens->access_token, user_id);
}

Result<std::string> QobuzApiService::login_with_token(
    const std::string &user_id, const std::string &auth_token) {
    if (auth_token.empty()) return auth_error("Auth token is empty");
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);

    const auto previous_tokens = state_->client->tokens();
    kbproto::OAuthTokens provisional;
    provisional.token_type = "Bearer";
    provisional.access_token = auth_token;
    if (previous_tokens && previous_tokens->access_token == auth_token) {
        provisional.refresh_token = previous_tokens->refresh_token;
        provisional.expires_in = previous_tokens->expires_in;
    }
    state_->client->set_tokens(provisional);

    auto restore = [&]() {
        if (previous_tokens) {
            state_->client->set_tokens(*previous_tokens);
        } else {
            kbproto::OAuthTokens empty;
            state_->client->set_tokens(std::move(empty));
        }
    };

    try {
        kbproto::Json json = state_->client->user_get();
        arc::json::Value parsed = arc::json::Value::parse(json.dump());
        UserInfo info = user_info_from_json(parsed);
        if (!user_id.empty() && !info.id.empty() && info.id != user_id) {
            restore();
            return auth_error("User ID mismatch: requested " + user_id +
                              " but API returned " + info.id);
        }
        kbproto::UserInfo proto_user;
        proto_user.id = info.id;
        proto_user.email = info.email;
        proto_user.login = info.login;
        proto_user.display_name = info.display_name;
        proto_user.country_code = info.country_code;
        proto_user.language_code = info.language_code;
        proto_user.zone = info.zone;
        proto_user.store = info.store;
        state_->client->set_user(std::move(proto_user));
        return info.country_code;
    } catch (const kbproto::Error &error) {
        restore();
        return map_proto_error(error);
    } catch (const std::exception &error) {
        restore();
        return unexpected_response_error(error.what());
    }
}

Result<void> QobuzApiService::authenticate_with_getter(
    const std::function<std::optional<std::string>(const char *)> &get_env) {
    auto trim = [](std::string s) {
        const char *ws = " \t\r\n";
        const size_t a = s.find_first_not_of(ws);
        if (a == std::string::npos) return std::string();
        return s.substr(a, s.find_last_not_of(ws) - a + 1);
    };
    auto user_id = get_env("QOBUZ_USER_ID");
    auto token = get_env("QOBUZ_USER_AUTH_TOKEN");
    if (user_id && token) {
        auto result = login_with_token(trim(*user_id), trim(*token));
        if (!result.ok()) return result.error();
        return {};
    }
    auto email = get_env("QOBUZ_EMAIL");
    if (!email) email = get_env("QOBUZ_USERNAME");
    if (!email) {
        return auth_error(
            "No QOBUZ_USER_ID/QOBUZ_USER_AUTH_TOKEN or QOBUZ_EMAIL/QOBUZ_PASSWORD "
            "credentials found");
    }
    auto password = get_env("QOBUZ_PASSWORD");
    if (!password) return auth_error("QOBUZ_PASSWORD not found");
    auto result = login(trim(*email), trim(*password));
    if (!result.ok()) return result.error();
    return {};
}

// --- Account --------------------------------------------------------------

Result<UserInfo> QobuzApiService::get_user() const {
    auto result = call_proto<kbproto::Json>(
        state_, [](kbproto::QobuzClient &client) { return client.user_get(); });
    if (!result.ok()) return result.error();
    try {
        arc::json::Value parsed = arc::json::Value::parse(result.value().dump());
        return user_info_from_json(parsed);
    } catch (const std::exception &error) {
        return unexpected_response_error(error.what());
    }
}

Result<arc::json::Value> QobuzApiService::get_artist_page(int artist_id) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.artist_page(std::to_string(artist_id));
        });
    if (!result.ok()) return result.error();
    try {
        return arc::json::Value::parse(result.value().dump());
    } catch (const std::exception &error) {
        return unexpected_response_error(error.what());
    }
}

Result<arc::json::Value> QobuzApiService::get_json(
    const std::string &endpoint,
    const std::vector<std::pair<std::string, std::string>> &params,
    bool strong_auth) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            std::vector<kbproto::NameValue> query;
            query.reserve(params.size());
            for (const auto &[name, value] : params) {
                query.push_back({name, value});
            }
            return client.get_json(endpoint, query, strong_auth);
        });
    if (!result.ok()) return result.error();
    try {
        return arc::json::Value::parse(result.value().dump());
    } catch (const std::exception &error) {
        return unexpected_response_error(error.what());
    }
}

// --- Search ---------------------------------------------------------------

Result<SearchResult> QobuzApiService::search_catalog(
    const std::string &query, std::optional<int> limit,
    std::optional<int> offset) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.catalog_search(query, limit.value_or(10),
                                         offset.value_or(0));
        });
    if (!result.ok()) return result.error();
    return parse_kb_json<SearchResult>(result.value());
}

Result<ItemSearchResult<std::shared_ptr<Album>>>
QobuzApiService::search_albums(const std::string &query,
                               std::optional<int> limit,
                               std::optional<int> offset) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.album_search(query, limit.value_or(10),
                                       offset.value_or(0));
        });
    if (!result.ok()) return result.error();
    auto parsed = parse_kb_json<AlbumSearchResponse>(result.value());
    if (!parsed.ok()) return parsed.error();
    return std::move(parsed.value().albums);
}

Result<ItemSearchResult<std::shared_ptr<Artist>>>
QobuzApiService::search_artists(const std::string &query,
                                std::optional<int> limit,
                                std::optional<int> offset) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.artist_search(query, limit.value_or(10),
                                        offset.value_or(0));
        });
    if (!result.ok()) return result.error();
    auto parsed = parse_kb_json<ArtistSearchResponse>(result.value());
    if (!parsed.ok()) return parsed.error();
    return std::move(parsed.value().artists);
}

Result<ItemSearchResult<std::shared_ptr<Track>>>
QobuzApiService::search_tracks(const std::string &query,
                               std::optional<int> limit,
                               std::optional<int> offset) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.track_search(query, limit.value_or(10),
                                       offset.value_or(0));
        });
    if (!result.ok()) return result.error();
    auto parsed = parse_kb_json<TrackSearchResponse>(result.value());
    if (!parsed.ok()) return parsed.error();
    return std::move(parsed.value().tracks);
}

Result<ItemSearchResult<std::shared_ptr<Playlist>>>
QobuzApiService::search_playlists(const std::string &query,
                                  std::optional<int> limit,
                                  std::optional<int> offset) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.playlist_search(query, limit.value_or(10),
                                          offset.value_or(0));
        });
    if (!result.ok()) return result.error();
    auto parsed = parse_kb_json<PlaylistSearchResponse>(result.value());
    if (!parsed.ok()) return parsed.error();
    return std::move(parsed.value().playlists);
}

// --- Browse ---------------------------------------------------------------

Result<Album> QobuzApiService::get_album(
    const std::string &album_id,
    const std::optional<std::string> &extra) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.album_get(album_id, extra.value_or(""));
        });
    if (!result.ok()) return result.error();
    return parse_kb_json<Album>(result.value());
}

Result<Artist> QobuzApiService::get_artist(
    int artist_id, const std::optional<std::string> &extra) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            std::vector<kbproto::NameValue> query = {
                {"artist_id", std::to_string(artist_id)}};
            if (extra && !extra->empty()) {
                query.push_back({"extra", *extra});
            }
            return client.get_json("artist/get", query, false);
        });
    if (!result.ok()) return result.error();
    return parse_kb_json<Artist>(result.value());
}

Result<Track> QobuzApiService::get_track(int track_id) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.track_get(std::to_string(track_id));
        });
    if (!result.ok()) return result.error();
    return parse_kb_json<Track>(result.value());
}

Result<Playlist> QobuzApiService::get_playlist(
    const std::string &playlist_id,
    const std::optional<std::string> &extra) const {
    std::lock_guard<std::recursive_mutex> lock(state_->mutex);
    try {
        const std::string extra_value = extra.value_or("");
        kbproto::Json first =
            state_->client->playlist_get(playlist_id, -1, -1, extra_value);
        auto parsed = parse_kb_json<Playlist>(first);
        if (!parsed.ok()) return parsed.error();
        Playlist playlist = parsed.take();

        const bool want_tracks =
            extra_value.find("tracks") != std::string::npos;
        if (!want_tracks || !playlist.tracks ||
            !playlist.tracks->items || !playlist.tracks->total) {
            return playlist;
        }
        int total = *playlist.tracks->total;
        size_t have = playlist.tracks->items->size();
        int offset = static_cast<int>(have);
        while (static_cast<int>(have) < total && offset < total) {
            kbproto::Json page =
                state_->client->playlist_get(playlist_id, 100, offset, extra_value);
            auto page_parsed = parse_kb_json<Playlist>(page);
            if (!page_parsed.ok()) break;
            const Playlist &p = page_parsed.value();
            if (!p.tracks || !p.tracks->items || p.tracks->items->empty()) break;
            for (const auto &track : *p.tracks->items) {
                playlist.tracks->items->push_back(track);
                ++have;
            }
            offset += static_cast<int>(p.tracks->items->size());
        }
        playlist.tracks->total = total;
        return playlist;
    } catch (const kbproto::Error &error) {
        return map_proto_error(error);
    } catch (const std::exception &error) {
        return unexpected_response_error(error.what());
    }
}

Result<ItemSearchResult<std::shared_ptr<Album>>>
QobuzApiService::get_release_list(int artist_id, std::optional<int> limit,
                                  std::optional<int> offset) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.artist_releases(std::to_string(artist_id), "",
                                          limit.value_or(-1),
                                          offset.value_or(-1));
        });
    if (!result.ok()) return result.error();
    return parse_kb_json<ItemSearchResult<std::shared_ptr<Album>>>(result.value());
}

// --- Media ----------------------------------------------------------------

Result<MediaFileResult> QobuzApiService::get_media_file(
    std::int64_t track_id, int format_id, const std::string &intent) const {
    auto result = call_proto<kbproto::MediaFileResult>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.file_url(std::to_string(track_id), format_id, intent);
        });
    if (!result.ok()) return result.error();
    return convert_media_result(result.value());
}

Result<FullMediaFile> QobuzApiService::get_full_media_file(
    std::int64_t track_id, int format_id, const std::string &intent) const {
    auto media = get_media_file(track_id, format_id, intent);
    if (!media.ok()) return media.error();
    if (const auto *full = std::get_if<FullMediaFile>(&media.value())) {
        return *full;
    }
    return unsupported_media_error(
        "track " + std::to_string(track_id) +
        " did not return a full media descriptor (format " +
        std::to_string(format_id) + ")");
}

Result<FileUrl> QobuzApiService::get_track_file_url(
    std::int64_t track_id, int format_id) const {
    auto media = get_media_file(track_id, format_id, "stream");
    if (!media.ok()) return media.error();
    FileUrl out;
    if (const auto *full = std::get_if<FullMediaFile>(&media.value())) {
        out.track_id = static_cast<int>(track_id);
        if (!full->duration.empty()) {
            try { out.duration = std::stod(full->duration); } catch (...) {}
        }
        out.format_id = full->format_id;
        out.mime_type = full->mime_type;
        out.sampling_rate = static_cast<double>(full->sampling_rate);
        out.bit_depth = full->bits_depth;
        out.file_type = "full";
        out.url_template = full->url_template;
        out.segments_count = full->segments_count;
        out.channels_count = full->channels_count;
        out.codec = full->codec;
        out.secret_key_hex = full->secret_key_hex;
        out.audio_file_id = full->audio_file_id;
        out.blob = full->tracking_blob;
        return out;
    }
    if (const auto *preview = std::get_if<PreviewMediaResult>(&media.value())) {
        out.track_id = static_cast<int>(track_id);
        out.duration = static_cast<double>(preview->duration);
        out.url = preview->url;
        out.format_id = preview->format_id;
        out.mime_type = preview->mime_type;
        out.file_type = "preview";
        out.blob = preview->blob;
        return out;
    }
    if (const auto *unknown = std::get_if<UnknownMediaFile>(&media.value())) {
        return unsupported_media_error("unknown file_type: " + unknown->file_type);
    }
    return unexpected_response_error("empty media result");
}

// --- Lyrics / booklet -----------------------------------------------------

Result<LyricsUrlInfo> QobuzApiService::get_lyrics_url(
    int track_id, const std::optional<std::string> &language) const {
    auto result = call_proto<kbproto::LyricsUrlInfo>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.lyrics_url(std::to_string(track_id), language);
        });
    if (!result.ok()) return result.error();
    return convert_lyrics_urls(result.value());
}

Result<LyricsFetchResult> QobuzApiService::fetch_lyrics(
    int track_id, const std::optional<std::string> &language,
    const std::string &country_code, const std::string &language_code) const {
    std::string country = country_code;
    std::string lang = language_code;
    {
        std::lock_guard<std::recursive_mutex> lock(state_->mutex);
        if (state_->client->user()) {
            if (country.empty()) country = state_->client->user()->country_code;
            if (lang.empty()) lang = state_->client->user()->language_code;
        }
    }
    if (country.empty()) country = "US";
    if (lang.empty()) lang = "en";
    auto result = call_proto<kbproto::QobuzClient::LyricsFetchResult>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.fetch_lyrics(std::to_string(track_id), language,
                                       country, lang);
        });
    if (!result.ok()) return result.error();
    const auto &r = result.value();
    LyricsFetchResult out;
    out.urls = convert_lyrics_urls(r.urls);
    out.response = convert_lyrics_response(r.response);
    if (r.selected) {
        SelectedLyrics selected;
        selected.copyright = r.selected->copyright;
        selected.translation_available = r.selected->translation_available;
        selected.document = convert_lyrics_document(r.selected->document);
        out.selected = std::move(selected);
    }
    return out;
}

Result<BookletDownload> QobuzApiService::download_booklet(
    const Album &album, const std::optional<std::string> &goody_id,
    bool prefer_original_url) const {
    if (!album.goodies || album.goodies->empty()) {
        return unsupported_media_error("album has no goodies");
    }
    const Goody *selected = nullptr;
    for (const Goody &goody : *album.goodies) {
        if (goody_id) {
            if (!goody.id || std::to_string(*goody.id) != *goody_id) continue;
        }
        const bool has_url =
            (goody.url && !goody.url->empty()) ||
            (goody.original_url && !goody.original_url->empty());
        if (!has_url) continue;
        selected = &goody;
        break;
    }
    if (!selected) {
        if (goody_id) {
            return invalid_parameter_error(
                "requested goody was not found or has no URL");
        }
        return unsupported_media_error("album has no downloadable goody");
    }

    std::vector<std::pair<const char *, std::string>> candidates;
    auto add = [&](const char *field, const std::optional<std::string> &url) {
        if (url && !url->empty()) candidates.emplace_back(field, *url);
    };
    if (prefer_original_url) {
        add("original_url", selected->original_url);
        add("url", selected->url);
    } else {
        add("url", selected->url);
        add("original_url", selected->original_url);
    }

    std::string failure = "no https URL";
    for (const auto &[field, url] : candidates) {
        if (!is_https_url(url)) {
            failure = "non-https URL";
            continue;
        }
        auto response = state_->safe_cdn_client->request("GET", url, {}, "");
        if (!response.ok()) {
            failure = response.error().message;
            continue;
        }
        if (response.value().status < 200 || response.value().status >= 300) {
            failure = "HTTP " + std::to_string(response.value().status);
            continue;
        }
        const std::string &body = response.value().body;
        if (body.size() < 5 || body.compare(0, 5, "%PDF-") != 0) {
            failure = "response is not a PDF";
            continue;
        }
        BookletDownload out;
        out.goody_id = selected->id ? std::to_string(*selected->id) : "";
        out.source_field = field;
        out.pdf.assign(body.begin(), body.end());
        return out;
    }
    return unexpected_response_error("booklet download failed: " + failure);
}

Result<BookletDownload> QobuzApiService::download_album_booklet(
    const std::string &album_id, const std::optional<std::string> &goody_id,
    bool prefer_original_url) const {
    auto album = get_album(album_id, std::string("track_ids"));
    if (!album.ok()) return album.error();
    return download_booklet(album.value(), goody_id, prefer_original_url);
}

// --- Favorites ------------------------------------------------------------

Result<void> QobuzApiService::add_user_favorites(
    const std::vector<int> &item_ids, const std::string &item_type) const {
    std::vector<std::string> ids;
    ids.reserve(item_ids.size());
    for (int id : item_ids) ids.push_back(std::to_string(id));
    return add_user_favorites(ids, item_type);
}

Result<void> QobuzApiService::delete_user_favorites(
    const std::vector<int> &item_ids, const std::string &item_type) const {
    std::vector<std::string> ids;
    ids.reserve(item_ids.size());
    for (int id : item_ids) ids.push_back(std::to_string(id));
    return delete_user_favorites(ids, item_type);
}

Result<void> QobuzApiService::add_user_favorites(
    const std::vector<std::string> &item_ids,
    const std::string &item_type) const {
    if (item_ids.empty()) {
        return invalid_parameter_error("favorite item_ids is empty");
    }
    auto key = favorite_query_key(item_type);
    if (!key) return invalid_parameter_error("unsupported favorite item_type: " + item_type);
    return call_proto_void(state_, [&](kbproto::QobuzClient &client) {
        kbproto::QobuzClient::FavoriteSelection selection;
        if (*key == "album_ids") selection.album_ids = item_ids;
        else if (*key == "track_ids") selection.track_ids = item_ids;
        else if (*key == "artist_ids") selection.artist_ids = item_ids;
        else if (*key == "label_ids") selection.label_ids = item_ids;
        else if (*key == "award_ids") selection.award_ids = item_ids;
        client.favorite_create(selection);
    });
}

Result<void> QobuzApiService::delete_user_favorites(
    const std::vector<std::string> &item_ids,
    const std::string &item_type) const {
    if (item_ids.empty()) {
        return invalid_parameter_error("favorite item_ids is empty");
    }
    auto key = favorite_query_key(item_type);
    if (!key) return invalid_parameter_error("unsupported favorite item_type: " + item_type);
    return call_proto_void(state_, [&](kbproto::QobuzClient &client) {
        kbproto::QobuzClient::FavoriteSelection selection;
        if (*key == "album_ids") selection.album_ids = item_ids;
        else if (*key == "track_ids") selection.track_ids = item_ids;
        else if (*key == "artist_ids") selection.artist_ids = item_ids;
        else if (*key == "label_ids") selection.label_ids = item_ids;
        else if (*key == "award_ids") selection.award_ids = item_ids;
        client.favorite_delete(selection);
    });
}

Result<UserFavorites> QobuzApiService::get_user_favorites(
    const std::string &item_type, std::optional<int> limit,
    std::optional<int> offset) const {
    auto result = call_proto<kbproto::Json>(
        state_, [&](kbproto::QobuzClient &client) {
            return client.favorite_get(item_type, limit.value_or(10),
                                       offset.value_or(0));
        });
    if (!result.ok()) return result.error();
    return parse_kb_json<UserFavorites>(result.value());
}

Result<UserFavorites> QobuzApiService::get_user_favorite_ids() const {
    auto result = call_proto<kbproto::Json>(
        state_, [](kbproto::QobuzClient &client) { return client.favorite_ids(); });
    if (!result.ok()) return result.error();
    return parse_kb_json<UserFavorites>(result.value());
}

} // namespace kb
