#include "kbproto/client.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <string>
#include <utility>

#include "kbproto/crypto.hpp"
#include "kbproto/error.hpp"
#include "kbproto/signing.hpp"
#include "kbproto/streaming.hpp"

namespace kbproto {
namespace {

bool is_success(int status) { return status >= 200 && status < 300; }

std::string lowercase(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return out;
}

bool contains(const std::string &haystack, std::string_view needle) {
  return haystack.find(needle) != std::string::npos;
}

bool has_control_or_space(std::string_view text) {
  for (unsigned char c : text) {
    if (c <= 0x20 || c == 0x7f) {
      return true;
    }
  }
  return false;
}

void validate_header_value(std::string_view name, std::string_view value,
                           ErrorKind kind) {
  for (unsigned char c : value) {
    if (c < 0x20 || c == 0x7f) {
      throw Error(kind,
                  "invalid control character in header " + std::string(name));
    }
  }
}

void append_header(HttpRequest &request, std::string name, std::string value,
                   ErrorKind kind = ErrorKind::MalformedResponse) {
  if (name.empty() || name.find(':') != std::string::npos ||
      has_control_or_space(name)) {
    throw Error(ErrorKind::InvalidArgument, "invalid header name");
  }
  validate_header_value(name, value, kind);
  request.headers.emplace_back(std::move(name), std::move(value));
}

void wipe_tokens(std::optional<OAuthTokens> &tokens) {
  if (tokens.has_value()) {
    secure_wipe(tokens->token_type);
    secure_wipe(tokens->access_token);
    secure_wipe(tokens->refresh_token);
    tokens.reset();
  }
}

void wipe_session(std::optional<SessionInfo> &session) {
  if (session.has_value()) {
    secure_wipe(session->session_id);
    secure_wipe(session->profile);
    secure_wipe(session->info);
    session.reset();
  }
}

std::string join_url(std::string base, std::string_view endpoint) {
  if (!base.empty() && base.back() != '/' && !endpoint.empty() &&
      endpoint.front() != '/') {
    base.push_back('/');
  }
  if (!base.empty() && base.back() == '/' && !endpoint.empty() &&
      endpoint.front() == '/') {
    endpoint.remove_prefix(1);
  }
  base.append(endpoint.data(), endpoint.size());
  return base;
}

std::string user_agent(const DeviceInfo &device) {
  if (device.user_agent_prefix.empty()) {
    return device.user_agent_suffix;
  }
  if (device.user_agent_suffix.empty()) {
    return device.user_agent_prefix;
  }
  return device.user_agent_prefix + " " + device.user_agent_suffix;
}

void add_nonempty(std::vector<NameValue> &query, const char *name,
                  std::string_view value) {
  if (!value.empty()) {
    query.push_back({name, std::string(value)});
  }
}

void add_int(std::vector<NameValue> &query, const char *name, int value) {
  query.push_back({name, std::to_string(value)});
}

void add_int_if_nonnegative(std::vector<NameValue> &query, const char *name,
                            int value) {
  if (value >= 0) {
    add_int(query, name, value);
  }
}

std::string join_ids(const std::vector<std::string> &ids) {
  std::string out;
  for (std::size_t i = 0; i < ids.size(); ++i) {
    if (i != 0) {
      out.push_back(',');
    }
    out += ids[i];
  }
  return out;
}

void add_optional_bool_field(std::vector<NameValue> &form, const char *name,
                             const std::optional<bool> &value) {
  if (value.has_value()) {
    form.push_back({name, *value ? "true" : "false"});
  }
}

std::string stringify_scalar(const Json &value) {
  if (value.is_string()) {
    return value.as_string();
  }
  if (value.is_number()) {
    return std::to_string(value.as_int64());
  }
  return {};
}

void collect_error_text(const Json &value, std::string &out) {
  if (value.is_string()) {
    if (!out.empty()) {
      out += "; ";
    }
    out += value.as_string();
  } else if (value.is_object()) {
    for (const auto &[key, child] : value.as_object()) {
      (void)key;
      collect_error_text(child, out);
    }
  } else if (value.is_array()) {
    for (const auto &child : value.as_array()) {
      collect_error_text(child, out);
    }
  }
}

ErrorKind classify_error(const HttpResponse &response, std::string &detail,
                         std::string &code) {
  detail.clear();
  code.clear();
  if (!response.body.empty()) {
    try {
      const Json json = Json::parse(response.body);
      if (json.is_object()) {
        const char *keys[] = {"message", "error_description", "error", "code",
                              "status"};
        for (const char *key : keys) {
          if (const Json *value = json.find(key);
              value != nullptr && !value->is_null()) {
            if (detail.empty()) {
              detail = stringify_scalar(*value);
            }
            if (code.empty() && (std::string_view(key) == "code")) {
              code = stringify_scalar(*value);
            }
            if (code.empty() && detail.empty()) {
              detail = stringify_scalar(*value);
            }
          }
        }
        if (const Json *errors = json.find("errors");
            errors != nullptr && !errors->is_null()) {
          if (!detail.empty()) {
            detail += "; ";
          }
          collect_error_text(*errors, detail);
        }
      }
    } catch (const Error &) {
      detail = response.body;
    }
  }
  if (detail.empty()) {
    detail = response.body;
  }
  if (code.empty() && !response.body.empty()) {
    try {
      const Json json = Json::parse(response.body);
      if (json.is_object()) {
        if (const Json *error = json.find("error");
            error != nullptr && error->is_string()) {
          code = error->as_string();
        }
      }
    } catch (const Error &) {
    }
  }
  const std::string lower =
      lowercase(detail + " " + response.body + " " + code);
  if (contains(lower, "invalid refresh_token") ||
      contains(lower, "invalid refresh token")) {
    return ErrorKind::RefreshTokenInvalid;
  }
  if (response.status == 400 && contains(lower, "expired request")) {
    return ErrorKind::ExpiredRequest;
  }
  if (response.status == 401 &&
      (contains(lower, "session authentication is required") ||
       contains(lower, "session authentication") ||
       contains(lower, "session_auth"))) {
    return ErrorKind::SessionAuthRequired;
  }
  if (response.status == 302 || contains(lower, "expired access token") ||
      contains(lower, "expired_access_token")) {
    return ErrorKind::AccessTokenExpired;
  }
  if (contains(lower, "invalid username") ||
      contains(lower, "invalid credentials")) {
    return ErrorKind::InvalidCredentials;
  }
  if (response.status == 401 &&
      contains(lower, "user authentication is required")) {
    return ErrorKind::UserAuthRequired;
  }
  return ErrorKind::Api;
}

} // namespace

ClientConfig ClientConfig::official() { return ClientConfig{}; }

QobuzClient::QobuzClient(Transport &transport, ClientConfig config, Clock clock)
    : transport_(transport), config_(std::move(config)),
      clock_(std::move(clock)) {
  if (!is_https_url(config_.base_url)) {
    throw Error(ErrorKind::Configuration, "base_url must be an https URL");
  }
  if (config_.app_id.empty() || config_.app_secret.empty() ||
      config_.oauth_secret.empty()) {
    throw Error(ErrorKind::Configuration,
                "app_id, app_secret, and oauth_secret are required");
  }
  validate_header_value("X-Device-Platform", config_.device.platform,
                        ErrorKind::Configuration);
  validate_header_value("X-Device-Model", config_.device.model,
                        ErrorKind::Configuration);
  validate_header_value("X-Device-Os-Version", config_.device.os_version,
                        ErrorKind::Configuration);
  validate_header_value("X-Device-Manufacturer-Id",
                        config_.device.manufacturer_id,
                        ErrorKind::Configuration);
  validate_header_value("X-App-Version", config_.device.app_version,
                        ErrorKind::Configuration);
  validate_header_value("User-Agent", user_agent(config_.device),
                        ErrorKind::Configuration);
}

QobuzClient::~QobuzClient() {
  wipe_tokens(tokens_);
  wipe_session(session_);
}

void QobuzClient::set_tokens(OAuthTokens tokens) {
  wipe_tokens(tokens_);
  tokens_ = std::move(tokens);
}

void QobuzClient::set_user(UserInfo user) { user_ = std::move(user); }

void QobuzClient::clear_session() { wipe_session(session_); }

std::int64_t QobuzClient::now() const {
  if (clock_) {
    return clock_();
  }
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

void QobuzClient::append_common_headers(HttpRequest &request) const {
  append_header(request, "X-Device-Platform", config_.device.platform);
  if (!config_.device.model.empty()) {
    append_header(request, "X-Device-Model", config_.device.model);
  }
  if (!config_.device.os_version.empty()) {
    append_header(request, "X-Device-Os-Version", config_.device.os_version);
  }
  if (!config_.device.manufacturer_id.empty()) {
    append_header(request, "X-Device-Manufacturer-Id",
                  config_.device.manufacturer_id);
  }
  append_header(request, "X-App-Version", config_.device.app_version);
  append_header(request, "User-Agent", user_agent(config_.device));
}

HttpRequest QobuzClient::build_request(const std::string &method,
                                       std::string_view endpoint,
                                       const std::vector<NameValue> &query,
                                       const std::vector<NameValue> &form,
                                       const RequestOptions &options) const {
  if (endpoint.empty() || has_control_or_space(endpoint)) {
    throw Error(ErrorKind::InvalidArgument, "invalid API endpoint");
  }
  const std::int64_t timestamp = now();
  std::vector<NameValue> actual_query = query;
  if (options.strong_auth) {
    const std::string signature = compute_request_signature(
        method, endpoint, query, form, timestamp, config_.app_secret);
    actual_query.push_back({"app_id", config_.app_id});
    actual_query.push_back({"request_ts", std::to_string(timestamp)});
    actual_query.push_back({"request_sig", signature});
  } else {
    actual_query.push_back({"app_id", config_.app_id});
  }

  HttpRequest request;
  request.method = method;
  request.url = join_url(config_.base_url, endpoint);
  const std::string encoded_query = encode_query_pairs(actual_query);
  if (!encoded_query.empty()) {
    request.url.push_back('?');
    request.url += encoded_query;
  }
  if (method == "POST") {
    if (options.has_json_body) {
      request.body = options.json_body;
    } else {
      request.body = encode_form_pairs(form);
    }
  }
  append_common_headers(request);
  if (options.include_bearer) {
    if (options.has_bearer_override) {
      validate_header_value("Authorization",
                            "Bearer " + options.bearer_override,
                            ErrorKind::MalformedResponse);
      append_header(request, "Authorization",
                    "Bearer " + options.bearer_override);
    } else if (tokens_.has_value() && !tokens_->access_token.empty()) {
      append_header(request, "Authorization",
                    "Bearer " + tokens_->access_token);
    }
  }
  if (!options.session_id.empty()) {
    append_header(request, "X-Session-Id", options.session_id);
  }
  if (method == "POST") {
    if (options.has_json_body) {
      append_header(request, "Content-Type", "application/json");
    } else if (!form.empty()) {
      append_header(request, "Content-Type",
                    "application/x-www-form-urlencoded");
    }
  }
  return request;
}

HttpResponse QobuzClient::send(const HttpRequest &request) {
  try {
    return transport_.execute(request);
  } catch (const Error &) {
    throw;
  } catch (const std::exception &error) {
    throw Error(ErrorKind::Transport,
                std::string("transport error: ") + error.what());
  }
}

void QobuzClient::throw_api_error(const HttpResponse &response,
                                  std::string_view endpoint) const {
  std::string detail;
  std::string code;
  const ErrorKind kind = classify_error(response, detail, code);
  std::string message = "HTTP " + std::to_string(response.status);
  if (!detail.empty()) {
    message += ": " + detail;
  }
  message += " [" + std::string(endpoint) + "]";
  throw Error(kind, std::move(message), response.status, std::move(code));
}

HttpResponse QobuzClient::execute_with_token_refresh(
    const std::string &method, std::string_view endpoint,
    const std::vector<NameValue> &query, const std::vector<NameValue> &form,
    const RequestOptions &options) {
  HttpResponse response =
      send(build_request(method, endpoint, query, form, options));
  if (is_success(response.status)) {
    return response;
  }
  ErrorKind kind = ErrorKind::Api;
  {
    std::string detail;
    std::string code;
    kind = classify_error(response, detail, code);
  }
  if ((kind == ErrorKind::AccessTokenExpired ||
       kind == ErrorKind::UserAuthRequired) &&
      options.include_bearer && tokens_.has_value() &&
      !tokens_->refresh_token.empty()) {
    refresh_tokens();
    response = send(build_request(method, endpoint, query, form, options));
  }
  return response;
}

Json QobuzClient::parse_api_response(const HttpResponse &response,
                                     std::string_view endpoint) const {
  if (!is_success(response.status)) {
    throw_api_error(response, endpoint);
  }
  if (response.body.empty()) {
    return Json();
  }
  return Json::parse(response.body);
}

Json QobuzClient::request(std::string_view method, std::string_view endpoint,
                          const std::vector<NameValue> &query,
                          const std::vector<NameValue> &form,
                          std::string_view json_body, bool strong_auth,
                          bool include_bearer) {
  const std::string method_name(method);
  if (method_name != "GET" && method_name != "POST") {
    throw Error(ErrorKind::InvalidArgument,
                "only GET and POST API requests are supported");
  }
  if (method_name == "GET" && (!form.empty() || !json_body.empty())) {
    throw Error(ErrorKind::InvalidArgument,
                "GET request cannot have a form or JSON body");
  }
  if (method_name == "POST" && !form.empty() && !json_body.empty()) {
    throw Error(ErrorKind::InvalidArgument,
                "POST request cannot have both form and JSON body");
  }
  RequestOptions options;
  options.strong_auth = strong_auth;
  options.include_bearer = include_bearer;
  if (!json_body.empty()) {
    options.has_json_body = true;
    options.json_body = std::string(json_body);
  }
  const HttpResponse response =
      execute_with_token_refresh(method_name, endpoint, query, form, options);
  return parse_api_response(response, endpoint);
}

Json QobuzClient::post_form(std::string_view endpoint,
                            const std::vector<NameValue> &form,
                            bool strong_auth, bool include_bearer) {
  return request("POST", endpoint, {}, form, {}, strong_auth, include_bearer);
}

Json QobuzClient::post_json(std::string_view endpoint,
                            std::string_view json_body,
                            const std::vector<NameValue> &query,
                            bool strong_auth, bool include_bearer) {
  if (json_body.empty()) {
    throw Error(ErrorKind::InvalidArgument, "JSON request body is empty");
  }
  return request("POST", endpoint, query, {}, json_body, strong_auth,
                 include_bearer);
}

Json QobuzClient::request_with_bearer(std::string_view bearer_token,
                                      std::string_view method,
                                      std::string_view endpoint,
                                      const std::vector<NameValue> &query,
                                      const std::vector<NameValue> &form,
                                      std::string_view json_body) {
  if (bearer_token.empty()) {
    throw Error(ErrorKind::InvalidArgument, "bearer token is empty");
  }
  const std::string method_name(method);
  if (method_name != "GET" && method_name != "POST") {
    throw Error(ErrorKind::InvalidArgument,
                "only GET and POST API requests are supported");
  }
  if (method_name == "GET" && (!form.empty() || !json_body.empty())) {
    throw Error(ErrorKind::InvalidArgument,
                "GET request cannot have a form or JSON body");
  }
  if (method_name == "POST" && !form.empty() && !json_body.empty()) {
    throw Error(ErrorKind::InvalidArgument,
                "POST request cannot have both form and JSON body");
  }
  RequestOptions options;
  options.strong_auth = false;
  options.include_bearer = true;
  options.has_bearer_override = true;
  options.bearer_override = std::string(bearer_token);
  if (!json_body.empty()) {
    options.has_json_body = true;
    options.json_body = std::string(json_body);
  }
  const HttpResponse response =
      send(build_request(method_name, endpoint, query, form, options));
  return parse_api_response(response, endpoint);
}

HttpResponse QobuzClient::fetch_url(
    std::string_view url,
    const std::vector<std::pair<std::string, std::string>> &headers) {
  if (!is_https_url(url)) {
    throw Error(ErrorKind::MalformedResponse, "download URL must use https");
  }
  HttpRequest request;
  request.method = "GET";
  request.url = std::string(url);
  bool has_user_agent = false;
  for (const auto &header : headers) {
    append_header(request, header.first, header.second);
    const std::string lower_name = lowercase(header.first);
    if (lower_name == "user-agent") {
      has_user_agent = true;
    }
  }
  if (!has_user_agent) {
    append_header(request, "User-Agent", user_agent(config_.device));
  }
  return send(request);
}

Bytes QobuzClient::fetch_url_bytes(std::string_view url) {
  const HttpResponse response = fetch_url(url);
  if (!is_success(response.status)) {
    throw_api_error(response, "url");
  }
  return Bytes(response.body.begin(), response.body.end());
}

LoginResponse QobuzClient::perform_login(std::string_view endpoint,
                                         const std::vector<NameValue> &query,
                                         bool strong_auth) {
  RequestOptions options;
  options.strong_auth = strong_auth;
  options.include_bearer = true;
  const HttpRequest request =
      build_request("GET", endpoint, query, {}, options);
  const HttpResponse response = send(request);
  if (!is_success(response.status)) {
    throw_api_error(response, endpoint);
  }
  LoginResponse parsed = parse_login_response(Json::parse(response.body));
  if (parsed.status == "failed") {
    throw Error(ErrorKind::InvalidCredentials, parsed.error_message.empty()
                                                   ? "login failed"
                                                   : parsed.error_message);
  }
  if (!parsed.tokens.has_value()) {
    throw Error(ErrorKind::MalformedResponse,
                "login response does not contain oauth2 tokens");
  }
  wipe_tokens(tokens_);
  tokens_ = *parsed.tokens;
  if (parsed.user.has_value()) {
    user_ = parsed.user;
  }
  return parsed;
}

LoginResponse QobuzClient::login(std::string_view username,
                                 std::string_view password) {
  const std::vector<NameValue> query = {
      {"username", std::string(username)},
      {"password", md5_hex(password)},
  };
  return perform_login("oauth2/login", query, true);
}

LoginResponse QobuzClient::login_google(std::string_view identity_token) {
  if (identity_token.empty()) {
    throw Error(ErrorKind::InvalidArgument, "identity token is empty");
  }
  return perform_login("oauth2/google",
                       {{"identity_token", std::string(identity_token)}},
                       false);
}

LoginResponse QobuzClient::login_facebook(std::string_view access_token,
                                          std::optional<std::int64_t> expires,
                                          std::string_view user_id) {
  if (access_token.empty()) {
    throw Error(ErrorKind::InvalidArgument, "Facebook access token is empty");
  }
  std::vector<NameValue> query = {
      {"facebook_access_token", std::string(access_token)},
  };
  if (expires.has_value()) {
    query.push_back(
        {"facebook_access_token_expires", std::to_string(*expires)});
  }
  add_nonempty(query, "facebook_user_id", user_id);
  return perform_login("oauth2/facebook", query, false);
}

Json QobuzClient::register_account(const RegistrationRequest &request) {
  const std::string password =
      request.hash_password ? md5_hex(request.password) : request.password;
  std::vector<NameValue> form = {
      {"device_manufacturer_id", config_.device.manufacturer_id},
      {"email", request.email},
      {"password", password},
  };
  add_nonempty(form, "birthdate", request.birthdate);
  add_nonempty(form, "gender", request.gender);
  add_nonempty(form, "language_code", request.language_code);
  add_nonempty(form, "postal_code", request.postal_code);
  return post_form("oauth2/register", form, true, true);
}

Json QobuzClient::register_check(const std::vector<NameValue> &fields,
                                 std::string_view language_code) {
  std::vector<NameValue> form = fields;
  add_nonempty(form, "language_code", language_code);
  return post_form("user/registerCheck", form, true, true);
}

Json QobuzClient::reset_password(std::string_view email) {
  if (email.empty()) {
    throw Error(ErrorKind::InvalidArgument, "email is empty");
  }
  return request("GET", "user/resetPassword", {{"email", std::string(email)}});
}

Json QobuzClient::user_get() { return request("GET", "user/get"); }

Json QobuzClient::user_update(const UserUpdate &update) {
  std::vector<NameValue> form;
  add_nonempty(form, "display_name", update.display_name);
  add_nonempty(form, "gender", update.gender);
  add_nonempty(form, "postal_code", update.postal_code);
  add_nonempty(form, "birthdate", update.birthdate);
  return post_form("user/update", form);
}

Json QobuzClient::user_get_optin(std::string_view context) {
  std::vector<NameValue> query;
  add_nonempty(query, "context", context);
  return request("GET", "user/getOptin", query);
}

Json QobuzClient::user_update_optin(std::string_view newsletter_list,
                                    std::string_view push_list,
                                    std::string_view context) {
  std::vector<NameValue> form;
  add_nonempty(form, "newsletterList", newsletter_list);
  add_nonempty(form, "pushList", push_list);
  add_nonempty(form, "context", context);
  return post_form("user/updateOptin", form);
}

Json QobuzClient::user_plan() { return request("GET", "user/plan"); }

Json QobuzClient::user_get_store() { return request("GET", "user/getStore"); }

Json QobuzClient::googleplay_offer_eligibility() {
  return request("GET", "googleplay/offerEligibility", {}, {}, {}, true);
}

Json QobuzClient::googleplay_subscribe(std::string_view sku,
                                       std::string_view purchase_token) {
  const std::vector<NameValue> form = {
      {"sku", std::string(sku)},
      {"purchase_token", std::string(purchase_token)},
  };
  return post_form("googleplay/subscribe", form, true, true);
}

Json QobuzClient::qws_delegate_auth(std::string_view q_app_id) {
  return post_form("qws/delegateAuth", {{"q_app_id", std::string(q_app_id)}},
                   true, true);
}

Json QobuzClient::qws_create_token(std::string_view jwt) {
  return post_form("qws/createToken", {{"jwt", std::string(jwt)}}, true, true);
}

Json QobuzClient::album_search(std::string_view query, int limit, int offset) {
  return request("GET", "album/search",
                 {{"query", std::string(query)},
                  {"limit", std::to_string(limit)},
                  {"offset", std::to_string(offset)}});
}

Json QobuzClient::track_search(std::string_view query, int limit, int offset) {
  return request("GET", "track/search",
                 {{"query", std::string(query)},
                  {"limit", std::to_string(limit)},
                  {"offset", std::to_string(offset)}});
}

Json QobuzClient::artist_search(std::string_view query, int limit, int offset) {
  return request("GET", "artist/search",
                 {{"query", std::string(query)},
                  {"limit", std::to_string(limit)},
                  {"offset", std::to_string(offset)}});
}

Json QobuzClient::playlist_search(std::string_view query, int limit,
                                  int offset) {
  return request("GET", "playlist/search",
                 {{"query", std::string(query)},
                  {"limit", std::to_string(limit)},
                  {"offset", std::to_string(offset)}});
}

Json QobuzClient::story_search(std::string_view query, int limit, int offset,
                               std::string_view ctrl_facet,
                               std::string_view filter_section) {
  std::vector<NameValue> params = {
      {"query", std::string(query)},
      {"limit", std::to_string(limit)},
      {"offset", std::to_string(offset)},
  };
  add_nonempty(params, "ctrl_facet", ctrl_facet);
  add_nonempty(params, "filter_section", filter_section);
  return request("GET", "story/search", params);
}

Json QobuzClient::most_popular(std::string_view query, int limit, int offset) {
  std::vector<NameValue> params;
  add_nonempty(params, "query", query);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "most-popular/get", params);
}

Json QobuzClient::dynamic_suggest(std::string_view json_body) {
  return post_json("dynamic/suggest", json_body);
}

Json QobuzClient::album_get(std::string_view album_id, std::string_view extra,
                            int limit, int offset) {
  if (album_id.empty()) {
    throw Error(ErrorKind::InvalidArgument, "album_id is empty");
  }
  std::vector<NameValue> params = {{"album_id", std::string(album_id)}};
  add_nonempty(params, "extra", extra);
  add_int_if_nonnegative(params, "limit", limit);
  add_int_if_nonnegative(params, "offset", offset);
  return request("GET", "album/get", params);
}

AlbumDetails QobuzClient::album_details(std::string_view album_id) {
  return parse_album_details(album_get(album_id), album_id);
}

Json QobuzClient::album_suggest(std::string_view album_id) {
  return request("GET", "album/suggest", {{"album_id", std::string(album_id)}});
}

Json QobuzClient::album_story(std::string_view album_id, int offset,
                              int limit) {
  return request("GET", "album/story",
                 {{"album_id", std::string(album_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::artist_page(std::string_view artist_id) {
  return request("GET", "artist/page", {{"artist_id", std::string(artist_id)}});
}

ArtistDetails QobuzClient::artist_details(std::string_view artist_id) {
  return parse_artist_details(artist_page(artist_id));
}

Json QobuzClient::artist_releases(std::string_view artist_id,
                                  std::string_view extra, int limit, int offset,
                                  std::string_view release_type,
                                  std::string_view filter,
                                  std::string_view sort,
                                  std::string_view order) {
  std::vector<NameValue> params = {{"artist_id", std::string(artist_id)}};
  add_nonempty(params, "extra", extra);
  add_int_if_nonnegative(params, "limit", limit);
  add_int_if_nonnegative(params, "offset", offset);
  add_nonempty(params, "release_type", release_type);
  add_nonempty(params, "filter", filter);
  add_nonempty(params, "sort", sort);
  add_nonempty(params, "order", order);
  return request("GET", "artist/getReleasesList", params);
}

Json QobuzClient::artist_similar(std::string_view artist_id, int limit,
                                 int offset) {
  return request("GET", "artist/getSimilarArtists",
                 {{"artist_id", std::string(artist_id)},
                  {"limit", std::to_string(limit)},
                  {"offset", std::to_string(offset)}});
}

Json QobuzClient::artist_playlists(std::string_view artist_id, int offset,
                                   int limit) {
  return request("GET", "artist/playlists",
                 {{"artist_id", std::string(artist_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::artist_story(std::string_view artist_id, int offset,
                               int limit) {
  return request("GET", "artist/story",
                 {{"artist_id", std::string(artist_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::artist_get_image(std::string_view json_body) {
  return post_json("artist/getImage", json_body);
}

Json QobuzClient::label_explore(int offset, int limit) {
  return request(
      "GET", "label/explore",
      {{"offset", std::to_string(offset)}, {"limit", std::to_string(limit)}});
}

Json QobuzClient::label_page(std::string_view label_id) {
  return request("GET", "label/page", {{"label_id", std::string(label_id)}});
}

LabelDetails QobuzClient::label_details(std::string_view label_id) {
  return parse_label_details(label_page(label_id));
}

Json QobuzClient::label_list(std::string_view json_body) {
  return post_json("label/getList", json_body);
}

Json QobuzClient::label_albums(std::string_view label_id,
                               std::string_view genre_ids,
                               std::string_view from_date,
                               std::string_view to_date, std::string_view sort,
                               std::string_view order, int limit, int offset) {
  std::vector<NameValue> params = {{"label_id", std::string(label_id)}};
  add_nonempty(params, "genre_ids", genre_ids);
  add_nonempty(params, "from_date", from_date);
  add_nonempty(params, "to_date", to_date);
  add_nonempty(params, "sort", sort);
  add_nonempty(params, "order", order);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "label/getAlbums", params);
}

Json QobuzClient::label_awarded_releases(std::string_view label_id,
                                         std::string_view genre_ids,
                                         std::string_view sort,
                                         std::string_view order, int limit,
                                         int offset) {
  std::vector<NameValue> params = {{"label_id", std::string(label_id)}};
  add_nonempty(params, "genre_ids", genre_ids);
  add_nonempty(params, "sort", sort);
  add_nonempty(params, "order", order);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "label/getAwardedReleases", params);
}

Json QobuzClient::label_top_artists(std::string_view label_id, int offset,
                                    int limit) {
  return request("GET", "label/getTopArtists",
                 {{"label_id", std::string(label_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::label_playlists(std::string_view label_id, int offset,
                                  int limit) {
  return request("GET", "label/getPlaylists",
                 {{"label_id", std::string(label_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::label_story(std::string_view label_id, int offset,
                              int limit) {
  return request("GET", "label/story",
                 {{"label_id", std::string(label_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::label_next_releases(std::string_view label_id,
                                      std::string_view genre_ids, int limit,
                                      int offset) {
  std::vector<NameValue> params = {{"label_id", std::string(label_id)}};
  add_nonempty(params, "genre_ids", genre_ids);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "label/getNextReleases", params);
}

Json QobuzClient::award_explore(int offset, int limit) {
  return request(
      "GET", "award/explore",
      {{"offset", std::to_string(offset)}, {"limit", std::to_string(limit)}});
}

Json QobuzClient::award_page(std::string_view award_id) {
  return request("GET", "award/page", {{"award_id", std::string(award_id)}});
}

AwardDetails QobuzClient::award_details(std::string_view award_id) {
  return parse_award_details(award_page(award_id));
}

Json QobuzClient::award_albums(std::string_view award_id,
                               std::string_view genre_ids,
                               std::string_view sort, std::string_view order,
                               int limit, int offset) {
  std::vector<NameValue> params = {{"award_id", std::string(award_id)}};
  add_nonempty(params, "genre_ids", genre_ids);
  add_nonempty(params, "sort", sort);
  add_nonempty(params, "order", order);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "award/getAlbums", params);
}

Json QobuzClient::award_playlists(std::string_view award_id, int offset,
                                  int limit) {
  return request("GET", "award/getPlaylists",
                 {{"award_id", std::string(award_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::award_story(std::string_view award_id, int offset,
                              int limit) {
  return request("GET", "award/story",
                 {{"award_id", std::string(award_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::genre_list(int limit, int offset, int parent_id) {
  std::vector<NameValue> params;
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  if (parent_id >= 0) {
    add_int(params, "parent_id", parent_id);
  }
  return request("GET", "genre/list", params);
}

Json QobuzClient::discover_index(std::string_view genre_ids) {
  std::vector<NameValue> params;
  add_nonempty(params, "genre_ids", genre_ids);
  return request("GET", "discover/index", params);
}

Json QobuzClient::discover_new_releases(std::string_view genre_ids, int limit,
                                        int offset) {
  std::vector<NameValue> params;
  add_nonempty(params, "genre_ids", genre_ids);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "discover/newReleases", params);
}

Json QobuzClient::discover_album_of_the_week(std::string_view genre_ids,
                                             int limit, int offset) {
  std::vector<NameValue> params;
  add_nonempty(params, "genre_ids", genre_ids);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "discover/albumOfTheWeek", params);
}

Json QobuzClient::discover_most_streamed(std::string_view genre_ids, int limit,
                                         int offset) {
  std::vector<NameValue> params;
  add_nonempty(params, "genre_ids", genre_ids);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "discover/mostStreamed", params);
}

Json QobuzClient::discover_qobuzissims(std::string_view genre_ids, int limit,
                                       int offset) {
  std::vector<NameValue> params;
  add_nonempty(params, "genre_ids", genre_ids);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "discover/qobuzissims", params);
}

Json QobuzClient::discover_press_award(std::string_view genre_ids, int limit,
                                       int offset) {
  std::vector<NameValue> params;
  add_nonempty(params, "genre_ids", genre_ids);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "discover/pressAward", params);
}

Json QobuzClient::discover_ideal_discography(std::string_view mode,
                                             std::string_view genre_ids,
                                             int limit, int offset) {
  std::vector<NameValue> params;
  add_nonempty(params, "mode", mode);
  add_nonempty(params, "genre_ids", genre_ids);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "discover/idealDiscography", params);
}

Json QobuzClient::discover_playlists(std::string_view tags,
                                     std::string_view genre_ids, int limit,
                                     int offset) {
  std::vector<NameValue> params;
  add_nonempty(params, "tags", tags);
  add_nonempty(params, "genre_ids", genre_ids);
  add_int(params, "limit", limit);
  add_int(params, "offset", offset);
  return request("GET", "discover/playlists", params);
}

Json QobuzClient::radio_album(std::string_view album_id) {
  return request("GET", "radio/album", {{"album_id", std::string(album_id)}});
}

Json QobuzClient::radio_artist(std::string_view artist_id) {
  return request("GET", "radio/artist",
                 {{"artist_id", std::string(artist_id)}});
}

Json QobuzClient::radio_track(std::string_view track_id) {
  return request("GET", "radio/track", {{"track_id", std::string(track_id)}});
}

Json QobuzClient::track_get(std::string_view track_id) {
  return request("GET", "track/get", {{"track_id", std::string(track_id)}});
}

TrackDetails QobuzClient::track_details(std::string_view track_id) {
  return parse_track_details(track_get(track_id));
}

Json QobuzClient::track_get_list(std::string_view json_body) {
  return post_json("track/getList", json_body);
}

LegacyMediaFile QobuzClient::legacy_file_url(std::string_view track_id,
                                             int format_id,
                                             std::string_view intent,
                                             bool sample) {
  const std::vector<NameValue> query = {
      {"track_id", std::string(track_id)},
      {"format_id", std::to_string(format_id)},
      {"intent", std::string(intent)},
      {"sample", sample ? "true" : "false"},
  };
  return parse_legacy_media_file(get_json("track/getFileUrl", query, true));
}

Json QobuzClient::meta_get_list(std::string_view json_body) {
  return post_json("meta/getList", json_body);
}

Json QobuzClient::protected_urls(std::string_view keys) {
  return request("GET", "file/getProtectedUrls", {{"keys", std::string(keys)}});
}

OAuthTokens QobuzClient::refresh_tokens() {
  if (!tokens_.has_value() || tokens_->refresh_token.empty()) {
    throw Error(ErrorKind::RefreshTokenInvalid,
                "no refresh token is available");
  }
  const std::vector<NameValue> form = {
      {"client_id", config_.app_id},
      {"client_secret", config_.oauth_secret},
      {"refresh_token", tokens_->refresh_token},
      {"grant_type", "refresh_token"},
  };
  RequestOptions options;
  options.strong_auth = false;
  options.include_bearer = true;
  const HttpRequest request =
      build_request("POST", "oauth2/token", {}, form, options);
  const HttpResponse response = send(request);
  if (!is_success(response.status)) {
    throw_api_error(response, "oauth2/token");
  }
  OAuthTokens refreshed = parse_oauth_tokens(Json::parse(response.body));
  wipe_tokens(tokens_);
  tokens_ = refreshed;
  return refreshed;
}

SessionInfo QobuzClient::start_session() {
  const std::vector<NameValue> form = {{"profile", "qbz-1"}};
  RequestOptions options;
  options.strong_auth = true;
  options.include_bearer = true;
  // The shipped app invokes session/start through its token manager
  // (defpackage.aue calls vte.a), so an expired access token triggers one
  // refresh and retry here too.
  const HttpResponse response =
      execute_with_token_refresh("POST", "session/start", {}, form, options);
  if (!is_success(response.status)) {
    throw_api_error(response, "session/start");
  }
  SessionInfo info = parse_session_info(Json::parse(response.body));
  wipe_session(session_);
  session_ = info;
  return info;
}

SessionInfo QobuzClient::ensure_session() {
  if (session_.has_value() && now() < session_->expires_at - 30) {
    return *session_;
  }
  return start_session();
}

namespace {

void append_selection_ids(std::vector<NameValue> &query,
                          const QobuzClient::FavoriteSelection &selection) {
  add_nonempty(query, "album_ids", join_ids(selection.album_ids));
  add_nonempty(query, "artist_ids", join_ids(selection.artist_ids));
  add_nonempty(query, "track_ids", join_ids(selection.track_ids));
  add_nonempty(query, "label_ids", join_ids(selection.label_ids));
  add_nonempty(query, "award_ids", join_ids(selection.award_ids));
}

} // namespace

Json QobuzClient::favorite_create(const FavoriteSelection &selection) {
  std::vector<NameValue> query;
  append_selection_ids(query, selection);
  return request("GET", "favorite/create", query);
}

Json QobuzClient::favorite_delete(const FavoriteSelection &selection) {
  std::vector<NameValue> query;
  append_selection_ids(query, selection);
  return request("GET", "favorite/delete", query);
}

Json QobuzClient::favorite_ids() {
  return request("GET", "favorite/getUserFavoriteIds");
}

Json QobuzClient::favorite_get(std::string_view type, int limit, int offset) {
  std::vector<NameValue> query;
  add_nonempty(query, "type", type);
  add_int(query, "limit", limit);
  add_int(query, "offset", offset);
  return request("GET", "favorite/getUserFavorites", query);
}

Json QobuzClient::favorite_new_releases(std::string_view type, int limit,
                                        int offset) {
  std::vector<NameValue> query;
  add_nonempty(query, "type", type);
  add_int(query, "limit", limit);
  add_int(query, "offset", offset);
  return request("GET", "favorite/getNewReleases", query);
}

Json QobuzClient::playlist_get(std::string_view playlist_id, int limit,
                               int offset, std::string_view extra) {
  if (playlist_id.empty()) {
    throw Error(ErrorKind::InvalidArgument, "playlist_id is empty");
  }
  std::vector<NameValue> query = {{"playlist_id", std::string(playlist_id)}};
  add_int_if_nonnegative(query, "limit", limit);
  add_int_if_nonnegative(query, "offset", offset);
  add_nonempty(query, "extra", extra);
  return request("GET", "playlist/get", query);
}

PlaylistSummary QobuzClient::playlist_summary(std::string_view playlist_id) {
  return parse_playlist_summary(playlist_get(playlist_id));
}

Json QobuzClient::playlist_get_featured(std::string_view type,
                                        std::string_view genre_ids,
                                        std::string_view tags, int limit,
                                        int offset) {
  std::vector<NameValue> query;
  add_nonempty(query, "type", type);
  add_nonempty(query, "genre_ids", genre_ids);
  add_nonempty(query, "tags", tags);
  add_int(query, "limit", limit);
  add_int(query, "offset", offset);
  return request("GET", "playlist/getFeatured", query);
}

Json QobuzClient::playlist_story(std::string_view playlist_id, int offset,
                                 int limit) {
  return request("GET", "playlist/story",
                 {{"playlist_id", std::string(playlist_id)},
                  {"offset", std::to_string(offset)},
                  {"limit", std::to_string(limit)}});
}

Json QobuzClient::playlist_user_playlists(std::string_view filter,
                                          std::string_view order, int limit,
                                          int offset) {
  std::vector<NameValue> query;
  add_nonempty(query, "filter", filter);
  add_nonempty(query, "order", order);
  add_int(query, "limit", limit);
  add_int(query, "offset", offset);
  return request("GET", "playlist/getUserPlaylists", query);
}

Json QobuzClient::playlist_user_playlist_ids() {
  return request("GET", "playlist/getUserPlaylistIds");
}

Json QobuzClient::playlist_create(const PlaylistEdit &playlist) {
  std::vector<NameValue> form = {
      {"name", playlist.name},
      {"description", playlist.description},
  };
  if (!playlist.track_ids.empty()) {
    add_nonempty(form, "track_ids", join_ids(playlist.track_ids));
  }
  add_nonempty(form, "album_id", playlist.album_id);
  add_optional_bool_field(form, "is_public", playlist.is_public);
  add_optional_bool_field(form, "is_collaborative", playlist.is_collaborative);
  return post_form("playlist/create", form);
}

Json QobuzClient::playlist_update(const PlaylistEdit &playlist) {
  if (playlist.playlist_id.empty()) {
    throw Error(ErrorKind::InvalidArgument, "playlist_id is empty");
  }
  std::vector<NameValue> form = {
      {"playlist_id", playlist.playlist_id},
      {"name", playlist.name},
      {"description", playlist.description},
  };
  if (!playlist.track_ids.empty()) {
    add_nonempty(form, "track_ids", join_ids(playlist.track_ids));
  }
  add_nonempty(form, "album_id", playlist.album_id);
  add_optional_bool_field(form, "is_public", playlist.is_public);
  add_optional_bool_field(form, "is_collaborative", playlist.is_collaborative);
  return post_form("playlist/update", form);
}

Json QobuzClient::playlist_delete(std::string_view playlist_id) {
  return request("GET", "playlist/delete",
                 {{"playlist_id", std::string(playlist_id)}});
}

Json QobuzClient::playlist_add_tracks(std::string_view playlist_id,
                                      const std::vector<std::string> &track_ids,
                                      bool no_duplicate) {
  return post_form("playlist/addTracks",
                   {{"playlist_id", std::string(playlist_id)},
                    {"track_ids", join_ids(track_ids)},
                    {"no_duplicate", no_duplicate ? "true" : "false"}});
}

Json QobuzClient::playlist_delete_tracks(
    std::string_view playlist_id,
    const std::vector<std::string> &playlist_track_ids) {
  return post_form("playlist/deleteTracks",
                   {{"playlist_id", std::string(playlist_id)},
                    {"playlist_track_ids", join_ids(playlist_track_ids)}});
}

Json QobuzClient::playlist_update_positions(
    const std::vector<std::string> &playlist_ids) {
  return post_form("playlist/updatePlaylistsPosition",
                   {{"playlist_ids", join_ids(playlist_ids)}});
}

Json QobuzClient::playlist_subscribe(std::string_view playlist_id) {
  return request("GET", "playlist/subscribe",
                 {{"playlist_id", std::string(playlist_id)}});
}

Json QobuzClient::playlist_unsubscribe(std::string_view playlist_id) {
  return request("GET", "playlist/unsubscribe",
                 {{"playlist_id", std::string(playlist_id)}});
}

Json QobuzClient::user_purchases(std::string_view type, int limit, int offset) {
  std::vector<NameValue> query;
  add_nonempty(query, "type", type);
  add_int(query, "limit", limit);
  add_int(query, "offset", offset);
  return request("GET", "purchase/getUserPurchases", query);
}

QobuzClient::BookletDownload
QobuzClient::download_booklet(const AlbumDetails &album,
                              const std::optional<std::string> &goody_id,
                              bool prefer_original_url) {
  if (album.goodies.empty()) {
    throw Error(ErrorKind::UnsupportedMedia, "album has no goodies");
  }
  const Goody *selected = nullptr;
  for (const Goody &goody : album.goodies) {
    if (goody_id.has_value() && std::to_string(goody.id) != *goody_id) {
      continue;
    }
    if (!goody.url.empty() || !goody.original_url.empty()) {
      selected = &goody;
      break;
    }
  }
  if (selected == nullptr) {
    if (goody_id.has_value()) {
      throw Error(ErrorKind::InvalidArgument,
                  "requested goody was not found or has no URL");
    }
    throw Error(ErrorKind::UnsupportedMedia, "album has no downloadable goody");
  }
  std::vector<std::pair<std::string, std::string>> candidates;
  auto add_candidate = [&](const char *field, const std::string &url) {
    if (!url.empty()) {
      candidates.emplace_back(field, url);
    }
  };
  if (prefer_original_url) {
    add_candidate("original_url", selected->original_url);
    add_candidate("url", selected->url);
  } else {
    add_candidate("url", selected->url);
    add_candidate("original_url", selected->original_url);
  }
  std::string failure = "no https URL";
  for (const auto &[field, url] : candidates) {
    if (!is_https_url(url)) {
      failure = "non-https URL";
      continue;
    }
    const HttpResponse response = fetch_url(url);
    if (!is_success(response.status)) {
      failure = "HTTP " + std::to_string(response.status);
      continue;
    }
    if (response.body.size() < 5 || response.body.compare(0, 5, "%PDF-") != 0) {
      failure = "response is not a PDF";
      continue;
    }
    BookletDownload result;
    result.goody_id = std::to_string(selected->id);
    result.source_field = field;
    result.pdf.assign(response.body.begin(), response.body.end());
    return result;
  }
  throw Error(ErrorKind::MalformedResponse,
              "booklet download failed: " + failure);
}

Json QobuzClient::club_auth_init() { return request("GET", "club/authInit"); }

Json QobuzClient::club_auth_refresh(std::string_view circle_refresh_token) {
  if (circle_refresh_token.empty()) {
    throw Error(ErrorKind::InvalidArgument, "circle refresh token is empty");
  }
  return post_form("club/authRefresh", {{"circle_refresh_token",
                                         std::string(circle_refresh_token)}});
}

Json QobuzClient::club_headless_request(std::string_view club_access_token,
                                        std::string_view method,
                                        std::string_view path,
                                        const std::vector<NameValue> &query,
                                        std::string_view json_body) {
  if (path.rfind("headless/v1/", 0) != 0) {
    throw Error(ErrorKind::InvalidArgument,
                "club path must start with headless/v1/");
  }
  return request_with_bearer(club_access_token, method, path, query, {},
                             json_body);
}

Bytes QobuzClient::current_session_key(const SessionInfo &session) {
  return derive_session_key(config_.app_secret, session.info);
}

Json QobuzClient::get_json(std::string_view endpoint,
                           const std::vector<NameValue> &query,
                           bool strong_auth) {
  RequestOptions options;
  options.strong_auth = strong_auth;
  options.include_bearer = true;
  const HttpResponse response =
      execute_with_token_refresh("GET", endpoint, query, {}, options);
  if (!is_success(response.status)) {
    throw_api_error(response, endpoint);
  }
  if (response.body.empty()) {
    throw Error(ErrorKind::MalformedResponse, "API returned an empty body");
  }
  return Json::parse(response.body);
}

Json QobuzClient::catalog_search(std::string_view query, int limit, int offset,
                                 std::string_view type) {
  std::vector<NameValue> params = {
      {"query", std::string(query)},
      {"limit", std::to_string(limit)},
      {"offset", std::to_string(offset)},
  };
  add_nonempty(params, "type", type);
  return request("GET", "catalog/search", params);
}

LyricsUrlInfo
QobuzClient::lyrics_url(const std::string &track_id,
                        const std::optional<std::string> &language) {
  std::vector<NameValue> query = {{"track_id", track_id}};
  if (language.has_value()) {
    query.push_back({"language", *language});
  }
  RequestOptions options;
  options.strong_auth = true;
  options.include_bearer = true;
  const HttpResponse response =
      execute_with_token_refresh("GET", "track/lyricsUrl", query, {}, options);
  if (!is_success(response.status)) {
    throw_api_error(response, "track/lyricsUrl");
  }
  return parse_lyrics_urls(Json::parse(response.body));
}

QobuzClient::LyricsFetchResult QobuzClient::fetch_lyrics(
    const std::string &track_id, const std::optional<std::string> &language,
    std::string_view country_code, std::string_view language_code) {
  LyricsFetchResult result;
  result.urls = lyrics_url(track_id, language);
  if (!is_https_url(result.urls.lyrics_url)) {
    throw Error(ErrorKind::MalformedResponse,
                "lyrics_url must be an https URL");
  }
  HttpRequest request;
  request.method = "GET";
  request.url = result.urls.lyrics_url;
  append_header(request, "User-Agent", user_agent(config_.device));
  const HttpResponse response = send(request);
  if (!is_success(response.status)) {
    throw_api_error(response, "lyrics_url");
  }
  result.response = parse_lyrics_response(Json::parse(response.body));
  result.selected = select_lyrics(result.response, country_code, language_code);
  return result;
}

MediaFileResult QobuzClient::file_url(const std::string &track_id,
                                      int format_id, std::string_view intent) {
  const std::vector<NameValue> query = {
      {"track_id", track_id},
      {"format_id", std::to_string(format_id)},
      {"intent", std::string(intent)},
  };
  int session_retries = 0;
  while (true) {
    const SessionInfo active_session = ensure_session();
    RequestOptions options;
    options.strong_auth = true;
    options.include_bearer = true;
    options.session_id = active_session.session_id;
    const HttpResponse response =
        execute_with_token_refresh("GET", "file/url", query, {}, options);
    if (!is_success(response.status)) {
      try {
        throw_api_error(response, "file/url");
      } catch (const Error &error) {
        if (error.kind() == ErrorKind::SessionAuthRequired &&
            session_retries < 3) {
          wipe_session(session_);
          ++session_retries;
          continue;
        }
        throw;
      }
    }
    const Json json = Json::parse(response.body);
    const std::string file_type = json.string_or("file_type");
    if (file_type.empty()) {
      throw Error(ErrorKind::MalformedResponse,
                  "file/url response has no file_type");
    }
    if (file_type == "full") {
      const DashMediaDescriptor descriptor = parse_dash_media_descriptor(json);
      const Bytes session_key = current_session_key(active_session);
      return build_full_media_file(descriptor, view(session_key));
    }
    if (file_type == "preview") {
      const PreviewMediaFiles files = parse_preview_media_files(json);
      const auto selected = select_preview_file(files, format_id);
      if (!selected.has_value()) {
        std::string restrictions;
        for (const auto &restriction : files.restrictions) {
          if (!restrictions.empty()) {
            restrictions += ", ";
          }
          restrictions += restriction;
        }
        if (restrictions.empty()) {
          restrictions = "no preview object";
        }
        throw Error(ErrorKind::UnsupportedMedia, restrictions);
      }
      PreviewMediaResult result;
      result.track_id = files.track_id;
      result.format_id = selected->format_id;
      result.duration = selected->duration;
      result.mime_type = selected->mime_type;
      result.url = selected->url;
      result.blob = files.blob;
      return result;
    }
    return UnknownMediaFile{file_type};
  }
}

} // namespace kbproto
