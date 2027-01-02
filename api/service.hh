#pragma once

// Qobuz service facade: OAuth2 tokens and refresh, session/start, strong-auth
// signing, file/url DASH descriptors, encrypted segments, lyrics, booklets
// and downloads for the current official application protocol.

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "curl_http.hh"
#include "../core/errors.hh"
#include "../core/models.hh"

namespace kb {

struct QobuzServiceState;

class QobuzApiService {
public:
    struct Config {
        // Explicit credentials override the official application constants.
        // Empty values fall back to the official Qobuz Android 10.4.0.0
        // values (or, in create(), a .env file when present).
        std::string app_id;
        std::string app_secret;
        std::string oauth_secret;
        // PEM CA bundle path for TLS verification (required on Android).
        std::string ca_bundle_path;
        // Optional .env path used by create() and credential persistence.
        // Empty disables persistence.
        std::string env_path;
        // Optional API base URL override (must be https).
        std::string base_url;
        // Device headers/User-Agent prefix matching the official application.
        // platform/model default to the literals used by the shipped app;
        // os_version and manufacturer_id are omitted when empty. When
        // user_agent_prefix is set the User-Agent becomes
        // "<prefix> QobuzMobileAndroid/10.4.0.0-b26122209".
        std::string device_platform = "android";
        std::string device_model = "Android";
        std::string device_os_version;
        std::string device_manufacturer_id;
        std::string user_agent_prefix;
    };

    // Explicit configuration; empty credential fields use the official app
    // credentials.
    static Result<QobuzApiService> with_credentials(Config config);

    // Uses explicit credentials, else .env_path, else the official values.
    static Result<QobuzApiService> create(Config config);

    // --- Authentication ----------------------------------------------------

    // Current OAuth2 login (signed GET oauth2/login with MD5 password).
    // Returns (access_token, user_id).
    Result<std::pair<std::string, int64_t>> login(const std::string &email,
                                                  const std::string &password);

    // Validates a stored access token with /user/get and returns the account
    // country code ("US", "GB", ...).
    Result<std::string> login_with_token(const std::string &user_id,
                                         const std::string &auth_token);

    // Credential lookup: QOBUZ_USER_ID + QOBUZ_USER_AUTH_TOKEN, then
    // QOBUZ_EMAIL/QOBUZ_USERNAME + QOBUZ_PASSWORD.
    Result<void> authenticate_with_getter(
        const std::function<std::optional<std::string>(const char *)> &get_env);

    // Replaces the configured credentials with the official current values
    // and persists them through env_path/listener.
    Result<void> refresh_app_credentials();

    // Invoked after a successful credential refresh/adoption so the host can
    // persist the new (app_id, app_secret) pair. May fire from any thread.
    void set_credentials_listener(
        std::function<void(const std::string &, const std::string &)> cb);

    // Modern token/session state.
    void set_tokens(OAuthTokens tokens);
    std::optional<OAuthTokens> tokens() const;
    Result<OAuthTokens> refresh_tokens();
    Result<SessionInfo> start_session();
    void clear_session();

    // --- Account -----------------------------------------------------------

    Result<UserInfo> get_user() const;
    Result<arc::json::Value> get_artist_page(int artist_id) const;

    // Generic raw API GET matching the protocol core request layer. Use this
    // for endpoints/fields not covered by typed helpers (for example
    // "album/get", "track/get", "playlist/get", "label/page", "award/page").
    // `params` are decoded name/value pairs; strong_auth adds request_ts and
    // request_sig.
    Result<arc::json::Value> get_json(
        const std::string &endpoint,
        const std::vector<std::pair<std::string, std::string>> &params = {},
        bool strong_auth = false) const;

    // --- Search ------------------------------------------------------------

    Result<SearchResult> search_catalog(const std::string &query,
                                        std::optional<int> limit = {},
                                        std::optional<int> offset = {}) const;
    Result<ItemSearchResult<std::shared_ptr<Album>>> search_albums(
        const std::string &query, std::optional<int> limit = {},
        std::optional<int> offset = {}) const;
    Result<ItemSearchResult<std::shared_ptr<Artist>>> search_artists(
        const std::string &query, std::optional<int> limit = {},
        std::optional<int> offset = {}) const;
    Result<ItemSearchResult<std::shared_ptr<Track>>> search_tracks(
        const std::string &query, std::optional<int> limit = {},
        std::optional<int> offset = {}) const;
    Result<ItemSearchResult<std::shared_ptr<Playlist>>> search_playlists(
        const std::string &query, std::optional<int> limit = {},
        std::optional<int> offset = {}) const;

    // --- Browse ------------------------------------------------------------

    Result<Album> get_album(const std::string &album_id,
                            const std::optional<std::string> &extra = {}) const;
    Result<Artist> get_artist(int artist_id,
                              const std::optional<std::string> &extra = {}) const;
    Result<Track> get_track(int track_id) const;
    Result<Playlist> get_playlist(const std::string &playlist_id,
                                  const std::optional<std::string> &extra = {}) const;
    Result<ItemSearchResult<std::shared_ptr<Album>>> get_release_list(
        int artist_id, std::optional<int> limit = {},
        std::optional<int> offset = {}) const;

    // --- Media (file/url DASH descriptors) ---------------------------------

    Result<MediaFileResult> get_media_file(std::int64_t track_id, int format_id,
                                           const std::string &intent = "stream") const;
    Result<FullMediaFile> get_full_media_file(std::int64_t track_id, int format_id,
                                              const std::string &intent = "stream") const;

    // --- Lyrics / booklet --------------------------------------------------

    Result<LyricsUrlInfo> get_lyrics_url(
        int track_id, const std::optional<std::string> &language = {}) const;
    Result<LyricsFetchResult> fetch_lyrics(
        int track_id, const std::optional<std::string> &language = {},
        const std::string &country_code = {},
        const std::string &language_code = {}) const;
    Result<BookletDownload> download_booklet(
        const Album &album,
        const std::optional<std::string> &goody_id = {},
        bool prefer_original_url = false) const;
    Result<BookletDownload> download_album_booklet(
        const std::string &album_id,
        const std::optional<std::string> &goody_id = {},
        bool prefer_original_url = false) const;

    // --- Favorites ---------------------------------------------------------

    Result<void> add_user_favorites(const std::vector<int> &item_ids,
                                    const std::string &item_type) const;
    Result<void> delete_user_favorites(const std::vector<int> &item_ids,
                                       const std::string &item_type) const;
    // String-ID overloads for album/label/award ids (including alphanumeric
    // Qobuz album ids).
    Result<void> add_user_favorites(const std::vector<std::string> &item_ids,
                                    const std::string &item_type) const;
    Result<void> delete_user_favorites(
        const std::vector<std::string> &item_ids,
        const std::string &item_type) const;
    Result<UserFavorites> get_user_favorites(const std::string &item_type,
                                             std::optional<int> limit = {},
                                             std::optional<int> offset = {}) const;
    Result<UserFavorites> get_user_favorite_ids() const;

    // --- State -------------------------------------------------------------

    const std::string &base_url() const { return base_url_; }
    std::string app_id() const;
    std::string app_secret() const;
    std::string oauth_secret() const;
    Result<std::string> require_auth_token() const;
    bool is_authenticated() const;

    // Bounded HTTPS GET used by the downloader and CDN helpers (HTTPS-only
    // redirects, timeout, response-size limit, optional cancel).
    Result<HttpResponse> cdn_get(
        const std::string &url,
        const std::vector<std::string> &headers = {},
        const std::atomic<bool> *cancel = nullptr) const;

private:
    QobuzApiService() = default;

    static Result<QobuzApiService> build_service(Config config);

    std::shared_ptr<QobuzServiceState> state_;
    std::string base_url_;
};

} // namespace kb
