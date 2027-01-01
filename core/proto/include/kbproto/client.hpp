#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "kbproto/http.hpp"
#include "kbproto/json.hpp"
#include "kbproto/models.hpp"
#include "kbproto/signing.hpp"

namespace kbproto {

struct DeviceInfo {
  std::string platform = "android";
  std::string model = "Android";
  std::string os_version = "";
  std::string manufacturer_id;
  std::string app_version = "10.4.0.0";
  std::string user_agent_prefix;
  std::string user_agent_suffix = "QobuzMobileAndroid/10.4.0.0-b26122209";
};

struct ClientConfig {
  std::string base_url = "https://www.qobuz.com/api.json/0.2/";
  std::string app_id = "312369995";
  std::string app_secret = "e79f8b9be485692b0e5f9dd895826368";
  std::string oauth_secret = "828193befd12dc579e9cc1d402d3be1e";
  DeviceInfo device;

  static ClientConfig official();
};

using Clock = std::function<std::int64_t()>;

using MediaFileResult =
    std::variant<FullMediaFile, PreviewMediaResult, UnknownMediaFile>;

// Not copyable/movable and not internally synchronized: use one client per
// account and serialize calls, or protect it with an external mutex. The
// configured base URL and server-provided URLs must be https; header values
// with ASCII control characters are rejected.
class QobuzClient {
public:
  QobuzClient(Transport &transport,
              ClientConfig config = ClientConfig::official(), Clock clock = {});
  ~QobuzClient();

  QobuzClient(const QobuzClient &) = delete;
  QobuzClient &operator=(const QobuzClient &) = delete;
  QobuzClient(QobuzClient &&) = delete;
  QobuzClient &operator=(QobuzClient &&) = delete;

  const ClientConfig &config() const noexcept { return config_; }
  const std::optional<OAuthTokens> &tokens() const noexcept { return tokens_; }
  const std::optional<UserInfo> &user() const noexcept { return user_; }
  const std::optional<SessionInfo> &session() const noexcept {
    return session_;
  }

  void set_tokens(OAuthTokens tokens);
  void set_user(UserInfo user);
  void clear_session();

  // POST/GET oauth2/login. The password is MD5-hex encoded before sending.
  LoginResponse login(std::string_view username, std::string_view password);

  // POST oauth2/token with grant_type=refresh_token. Not request-signed.
  OAuthTokens refresh_tokens();

  // POST session/start with profile=qbz-1, signed, Bearer-authenticated.
  SessionInfo start_session();

  // Performs one signed or unsigned API call and parses its JSON body.
  Json get_json(std::string_view endpoint, const std::vector<NameValue> &query,
                bool strong_auth = false);

  // Generic API request layer. method must be GET or POST. For POST, form and
  // json_body are mutually exclusive; strong_auth signs the query/form only
  // (matching the app's exclude_parameters_from_signature behavior for JSON
  // bodies). Empty successful bodies return a null JSON value.
  Json request(std::string_view method, std::string_view endpoint,
               const std::vector<NameValue> &query = {},
               const std::vector<NameValue> &form = {},
               std::string_view json_body = {}, bool strong_auth = false,
               bool include_bearer = true);
  Json post_form(std::string_view endpoint, const std::vector<NameValue> &form,
                 bool strong_auth = false, bool include_bearer = true);
  Json post_json(std::string_view endpoint, std::string_view json_body,
                 const std::vector<NameValue> &query = {},
                 bool strong_auth = false, bool include_bearer = true);
  Json request_with_bearer(std::string_view bearer_token,
                           std::string_view method, std::string_view endpoint,
                           const std::vector<NameValue> &query = {},
                           const std::vector<NameValue> &form = {},
                           std::string_view json_body = {});

  // Raw HTTPS GET helpers for CDN/lyrics/booklet/segment URLs. They never add
  // Qobuz API auth headers; by default only the device User-Agent is sent.
  HttpResponse fetch_url(
      std::string_view url,
      const std::vector<std::pair<std::string, std::string>> &headers = {});
  Bytes fetch_url_bytes(std::string_view url);

  // Public catalog search helper (type is optional: albums/tracks/artists/...).
  Json catalog_search(std::string_view query, int limit = 10, int offset = 0,
                      std::string_view type = {});

  // ---- Account, onboarding and profile -----------------------------------
  LoginResponse login_google(std::string_view identity_token);
  LoginResponse
  login_facebook(std::string_view access_token,
                 std::optional<std::int64_t> expires = std::nullopt,
                 std::string_view user_id = {});
  struct RegistrationRequest {
    std::string email;
    std::string password;
    std::string birthdate;
    std::string gender;
    std::string language_code;
    std::string postal_code;
    // Login hashes the password with MD5 before sending; registration uses the
    // same legacy convention by default. Set false only if a server expects
    // the raw password string.
    bool hash_password = true;
  };
  Json register_account(const RegistrationRequest &request);
  Json register_check(const std::vector<NameValue> &fields,
                      std::string_view language_code = {});
  Json reset_password(std::string_view email);
  Json user_get();
  struct UserUpdate {
    std::string display_name;
    std::string gender;
    std::string postal_code;
    std::string birthdate;
  };
  Json user_update(const UserUpdate &update);
  Json user_get_optin(std::string_view context = {});
  Json user_update_optin(std::string_view newsletter_list,
                         std::string_view push_list,
                         std::string_view context = {});
  Json user_plan();
  Json user_get_store();
  Json googleplay_offer_eligibility();
  Json googleplay_subscribe(std::string_view sku,
                            std::string_view purchase_token);
  Json qws_delegate_auth(std::string_view q_app_id);
  Json qws_create_token(std::string_view jwt);

  // ---- Search, discovery and editorial catalog ---------------------------
  Json album_search(std::string_view query, int limit = 10, int offset = 0);
  Json track_search(std::string_view query, int limit = 10, int offset = 0);
  Json artist_search(std::string_view query, int limit = 10, int offset = 0);
  Json playlist_search(std::string_view query, int limit = 10, int offset = 0);
  Json story_search(std::string_view query, int limit = 10, int offset = 0,
                    std::string_view ctrl_facet = {},
                    std::string_view filter_section = {});
  Json most_popular(std::string_view query = {}, int limit = 10,
                    int offset = 0);
  Json dynamic_suggest(std::string_view json_body);
  Json album_get(std::string_view album_id, std::string_view extra = {},
                 int limit = -1, int offset = -1);
  AlbumDetails album_details(std::string_view album_id);
  Json album_suggest(std::string_view album_id);
  Json album_story(std::string_view album_id, int offset = 0, int limit = 10);
  Json artist_page(std::string_view artist_id);
  ArtistDetails artist_details(std::string_view artist_id);
  Json artist_releases(std::string_view artist_id, std::string_view extra = {},
                       int limit = -1, int offset = -1,
                       std::string_view release_type = {},
                       std::string_view filter = {}, std::string_view sort = {},
                       std::string_view order = {});
  Json artist_similar(std::string_view artist_id, int limit = 10,
                      int offset = 0);
  Json artist_playlists(std::string_view artist_id, int offset = 0,
                        int limit = 10);
  Json artist_story(std::string_view artist_id, int offset = 0, int limit = 10);
  Json artist_get_image(std::string_view json_body);
  Json label_explore(int offset = 0, int limit = 10);
  Json label_page(std::string_view label_id);
  LabelDetails label_details(std::string_view label_id);
  Json label_list(std::string_view json_body);
  Json label_albums(std::string_view label_id, std::string_view genre_ids = {},
                    std::string_view from_date = {},
                    std::string_view to_date = {}, std::string_view sort = {},
                    std::string_view order = {}, int limit = 10,
                    int offset = 0);
  Json label_awarded_releases(std::string_view label_id,
                              std::string_view genre_ids = {},
                              std::string_view sort = {},
                              std::string_view order = {}, int limit = 10,
                              int offset = 0);
  Json label_top_artists(std::string_view label_id, int offset = 0,
                         int limit = 10);
  Json label_playlists(std::string_view label_id, int offset = 0,
                       int limit = 10);
  Json label_story(std::string_view label_id, int offset = 0, int limit = 10);
  Json label_next_releases(std::string_view label_id,
                           std::string_view genre_ids = {}, int limit = 10,
                           int offset = 0);
  Json award_explore(int offset = 0, int limit = 10);
  Json award_page(std::string_view award_id);
  AwardDetails award_details(std::string_view award_id);
  Json award_albums(std::string_view award_id, std::string_view genre_ids = {},
                    std::string_view sort = {}, std::string_view order = {},
                    int limit = 10, int offset = 0);
  Json award_playlists(std::string_view award_id, int offset = 0,
                       int limit = 10);
  Json award_story(std::string_view award_id, int offset = 0, int limit = 10);
  Json genre_list(int limit = 10, int offset = 0, int parent_id = -1);
  Json discover_index(std::string_view genre_ids = {});
  Json discover_new_releases(std::string_view genre_ids = {}, int limit = 10,
                             int offset = 0);
  Json discover_album_of_the_week(std::string_view genre_ids = {},
                                  int limit = 10, int offset = 0);
  Json discover_most_streamed(std::string_view genre_ids = {}, int limit = 10,
                              int offset = 0);
  Json discover_qobuzissims(std::string_view genre_ids = {}, int limit = 10,
                            int offset = 0);
  Json discover_press_award(std::string_view genre_ids = {}, int limit = 10,
                            int offset = 0);
  Json discover_ideal_discography(std::string_view mode = {},
                                  std::string_view genre_ids = {},
                                  int limit = 10, int offset = 0);
  Json discover_playlists(std::string_view tags = {},
                          std::string_view genre_ids = {}, int limit = 10,
                          int offset = 0);
  Json radio_album(std::string_view album_id);
  Json radio_artist(std::string_view artist_id);
  Json radio_track(std::string_view track_id);
  Json track_get(std::string_view track_id);
  TrackDetails track_details(std::string_view track_id);
  Json track_get_list(std::string_view json_body);
  LegacyMediaFile legacy_file_url(std::string_view track_id, int format_id,
                                  std::string_view intent = "download",
                                  bool sample = false);
  Json meta_get_list(std::string_view json_body);
  Json protected_urls(std::string_view keys);

  // ---- Favorites, playlists and user library -----------------------------
  struct FavoriteSelection {
    std::vector<std::string> album_ids;
    std::vector<std::string> artist_ids;
    std::vector<std::string> track_ids;
    std::vector<std::string> label_ids;
    std::vector<std::string> award_ids;
  };
  Json favorite_create(const FavoriteSelection &selection);
  Json favorite_delete(const FavoriteSelection &selection);
  Json favorite_ids();
  Json favorite_get(std::string_view type, int limit = 10, int offset = 0);
  Json favorite_new_releases(std::string_view type, int limit = 10,
                             int offset = 0);
  struct PlaylistEdit {
    std::string playlist_id;
    std::string name;
    std::string description;
    std::string album_id;
    std::vector<std::string> track_ids;
    std::optional<bool> is_public;
    std::optional<bool> is_collaborative;
  };
  Json playlist_get(std::string_view playlist_id, int limit = -1,
                    int offset = -1, std::string_view extra = {});
  PlaylistSummary playlist_summary(std::string_view playlist_id);
  Json playlist_get_featured(std::string_view type = {},
                             std::string_view genre_ids = {},
                             std::string_view tags = {}, int limit = 10,
                             int offset = 0);
  Json playlist_story(std::string_view playlist_id, int offset = 0,
                      int limit = 10);
  Json playlist_user_playlists(std::string_view filter = {},
                               std::string_view order = {}, int limit = 10,
                               int offset = 0);
  Json playlist_user_playlist_ids();
  Json playlist_create(const PlaylistEdit &playlist);
  Json playlist_update(const PlaylistEdit &playlist);
  Json playlist_delete(std::string_view playlist_id);
  Json playlist_add_tracks(std::string_view playlist_id,
                           const std::vector<std::string> &track_ids,
                           bool no_duplicate = true);
  Json
  playlist_delete_tracks(std::string_view playlist_id,
                         const std::vector<std::string> &playlist_track_ids);
  Json playlist_update_positions(const std::vector<std::string> &playlist_ids);
  Json playlist_subscribe(std::string_view playlist_id);
  Json playlist_unsubscribe(std::string_view playlist_id);
  Json user_purchases(std::string_view type = {}, int limit = 10,
                      int offset = 0);

  // ---- Album booklets ----------------------------------------------------
  struct BookletDownload {
    std::string goody_id;
    std::string source_field;
    Bytes pdf;
  };
  BookletDownload
  download_booklet(const AlbumDetails &album,
                   const std::optional<std::string> &goody_id = std::nullopt,
                   bool prefer_original_url = false);

  // ---- Qobuz Club (optional community service) ---------------------------
  Json club_auth_init();
  Json club_auth_refresh(std::string_view circle_refresh_token);
  Json club_headless_request(std::string_view club_access_token,
                             std::string_view method, std::string_view path,
                             const std::vector<NameValue> &query = {},
                             std::string_view json_body = {});

  // Signed GET track/lyricsUrl. Does not touch session state.
  LyricsUrlInfo
  lyrics_url(const std::string &track_id,
             const std::optional<std::string> &language = std::nullopt);

  // Full lyrics flow: track/lyricsUrl + plain GET of the returned URL.
  struct LyricsFetchResult {
    LyricsUrlInfo urls;
    LyricsResponse response;
    std::optional<SelectedLyrics> selected;
  };
  LyricsFetchResult fetch_lyrics(const std::string &track_id,
                                 const std::optional<std::string> &language,
                                 std::string_view country_code,
                                 std::string_view language_code);

  // Signed GET file/url with X-Session-Id. Starts/repairs a session when
  // needed, retries session rejection up to 3 times, and decrypts full media
  // keys with the session-derived AES key.
  MediaFileResult file_url(const std::string &track_id, int format_id,
                           std::string_view intent = "stream");

private:
  struct RequestOptions {
    bool strong_auth = false;
    bool include_bearer = true;
    std::string session_id;
    std::string json_body;
    bool has_json_body = false;
    bool has_bearer_override = false;
    std::string bearer_override;
  };

  std::int64_t now() const;
  HttpRequest build_request(const std::string &method,
                            std::string_view endpoint,
                            const std::vector<NameValue> &query,
                            const std::vector<NameValue> &form,
                            const RequestOptions &options) const;
  void append_common_headers(HttpRequest &request) const;
  HttpResponse send(const HttpRequest &request);
  HttpResponse execute_with_token_refresh(const std::string &method,
                                          std::string_view endpoint,
                                          const std::vector<NameValue> &query,
                                          const std::vector<NameValue> &form,
                                          const RequestOptions &options);
  void throw_api_error(const HttpResponse &response,
                       std::string_view endpoint) const;
  LoginResponse perform_login(std::string_view endpoint,
                              const std::vector<NameValue> &query,
                              bool strong_auth);
  Json parse_api_response(const HttpResponse &response,
                          std::string_view endpoint) const;
  SessionInfo ensure_session();
  Bytes current_session_key(const SessionInfo &session);

  Transport &transport_;
  ClientConfig config_;
  Clock clock_;
  std::optional<OAuthTokens> tokens_;
  std::optional<UserInfo> user_;
  std::optional<SessionInfo> session_;
};

} // namespace kbproto
