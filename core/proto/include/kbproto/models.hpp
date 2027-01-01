#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "kbproto/bytes.hpp"
#include "kbproto/json.hpp"

namespace kbproto {

struct OAuthTokens {
  std::string token_type = "Bearer";
  std::string access_token;
  std::string refresh_token;
  std::optional<std::int64_t> expires_in;
};

struct UserInfo {
  std::string id;
  std::string email;
  std::string login;
  std::string display_name;
  std::string country_code;
  std::string language_code;
  std::string zone;
  std::string store;
};

struct LoginResponse {
  std::string status;
  std::optional<UserInfo> user;
  std::optional<OAuthTokens> tokens;
  std::string error_message;
};

struct SessionInfo {
  std::string session_id;
  std::string profile;
  std::string info;
  std::int64_t expires_at = 0;
};

struct TranslationRequest {
  std::string lyrics_url;
  std::string lang;
};

struct LyricsUrlInfo {
  std::string track_id;
  std::string album_id;
  std::string lyrics_url;
  std::optional<TranslationRequest> translation;
};

struct LyricsWord {
  std::string text;
  std::int64_t start = 0;
  std::int64_t end = 0;
};

struct LyricsLine {
  std::string text;
  std::optional<std::int64_t> start;
  std::optional<std::int64_t> end;
  std::vector<LyricsWord> words;
};

struct LyricsDocument {
  std::string type;
  std::string lang;
  std::vector<LyricsLine> lines;
  std::vector<LyricsWord> words;
};

struct LyricsPublisher {
  std::vector<std::string> zones;
  std::string copyright;
};

struct LyricsResponse {
  std::string album_id;
  std::string track_id;
  std::vector<std::string> translation_langs;
  std::optional<LyricsDocument> original;
  std::optional<LyricsDocument> translation;
  std::string writers;
  std::vector<LyricsPublisher> publishers;
};

struct SelectedLyrics {
  std::string copyright;
  bool translation_available = false;
  LyricsDocument document;
};

struct MimeType {
  std::string base;
  std::string codec;
};

struct DashMediaDescriptor {
  std::string file_type;
  std::string track_id;
  int format_id = 0;
  std::optional<std::string> audio_file_id;
  int sampling_rate = 0;
  int bits_depth = 0;
  int channels_count = 0;
  std::string duration;
  std::optional<std::int64_t> samples_count;
  std::string mime_type;
  std::string url_template;
  int segments_count = 0;
  std::optional<std::string> key_id;
  std::string key;
  std::string tracking_blob;
};

struct PreviewMediaFile {
  int format_id = 0;
  int duration = 0;
  std::string url;
  std::string mime_type;
};

struct PreviewMediaFiles {
  std::string file_type;
  std::string track_id;
  std::vector<PreviewMediaFile> previews;
  std::vector<std::string> restrictions;
  std::string blob;
};

struct FullMediaFile {
  int format_id = 0;
  int bits_depth = 0;
  int channels_count = 0;
  int sampling_rate = 0;
  int segments_count = 0;
  std::string track_id;
  std::string duration;
  std::string mime_type;
  std::optional<std::string> audio_file_id;
  std::string codec;
  std::string secret_key_hex;
  Bytes secret_key;
  std::string url_template;
  std::string tracking_blob;

  std::string segment_url(int segment_index) const;
};

struct PreviewMediaResult {
  std::string track_id;
  int format_id = 0;
  int duration = 0;
  std::string mime_type;
  std::string url;
  std::string blob;
};

struct UnknownMediaFile {
  std::string file_type;
};

OAuthTokens parse_oauth_tokens(const Json &json);
LoginResponse parse_login_response(const Json &json);
SessionInfo parse_session_info(const Json &json);

LyricsUrlInfo parse_lyrics_urls(const Json &json);
LyricsDocument parse_lyrics_document(const Json &json);
LyricsResponse parse_lyrics_response(const Json &json);
std::optional<SelectedLyrics> select_lyrics(const LyricsResponse &response,
                                            std::string_view country_code,
                                            std::string_view language_code);

MimeType parse_mime_type(std::string_view mime_type);

DashMediaDescriptor parse_dash_media_descriptor(const Json &json);
PreviewMediaFiles parse_preview_media_files(const Json &json);
std::optional<PreviewMediaFile>
select_preview_file(const PreviewMediaFiles &files, int requested_format_id);

struct Goody {
  int id = 0;
  std::string url;
  std::string original_url;
  std::string description;
  std::string name;
  int file_format_id = 0;
};

struct AlbumTrack {
  std::string id;
  std::string title;
  std::optional<int> duration;
  std::optional<int> track_number;
  std::optional<bool> streamable;
  std::optional<bool> previewable;
};

struct AlbumDetails {
  std::string id;
  std::string title;
  std::string version;
  std::string description;
  bool description_present = false;
  std::string release_date;
  std::string artist_name;
  std::string label_name;
  std::string genre_name;
  std::string catchline;
  std::string copyright;
  std::string upc;
  std::optional<int> tracks_count;
  std::optional<int> duration;
  std::optional<bool> hires;
  std::optional<bool> parental_warning;
  std::optional<bool> ai_generated;
  std::optional<bool> streamable;
  std::optional<bool> previewable;
  std::optional<bool> downloadable;
  std::optional<bool> purchasable;
  std::vector<Goody> goodies;
  std::vector<AlbumTrack> tracks;
  std::size_t tracks_total = 0;
  Json raw;
};

struct ArtistBiography {
  std::string author;
  std::string content;
  std::string source;
  std::string language;
};

struct ArtistDetails {
  std::string id;
  std::string name;
  std::string description;
  std::string artist_category;
  ArtistBiography biography;
  bool biography_present = false;
  std::vector<std::string> roles;
  Json raw;
};

struct LabelDetails {
  std::string id;
  std::string name;
  std::string description;
  std::string image;
  std::string geographic_origin;
  std::optional<int> foundation_year;
  std::vector<std::string> founders;
  std::vector<std::string> styles;
  Json raw;
};

struct AwardDetails {
  std::string id;
  std::string name;
  std::string image;
  std::string awarded_at;
  std::string magazine_name;
  Json raw;
};

struct PlaylistSummary {
  std::string id;
  std::string name;
  std::string description;
  std::string owner_name;
  std::optional<int> tracks_count;
  std::optional<std::int64_t> duration;
  std::optional<bool> is_public;
  std::optional<bool> is_collaborative;
  Json raw;
};

struct TrackDetails {
  std::string id;
  std::string title;
  std::string version;
  std::string isrc;
  std::string work;
  std::string artist_name;
  std::string composer_name;
  std::string album_id;
  std::string album_title;
  std::optional<int> duration;
  std::optional<bool> parental_warning;
  std::optional<bool> has_lyrics;
  std::optional<bool> streamable;
  std::optional<bool> previewable;
  Json raw;
};

struct StorySummary {
  std::string id;
  std::string title;
  std::string description;
  std::string image;
  std::optional<std::int64_t> display_date;
  std::vector<std::string> authors;
  std::vector<std::string> rubric_slugs;
  Json raw;
};

struct LegacyMediaFile {
  std::string track_id;
  std::string url;
  std::string mime_type;
  std::string blob;
  int format_id = 0;
  int duration = 0;
  double sampling_rate = 0.0;
  double bit_depth = 0.0;
  Json raw;
};

AlbumDetails parse_album_details(const Json &json,
                                 std::string_view fallback_id = {});
ArtistDetails parse_artist_details(const Json &json);
LabelDetails parse_label_details(const Json &json);
AwardDetails parse_award_details(const Json &json);
PlaylistSummary parse_playlist_summary(const Json &json);
TrackDetails parse_track_details(const Json &json);
StorySummary parse_story_summary(const Json &json);
LegacyMediaFile parse_legacy_media_file(const Json &json);

} // namespace kbproto
