#pragma once

// Port of src/models/* — every field optional, mirroring the Rust models.
// Box<T> fields become std::shared_ptr<T> (null = absent); Option<T> fields
// become std::optional<T>. Raw serde_json::Value passthroughs are stored as
// arc::json::Value (null = absent).

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include <arc/json.hh>

namespace kb {

// Quality format IDs for track downloads (src/models/file_url.rs).
namespace quality {
inline constexpr int MP3_320 = 5;
inline constexpr int FLAC_16_44 = 6;
inline constexpr int FLAC_24_96 = 7;
inline constexpr int FLAC_24_192 = 27;
} // namespace quality

struct Album;
struct Artist;
struct Track;
struct Playlist;

// Generic paginated result container.
template <typename T>
struct ItemSearchResult {
    std::optional<std::vector<T>> items;
    std::optional<int> total;
    std::optional<int> limit;
    std::optional<int> offset;
};

struct Image {
    std::optional<std::string> small;
    std::optional<std::string> thumbnail;
    std::optional<std::string> medium;
    std::optional<std::string> large;
    std::optional<std::string> extra_large; // JSON key "extralarge"
    std::optional<std::string> mega;
    std::optional<std::string> back;
    std::optional<std::string> url;
};

struct Label {
    std::optional<int> id;
    std::optional<std::string> name;
    std::optional<std::string> slug;
};

struct Genre {
    std::optional<int> id;
    std::optional<std::string> name;
    std::optional<std::string> slug;
    std::optional<std::string> color;
};

struct Biography {
    std::optional<std::string> text;
    std::optional<std::string> summary;
};

struct Artist {
    std::optional<int> id;
    // Flexible: plain string or {"display": "Name"}.
    std::optional<std::string> name;
    std::optional<std::string> slug;
    // Flexible: string URL (dropped) or Image object.
    std::optional<Image> picture;
    std::optional<Image> image;
    std::optional<Biography> biography;
    std::optional<int> albums_count;
    std::optional<std::vector<std::string>> roles;
    std::optional<ItemSearchResult<std::shared_ptr<Album>>> albums;
};

struct AudioInfo {
    std::optional<int> bit_depth;
    std::optional<double> sampling_rate;
    std::optional<int> channels;
    std::optional<std::string> codec;
};

struct Goody {
    std::optional<int> id;
    std::optional<std::string> url;
    std::optional<std::string> original_url;
    std::optional<std::string> description;
    std::optional<std::string> name;
    std::optional<int> file_format_id;
};

struct Album {
    std::optional<std::string> id;
    std::optional<std::string> title;
    std::optional<std::string> version;
    std::optional<std::string> upc;
    std::optional<std::string> url;
    std::shared_ptr<Artist> artist;
    std::optional<std::vector<std::shared_ptr<Artist>>> artists;
    std::shared_ptr<Artist> composer;
    std::optional<Label> label;
    std::optional<Genre> genre;
    std::optional<std::vector<Genre>> genres;
    std::optional<Image> image;
    std::optional<int> duration;
    std::optional<int> tracks_count;
    std::optional<int> media_count;
    std::optional<std::string> release_date_original;
    std::optional<std::string> release_date_stream;
    std::optional<std::string> release_date_download;
    std::optional<std::string> product_type;
    std::optional<std::string> release_type;
    std::optional<bool> hires;
    std::optional<bool> hires_streamable;
    std::optional<bool> downloadable;
    std::optional<bool> streamable;
    std::optional<bool> parental_warning;
    std::optional<std::vector<int>> track_ids;
    std::optional<ItemSearchResult<std::shared_ptr<Track>>> tracks;
    std::optional<std::string> product_url;
    std::optional<int64_t> released_at;
    std::optional<std::string> copyright;
    std::optional<std::string> description;
    std::optional<std::vector<Goody>> goodies;
    arc::json::Value product_sales_factors; // raw passthrough, null = absent
    std::optional<int> maximum_bit_depth;
    std::optional<double> maximum_sampling_rate;
    std::optional<int> maximum_channel_count;

    // Modern `file/url` full downloads are fragmented MP4 (M4A) for every
    // format id, including FLAC audio and MP3-in-MP4. Direct preview downloads
    // may still be native MP3/FLAC; the downloader chooses by MIME type.
    static const char *extension_for_format(int format_id) {
        (void)format_id;
        return "m4a";
    }
};

struct Track {
    std::optional<int> id;
    std::optional<std::string> title;
    std::optional<std::string> version;
    std::optional<std::string> isrc;
    std::optional<int> track_number;
    std::optional<int> duration;
    std::optional<int> media_number;
    std::optional<std::string> work;
    std::shared_ptr<Album> album;
    std::shared_ptr<Artist> performer;
    std::optional<std::string> performers;
    std::shared_ptr<Artist> composer;
    std::optional<AudioInfo> audio_info;
    std::optional<std::string> copyright;
    std::optional<bool> streamable;
    std::optional<bool> downloadable;
    std::optional<bool> hires;
    std::optional<int> maximum_bit_depth;
    std::optional<double> maximum_sampling_rate;
    std::optional<int> maximum_channel_count;
    std::optional<std::string> release_date_original;
    std::optional<std::string> release_date_stream;
    std::optional<std::string> release_date_download;
    std::optional<bool> previewable;
    std::optional<bool> purchasable;
    std::optional<bool> sampleable;
    std::optional<bool> parental_warning;
    arc::json::Value product_sales_factors;
};

struct Credential {
    std::optional<std::string> user_id;
    std::optional<std::string> user_auth_token;
    std::optional<std::string> email;
    std::optional<std::string> password; // MD5-hashed
    std::optional<std::string> app_id;
    std::optional<std::string> app_secret;
};

struct Subscription {
    std::optional<int> id;
    std::optional<std::string> offer;
    std::optional<std::string> start_date;
    std::optional<std::string> end_date;
    std::optional<std::string> status;
    std::optional<bool> is_active;
};

struct User {
    std::optional<int> id;
    std::optional<Credential> credential;
    std::optional<Subscription> subscription;
    std::optional<std::string> display_name;
    std::optional<std::string> email;
    std::optional<std::string> login;
    std::optional<std::string> country_code;
    std::optional<std::string> language_code;
    std::optional<std::string> zone;
    std::optional<std::string> store;
};

struct PlaylistOwner {
    std::optional<int> id;
    std::optional<std::string> name;
};

struct Playlist {
    // Flexible: string or number from the API.
    std::optional<std::string> id;
    std::optional<std::string> name;
    std::optional<std::string> description;
    std::optional<int> tracks_count;
    std::optional<int> duration;
    std::optional<bool> is_public;
    std::optional<bool> is_collaborative;
    std::optional<User> creator;
    std::optional<PlaylistOwner> owner;
    std::optional<Image> image;
    std::optional<std::vector<std::string>> image_rectangle;
    std::optional<std::vector<std::string>> image_rectangle_mini;
    std::optional<std::vector<std::string>> images;
    std::optional<std::vector<std::string>> images150;
    std::optional<std::vector<std::string>> images300;
    std::optional<ItemSearchResult<std::shared_ptr<Track>>> tracks;
    std::optional<int64_t> created_at;
    std::optional<int64_t> updated_at;

    // creator.display_name (from /playlist/get) first, then owner.name
    // (from search endpoints).
    std::optional<std::string> creator_name() const {
        if (creator && creator->display_name) return creator->display_name;
        if (owner && owner->name) return owner->name;
        return std::nullopt;
    }

    std::optional<std::string> best_image_url(bool large) const {
        auto first = [](const std::optional<std::vector<std::string>> &v)
            -> std::optional<std::string> {
            if (v && !v->empty()) return v->front();
            return std::nullopt;
        };
        if (large) {
            if (auto u = first(image_rectangle)) return u;
            if (auto u = first(images300)) return u;
            if (auto u = first(images150)) return u;
            return first(images);
        }
        if (auto u = first(image_rectangle_mini)) return u;
        if (auto u = first(image_rectangle)) return u;
        if (auto u = first(images150)) return u;
        return first(images);
    }
};

struct FileUrl {
    std::optional<int> track_id;
    std::optional<double> duration;
    std::optional<std::string> url;
    std::optional<int> format_id;
    std::optional<std::string> mime_type;
    std::optional<double> sampling_rate;
    std::optional<int> bit_depth;
    std::optional<int> status;
    std::optional<std::string> message;
    std::optional<std::string> code;
    // Modern DASH descriptor fields from `file/url` (full media responses).
    std::optional<std::string> file_type;
    std::optional<std::string> url_template;
    std::optional<int> segments_count;
    std::optional<int> channels_count;
    std::optional<std::string> codec;
    std::optional<std::string> secret_key_hex;
    std::optional<std::string> audio_file_id;
    std::optional<std::string> blob;
};

struct AlbumSearchResponse {
    ItemSearchResult<std::shared_ptr<Album>> albums;
};

struct ArtistSearchResponse {
    ItemSearchResult<std::shared_ptr<Artist>> artists;
};

struct TrackSearchResponse {
    ItemSearchResult<std::shared_ptr<Track>> tracks;
};

struct PlaylistSearchResponse {
    ItemSearchResult<std::shared_ptr<Playlist>> playlists;
};

struct SearchResult {
    std::optional<ItemSearchResult<std::shared_ptr<Album>>> albums;
    std::optional<ItemSearchResult<std::shared_ptr<Artist>>> artists;
    std::optional<ItemSearchResult<std::shared_ptr<Track>>> tracks;
    std::optional<ItemSearchResult<std::shared_ptr<Playlist>>> playlists;
};

struct UserFavorites {
    std::optional<ItemSearchResult<std::shared_ptr<Album>>> albums;
    std::optional<ItemSearchResult<std::shared_ptr<Artist>>> artists;
    std::optional<ItemSearchResult<std::shared_ptr<Track>>> tracks;
    std::optional<std::vector<int>> article_ids;
    std::optional<std::vector<int>> artist_ids;
    std::optional<std::vector<int>> album_ids;
    std::optional<std::vector<int>> track_ids;
    std::optional<std::vector<int>> label_ids;
    std::optional<std::vector<int>> award_ids;
    std::optional<std::vector<std::string>> album_id_strings;
};

// --- Modern OAuth / API session models ------------------------------------

struct OAuthTokens {
    std::string token_type = "Bearer";
    std::string access_token;
    std::string refresh_token;
    std::optional<int64_t> expires_in;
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

struct SessionInfo {
    std::string session_id;
    std::string profile;
    std::string info;
    int64_t expires_at = 0;
};

// --- Modern media descriptors / DASH --------------------------------------

struct DashMediaDescriptor {
    std::string file_type;
    std::string track_id;
    int format_id = 0;
    std::optional<std::string> audio_file_id;
    int sampling_rate = 0;
    int bits_depth = 0;
    int channels_count = 0;
    std::string duration;
    std::optional<int64_t> samples_count;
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
    std::vector<uint8_t> secret_key;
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

using MediaFileResult =
    std::variant<FullMediaFile, PreviewMediaResult, UnknownMediaFile>;

struct BookletDownload {
    std::string goody_id;
    std::string source_field;
    std::vector<uint8_t> pdf;
};

// --- Lyrics ---------------------------------------------------------------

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
    int64_t start = 0;
    int64_t end = 0;
};

struct LyricsLine {
    std::string text;
    std::optional<int64_t> start;
    std::optional<int64_t> end;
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

struct LyricsFetchResult {
    LyricsUrlInfo urls;
    LyricsResponse response;
    std::optional<SelectedLyrics> selected;
};


} // namespace kb
