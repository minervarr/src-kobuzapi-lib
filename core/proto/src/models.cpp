#include "kbproto/models.hpp"

#include <algorithm>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "kbproto/error.hpp"
#include "kbproto/signing.hpp"

namespace kbproto {
namespace {

void require_no_control(const std::string &value, std::string_view what) {
  for (unsigned char c : value) {
    if (c < 0x20 || c == 0x7f) {
      throw Error(ErrorKind::MalformedResponse,
                  std::string(what) + " contains control characters");
    }
  }
}

const Json &require_object(const Json &value, std::string_view what) {
  if (!value.is_object()) {
    throw Error(ErrorKind::MalformedResponse,
                std::string(what) + " is not a JSON object");
  }
  return value;
}

const Json &require_field(const Json &object, std::string_view key,
                          std::string_view what) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    throw Error(ErrorKind::MalformedResponse,
                std::string(what) + "." + std::string(key) + " is missing");
  }
  return *value;
}

std::string number_to_string(const Json &value) {
  try {
    return std::to_string(value.as_int64());
  } catch (const Error &) {
    std::ostringstream out;
    out.precision(17);
    out << value.as_double();
    return out.str();
  }
}

// Moshi's JsonReader.nextString() coerces JSON numbers to strings for String
// fields in the Android DTOs. The live API uses that behavior for several id
// and duration fields, so mirror it for those fields.
std::string require_string_or_number(const Json &object, std::string_view key,
                                     std::string_view what) {
  const Json &value = require_field(object, key, what);
  if (value.is_string()) {
    return value.as_string();
  }
  if (value.is_number()) {
    return number_to_string(value);
  }
  throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                std::string(key) +
                                                " is not a string or number");
}

std::optional<std::string>
optional_nullable_string_or_number(const Json &object, std::string_view key) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return std::nullopt;
  }
  if (value->is_string()) {
    return value->as_string();
  }
  if (value->is_number()) {
    return number_to_string(*value);
  }
  throw Error(ErrorKind::MalformedResponse,
              "field " + std::string(key) + " is not a string or number");
}

std::string require_string(const Json &object, std::string_view key,
                           std::string_view what) {
  const Json &value = require_field(object, key, what);
  if (!value.is_string()) {
    throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                  std::string(key) +
                                                  " is not a string");
  }
  return value.as_string();
}

std::string optional_string(const Json &object, std::string_view key) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null() || !value->is_string()) {
    return {};
  }
  return value->as_string();
}

std::optional<std::string> optional_nullable_string(const Json &object,
                                                    std::string_view key) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return std::nullopt;
  }
  if (!value->is_string()) {
    throw Error(ErrorKind::MalformedResponse,
                "field " + std::string(key) + " is not a string");
  }
  return value->as_string();
}

std::int64_t require_int64(const Json &object, std::string_view key,
                           std::string_view what) {
  const Json &value = require_field(object, key, what);
  if (!value.is_number()) {
    throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                  std::string(key) +
                                                  " is not a number");
  }
  return value.as_int64();
}

int require_int(const Json &object, std::string_view key,
                std::string_view what) {
  const std::int64_t value = require_int64(object, key, what);
  if (value < std::numeric_limits<int>::min() ||
      value > std::numeric_limits<int>::max()) {
    throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                  std::string(key) +
                                                  " is outside int range");
  }
  return static_cast<int>(value);
}

std::vector<std::string> parse_string_array(const Json &value,
                                            std::string_view what) {
  if (!value.is_array()) {
    throw Error(ErrorKind::MalformedResponse,
                std::string(what) + " is not an array");
  }
  std::vector<std::string> out;
  for (const auto &item : value.as_array()) {
    if (!item.is_string()) {
      throw Error(ErrorKind::MalformedResponse,
                  std::string(what) + " contains a non-string item");
    }
    out.push_back(item.as_string());
  }
  return out;
}

LyricsWord parse_lyrics_word(const Json &node, std::string_view what) {
  const Json &object = require_object(node, what);
  LyricsWord word;
  word.text = require_string(object, "word", what);
  word.start = require_int64(object, "start", what);
  word.end = require_int64(object, "end", what);
  return word;
}

LyricsLine parse_lyrics_line(const Json &node, std::string_view what) {
  const Json &object = require_object(node, what);
  LyricsLine line;
  line.text = require_string(object, "line", what);
  if (const Json *start = object.find("start");
      start != nullptr && !start->is_null()) {
    if (!start->is_number()) {
      throw Error(ErrorKind::MalformedResponse,
                  std::string(what) + ".start is not a number");
    }
    line.start = start->as_int64();
  }
  if (const Json *end = object.find("end"); end != nullptr && !end->is_null()) {
    if (!end->is_number()) {
      throw Error(ErrorKind::MalformedResponse,
                  std::string(what) + ".end is not a number");
    }
    line.end = end->as_int64();
  }
  if (const Json *words = object.find("words");
      words != nullptr && !words->is_null()) {
    if (!words->is_array()) {
      throw Error(ErrorKind::MalformedResponse,
                  std::string(what) + ".words is not an array");
    }
    for (const auto &word_node : words->as_array()) {
      line.words.push_back(
          parse_lyrics_word(word_node, std::string(what) + ".words[]"));
    }
  }
  return line;
}

LyricsPublisher parse_publisher(const Json &node, std::string_view what) {
  const Json &object = require_object(node, what);
  LyricsPublisher publisher;
  const Json &zones = require_field(object, "zones", what);
  publisher.zones = parse_string_array(zones, std::string(what) + ".zones");
  publisher.copyright = require_string(object, "copyright", what);
  return publisher;
}

UserInfo parse_user_info(const Json &node) {
  const Json &object = require_object(node, "user");
  UserInfo user;
  user.id = require_string_or_number(object, "id", "user");
  user.email = optional_string(object, "email");
  user.login = optional_string(object, "login");
  user.display_name = optional_string(object, "display_name");
  user.country_code = optional_string(object, "country_code");
  user.language_code = optional_string(object, "language_code");
  user.zone = optional_string(object, "zone");
  user.store = optional_string(object, "store");
  return user;
}

std::string flatten_error_value(const Json &value) {
  if (value.is_string()) {
    return value.as_string();
  }
  if (value.is_object()) {
    std::string out;
    for (const auto &[key, child] : value.as_object()) {
      (void)key;
      if (!out.empty()) {
        out += "; ";
      }
      out += flatten_error_value(child);
    }
    return out;
  }
  if (value.is_array()) {
    std::string out;
    for (const auto &child : value.as_array()) {
      if (!out.empty()) {
        out += "; ";
      }
      out += flatten_error_value(child);
    }
    return out;
  }
  return {};
}

std::string scalar_field(const Json &object, std::string_view key) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return {};
  }
  if (value->is_string()) {
    return value->as_string();
  }
  if (value->is_number()) {
    return number_to_string(*value);
  }
  return {};
}

std::string nullable_string_field(const Json &object, std::string_view key) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null() || !value->is_string()) {
    return {};
  }
  return value->as_string();
}

std::optional<bool> optional_bool_field(const Json &object,
                                        std::string_view key,
                                        std::string_view what) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return std::nullopt;
  }
  if (!value->is_bool()) {
    throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                  std::string(key) +
                                                  " is not a boolean");
  }
  return value->as_bool();
}

std::optional<int> optional_int_field(const Json &object, std::string_view key,
                                      std::string_view what) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return std::nullopt;
  }
  if (!value->is_number()) {
    throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                  std::string(key) +
                                                  " is not a number");
  }
  const std::int64_t parsed = value->as_int64();
  if (parsed < std::numeric_limits<int>::min() ||
      parsed > std::numeric_limits<int>::max()) {
    throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                  std::string(key) +
                                                  " is outside int range");
  }
  return static_cast<int>(parsed);
}

std::optional<std::int64_t> optional_int64_field(const Json &object,
                                                 std::string_view key,
                                                 std::string_view what) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return std::nullopt;
  }
  if (!value->is_number()) {
    throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                  std::string(key) +
                                                  " is not a number");
  }
  return value->as_int64();
}

std::optional<double> optional_double_field(const Json &object,
                                            std::string_view key,
                                            std::string_view what) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return std::nullopt;
  }
  if (!value->is_number()) {
    throw Error(ErrorKind::MalformedResponse, std::string(what) + "." +
                                                  std::string(key) +
                                                  " is not a number");
  }
  return value->as_double();
}

std::string nested_name_field(const Json &object, std::string_view key) {
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return {};
  }
  if (value->is_string()) {
    return value->as_string();
  }
  if (value->is_object()) {
    for (const char *candidate : {"name", "display", "title", "label"}) {
      const Json *inner = value->find(candidate);
      if (inner != nullptr && inner->is_string()) {
        return inner->as_string();
      }
    }
  }
  return {};
}

std::vector<std::string> named_string_list(const Json &object,
                                           std::string_view key) {
  std::vector<std::string> out;
  const Json *value = object.find(key);
  if (value == nullptr || value->is_null() || !value->is_array()) {
    return out;
  }
  for (const Json &item : value->as_array()) {
    if (item.is_string()) {
      out.push_back(item.as_string());
    } else if (item.is_object()) {
      for (const char *candidate :
           {"name", "display", "title", "value", "label"}) {
        const Json *inner = item.find(candidate);
        if (inner != nullptr && inner->is_string()) {
          out.push_back(inner->as_string());
          break;
        }
      }
    }
  }
  return out;
}

} // namespace

OAuthTokens parse_oauth_tokens(const Json &node) {
  const Json &object = require_object(node, "oauth2");
  OAuthTokens tokens;
  tokens.token_type = optional_string(object, "token_type");
  if (tokens.token_type.empty()) {
    tokens.token_type = "Bearer";
  }
  tokens.access_token = require_string(object, "access_token", "oauth2");
  tokens.refresh_token = require_string(object, "refresh_token", "oauth2");
  require_no_control(tokens.token_type, "oauth2.token_type");
  require_no_control(tokens.access_token, "oauth2.access_token");
  require_no_control(tokens.refresh_token, "oauth2.refresh_token");
  if (const Json *expires = object.find("expires_in");
      expires != nullptr && !expires->is_null()) {
    if (!expires->is_number()) {
      throw Error(ErrorKind::MalformedResponse,
                  "oauth2.expires_in is not a number");
    }
    tokens.expires_in = expires->as_int64();
  }
  return tokens;
}

LoginResponse parse_login_response(const Json &node) {
  const Json &object = require_object(node, "OAuthLoginDto");
  LoginResponse response;
  response.status = optional_string(object, "status");
  if (const Json *user = object.find("user");
      user != nullptr && !user->is_null()) {
    response.user = parse_user_info(*user);
  }
  if (const Json *oauth2 = object.find("oauth2");
      oauth2 != nullptr && !oauth2->is_null()) {
    response.tokens = parse_oauth_tokens(*oauth2);
  }
  if (const Json *errors = object.find("errors");
      errors != nullptr && !errors->is_null()) {
    response.error_message = flatten_error_value(*errors);
  }
  return response;
}

SessionInfo parse_session_info(const Json &node) {
  const Json &object = require_object(node, "SessionDto");
  SessionInfo session;
  session.session_id = require_string(object, "session_id", "SessionDto");
  session.profile = require_string(object, "profile", "SessionDto");
  session.info = require_string(object, "infos", "SessionDto");
  require_no_control(session.session_id, "SessionDto.session_id");
  require_no_control(session.profile, "SessionDto.profile");
  require_no_control(session.info, "SessionDto.infos");
  session.expires_at = require_int64(object, "expires_at", "SessionDto");
  return session;
}

LyricsUrlInfo parse_lyrics_urls(const Json &node) {
  const Json &object = require_object(node, "LyricsUrlsDto");
  LyricsUrlInfo info;
  info.track_id = require_string_or_number(object, "track_id", "LyricsUrlsDto");
  info.album_id = require_string_or_number(object, "album_id", "LyricsUrlsDto");
  info.lyrics_url = require_string(object, "lyrics_url", "LyricsUrlsDto");
  if (!is_https_url(info.lyrics_url)) {
    throw Error(ErrorKind::MalformedResponse,
                "LyricsUrlsDto.lyrics_url must use https");
  }
  if (const Json *translation = object.find("translation_requested");
      translation != nullptr && !translation->is_null()) {
    const Json &tr =
        require_object(*translation, "LyricsUrlsDto.translation_requested");
    TranslationRequest request;
    request.lyrics_url =
        require_string(tr, "lyrics_url", "translation_requested");
    request.lang = require_string(tr, "lang", "translation_requested");
    if (!is_https_url(request.lyrics_url)) {
      throw Error(ErrorKind::MalformedResponse,
                  "translation_requested.lyrics_url must use https");
    }
    info.translation = std::move(request);
  }
  return info;
}

LyricsDocument parse_lyrics_document(const Json &node) {
  const Json &object = require_object(node, "LyricsDto");
  LyricsDocument doc;
  doc.type = require_string(object, "type", "LyricsDto");
  doc.lang = require_string(object, "lang", "LyricsDto");
  const Json &lines = require_field(object, "lines", "LyricsDto");
  if (!lines.is_array()) {
    throw Error(ErrorKind::MalformedResponse,
                "LyricsDto.lines is not an array");
  }
  for (const auto &line_node : lines.as_array()) {
    doc.lines.push_back(parse_lyrics_line(line_node, "LyricsDto.lines[]"));
  }
  if (const Json *words = object.find("words");
      words != nullptr && !words->is_null()) {
    if (!words->is_array()) {
      throw Error(ErrorKind::MalformedResponse,
                  "LyricsDto.words is not an array");
    }
    for (const auto &word_node : words->as_array()) {
      doc.words.push_back(parse_lyrics_word(word_node, "LyricsDto.words[]"));
    }
  }
  return doc;
}

LyricsResponse parse_lyrics_response(const Json &node) {
  const Json &object = require_object(node, "LyricsResponseDto");
  LyricsResponse response;
  response.album_id =
      require_string_or_number(object, "album_id", "LyricsResponseDto");
  response.track_id =
      require_string_or_number(object, "track_id", "LyricsResponseDto");
  const Json &langs =
      require_field(object, "translation_langs", "LyricsResponseDto");
  response.translation_langs =
      parse_string_array(langs, "LyricsResponseDto.translation_langs");
  if (const Json *original = object.find("original");
      original != nullptr && !original->is_null()) {
    response.original = parse_lyrics_document(*original);
  }
  if (const Json *translation = object.find("translation");
      translation != nullptr && !translation->is_null()) {
    response.translation = parse_lyrics_document(*translation);
  }
  response.writers = optional_string(object, "writers");
  const Json &publishers =
      require_field(object, "publishers", "LyricsResponseDto");
  if (!publishers.is_array()) {
    throw Error(ErrorKind::MalformedResponse,
                "LyricsResponseDto.publishers is not an array");
  }
  for (const auto &publisher_node : publishers.as_array()) {
    response.publishers.push_back(
        parse_publisher(publisher_node, "LyricsResponseDto.publishers[]"));
  }
  return response;
}

std::optional<SelectedLyrics> select_lyrics(const LyricsResponse &response,
                                            std::string_view country_code,
                                            std::string_view language_code) {
  std::string copyright;
  bool found_publisher = false;
  for (const auto &publisher : response.publishers) {
    const bool has_country =
        std::find(publisher.zones.begin(), publisher.zones.end(),
                  std::string(country_code)) != publisher.zones.end();
    const bool has_worldwide =
        std::find(publisher.zones.begin(), publisher.zones.end(), "WW") !=
        publisher.zones.end();
    if ((!has_worldwide && has_country) || (has_worldwide && !has_country)) {
      copyright = publisher.copyright;
      found_publisher = true;
      break;
    }
  }
  if (!found_publisher) {
    return std::nullopt;
  }
  const LyricsDocument *document = nullptr;
  if (response.original.has_value()) {
    document = &*response.original;
  } else if (response.translation.has_value()) {
    document = &*response.translation;
  }
  if (document == nullptr) {
    return std::nullopt;
  }
  if (document->type != "plain" && document->type != "lsync" &&
      document->type != "wsync") {
    return std::nullopt;
  }
  SelectedLyrics selected;
  selected.copyright = std::move(copyright);
  selected.translation_available =
      std::find(response.translation_langs.begin(),
                response.translation_langs.end(),
                std::string(language_code)) != response.translation_langs.end();
  selected.document = *document;
  return selected;
}

MimeType parse_mime_type(std::string_view mime_type) {
  if (mime_type.empty() || mime_type.back() != '"') {
    throw Error(ErrorKind::MalformedResponse,
                "mime_type is not in '<type>; codecs=\"<codec>\"' form");
  }
  const std::size_t marker = mime_type.rfind("; codecs=\"");
  if (marker == std::string_view::npos || marker == 0 ||
      marker + 10 >= mime_type.size()) {
    throw Error(ErrorKind::MalformedResponse,
                "mime_type is not in '<type>; codecs=\"<codec>\"' form");
  }
  MimeType parsed;
  parsed.base = std::string(mime_type.substr(0, marker));
  parsed.codec = std::string(
      mime_type.substr(marker + 10, mime_type.size() - marker - 11));
  if (parsed.base.empty() || parsed.codec.empty()) {
    throw Error(ErrorKind::MalformedResponse, "mime_type has an empty field");
  }
  return parsed;
}

DashMediaDescriptor parse_dash_media_descriptor(const Json &node) {
  const Json &object = require_object(node, "DashMediaFileDto");
  DashMediaDescriptor dto;
  dto.file_type = require_string(object, "file_type", "DashMediaFileDto");
  dto.track_id =
      require_string_or_number(object, "track_id", "DashMediaFileDto");
  dto.format_id = require_int(object, "format_id", "DashMediaFileDto");
  dto.audio_file_id =
      optional_nullable_string_or_number(object, "audio_file_id");
  dto.sampling_rate = require_int(object, "sampling_rate", "DashMediaFileDto");
  dto.bits_depth = require_int(object, "bits_depth", "DashMediaFileDto");
  dto.channels_count = require_int(object, "n_channels", "DashMediaFileDto");
  dto.duration =
      require_string_or_number(object, "duration", "DashMediaFileDto");
  if (const Json *samples = object.find("n_samples");
      samples != nullptr && !samples->is_null()) {
    if (!samples->is_number()) {
      throw Error(ErrorKind::MalformedResponse,
                  "DashMediaFileDto.n_samples is not a number");
    }
    dto.samples_count = samples->as_int64();
  }
  dto.mime_type = require_string(object, "mime_type", "DashMediaFileDto");
  dto.url_template = require_string(object, "url_template", "DashMediaFileDto");
  if (!is_https_url(dto.url_template)) {
    throw Error(ErrorKind::MalformedResponse,
                "DashMediaFileDto.url_template must use https");
  }
  dto.segments_count = require_int(object, "n_segments", "DashMediaFileDto");
  dto.key_id = optional_nullable_string(object, "key_id");
  dto.key = require_string(object, "key", "DashMediaFileDto");
  dto.tracking_blob = require_string(object, "blob", "DashMediaFileDto");
  if (dto.segments_count < 0) {
    throw Error(ErrorKind::MalformedResponse,
                "DashMediaFileDto.n_segments is negative");
  }
  return dto;
}

PreviewMediaFiles parse_preview_media_files(const Json &node) {
  const Json &object = require_object(node, "PreviewMediaFilesDto");
  PreviewMediaFiles files;
  files.file_type = require_string(object, "file_type", "PreviewMediaFilesDto");
  files.track_id =
      require_string_or_number(object, "track_id", "PreviewMediaFilesDto");
  const Json &previews =
      require_field(object, "preview", "PreviewMediaFilesDto");
  if (!previews.is_array()) {
    throw Error(ErrorKind::MalformedResponse,
                "PreviewMediaFilesDto.preview is not an array");
  }
  for (const auto &preview_node : previews.as_array()) {
    const Json &preview = require_object(preview_node, "PreviewMediaFileDto");
    PreviewMediaFile file;
    file.format_id = require_int(preview, "format_id", "PreviewMediaFileDto");
    file.duration = require_int(preview, "duration", "PreviewMediaFileDto");
    file.url = require_string(preview, "url", "PreviewMediaFileDto");
    if (!is_https_url(file.url)) {
      throw Error(ErrorKind::MalformedResponse,
                  "PreviewMediaFileDto.url must use https");
    }
    file.mime_type =
        require_string(preview, "mime_type", "PreviewMediaFileDto");
    files.previews.push_back(std::move(file));
  }
  if (const Json *restrictions = object.find("restrictions");
      restrictions != nullptr && !restrictions->is_null()) {
    if (!restrictions->is_array()) {
      throw Error(ErrorKind::MalformedResponse,
                  "PreviewMediaFilesDto.restrictions is not an array");
    }
    for (const auto &item : restrictions->as_array()) {
      const Json &restriction = require_object(item, "MediaFileRestrictionDto");
      files.restrictions.push_back(
          require_string(restriction, "code", "MediaFileRestrictionDto"));
    }
  }
  files.blob = optional_string(object, "blob");
  return files;
}

std::optional<PreviewMediaFile>
select_preview_file(const PreviewMediaFiles &files, int requested_format_id) {
  const PreviewMediaFile *best = nullptr;
  for (const auto &preview : files.previews) {
    if (preview.format_id > requested_format_id) {
      continue;
    }
    if (best == nullptr || preview.format_id > best->format_id) {
      best = &preview;
    }
  }
  if (best == nullptr) {
    return std::nullopt;
  }
  return *best;
}

namespace {

Goody parse_goody(const Json &node) {
  const Json &object = require_object(node, "goody");
  Goody goody;
  if (const auto id = optional_int_field(object, "id", "goody")) {
    goody.id = *id;
  }
  goody.url = nullable_string_field(object, "url");
  goody.original_url = nullable_string_field(object, "original_url");
  goody.description = nullable_string_field(object, "description");
  goody.name = nullable_string_field(object, "name");
  if (const auto format =
          optional_int_field(object, "file_format_id", "goody")) {
    goody.file_format_id = *format;
  }
  return goody;
}

AlbumTrack parse_album_track(const Json &node) {
  const Json &object = require_object(node, "album.tracks[]");
  AlbumTrack track;
  track.id = scalar_field(object, "id");
  track.title = nullable_string_field(object, "title");
  track.duration = optional_int_field(object, "duration", "album.tracks[]");
  if (const auto number =
          optional_int_field(object, "track_number", "album.tracks[]")) {
    track.track_number = number;
  } else if (const auto media =
                 optional_int_field(object, "media_number", "album.tracks[]")) {
    track.track_number = media;
  }
  track.streamable =
      optional_bool_field(object, "streamable", "album.tracks[]");
  track.previewable =
      optional_bool_field(object, "previewable", "album.tracks[]");
  return track;
}

} // namespace

AlbumDetails parse_album_details(const Json &json,
                                 std::string_view fallback_id) {
  const Json &object = require_object(json, "album/get");
  AlbumDetails album;
  album.raw = json;
  album.id = scalar_field(object, "id");
  if (album.id.empty()) {
    album.id = std::string(fallback_id);
  }
  album.title = nullable_string_field(object, "title");
  album.version = nullable_string_field(object, "version");
  if (const Json *description = object.find("description");
      description != nullptr && !description->is_null()) {
    album.description_present = true;
    if (description->is_string()) {
      album.description = description->as_string();
    }
  }
  album.release_date = nullable_string_field(object, "release_date_original");
  album.artist_name = nested_name_field(object, "artist");
  if (album.artist_name.empty()) {
    if (const Json *artists = object.find("artists");
        artists != nullptr && artists->is_array() &&
        !artists->as_array().empty() && artists->as_array()[0].is_object()) {
      album.artist_name = nested_name_field(artists->as_array()[0], "name");
    }
  }
  album.label_name = nested_name_field(object, "label");
  album.genre_name = nested_name_field(object, "genre");
  album.catchline = nullable_string_field(object, "catchline");
  album.copyright = nullable_string_field(object, "copyright");
  album.upc = nullable_string_field(object, "upc");
  album.tracks_count = optional_int_field(object, "tracks_count", "album/get");
  album.duration = optional_int_field(object, "duration", "album/get");
  album.hires = optional_bool_field(object, "hires", "album/get");
  album.parental_warning =
      optional_bool_field(object, "parental_warning", "album/get");
  album.ai_generated = optional_bool_field(object, "ai_generated", "album/get");
  album.streamable = optional_bool_field(object, "streamable", "album/get");
  album.previewable = optional_bool_field(object, "previewable", "album/get");
  album.downloadable = optional_bool_field(object, "downloadable", "album/get");
  album.purchasable = optional_bool_field(object, "purchasable", "album/get");
  if (const Json *goodies = object.find("goodies");
      goodies != nullptr && goodies->is_array()) {
    for (const Json &goody : goodies->as_array()) {
      if (!goody.is_null()) {
        album.goodies.push_back(parse_goody(goody));
      }
    }
  }
  const Json *tracks = object.find("tracks");
  const Json *items = nullptr;
  std::optional<int> declared_total;
  if (tracks != nullptr && tracks->is_object()) {
    declared_total = optional_int_field(*tracks, "total", "album.tracks");
    items = tracks->find("items");
  } else if (tracks != nullptr && tracks->is_array()) {
    items = tracks;
  }
  if (items != nullptr && items->is_array()) {
    for (const Json &track : items->as_array()) {
      if (!track.is_null()) {
        album.tracks.push_back(parse_album_track(track));
      }
    }
  }
  if (declared_total.has_value() && *declared_total >= 0) {
    album.tracks_total = static_cast<std::size_t>(*declared_total);
  } else {
    album.tracks_total = album.tracks.size();
  }
  return album;
}

ArtistDetails parse_artist_details(const Json &json) {
  const Json &object = require_object(json, "artist/page");
  ArtistDetails artist;
  artist.raw = json;
  artist.id = scalar_field(object, "id");
  if (const Json *name = object.find("name"); name != nullptr) {
    if (name->is_string()) {
      artist.name = name->as_string();
    } else if (name->is_object()) {
      artist.name = nested_name_field(*name, "display");
      if (artist.name.empty()) {
        artist.name = nested_name_field(*name, "name");
      }
    }
  }
  artist.description = nullable_string_field(object, "description");
  if (artist.description.empty()) {
    artist.description = nullable_string_field(object, "information");
  }
  artist.artist_category = nullable_string_field(object, "artist_category");
  if (const Json *biography = object.find("biography");
      biography != nullptr && biography->is_object()) {
    artist.biography_present = true;
    artist.biography.author = nullable_string_field(*biography, "author");
    artist.biography.content = nullable_string_field(*biography, "content");
    artist.biography.source = nullable_string_field(*biography, "source");
    artist.biography.language = nullable_string_field(*biography, "language");
  }
  artist.roles = named_string_list(object, "roles");
  return artist;
}

LabelDetails parse_label_details(const Json &json) {
  const Json &object = require_object(json, "label/page");
  LabelDetails label;
  label.raw = json;
  label.id = scalar_field(object, "id");
  label.name = nullable_string_field(object, "name");
  label.description = nullable_string_field(object, "description");
  label.image = nullable_string_field(object, "image");
  label.geographic_origin = nullable_string_field(object, "geographic_origin");
  label.foundation_year =
      optional_int_field(object, "foundation_year", "label/page");
  label.founders = named_string_list(object, "founders");
  label.styles = named_string_list(object, "styles");
  return label;
}

AwardDetails parse_award_details(const Json &json) {
  const Json &object = require_object(json, "award/page");
  AwardDetails award;
  award.raw = json;
  award.id = scalar_field(object, "id");
  award.name = nullable_string_field(object, "name");
  award.image = nullable_string_field(object, "image");
  award.awarded_at = nullable_string_field(object, "awarded_at");
  award.magazine_name = nested_name_field(object, "magazine");
  return award;
}

PlaylistSummary parse_playlist_summary(const Json &json) {
  const Json &object = require_object(json, "playlist");
  PlaylistSummary playlist;
  playlist.raw = json;
  playlist.id = scalar_field(object, "id");
  playlist.name = nullable_string_field(object, "name");
  playlist.description = nullable_string_field(object, "description");
  playlist.owner_name = nested_name_field(object, "owner");
  playlist.tracks_count =
      optional_int_field(object, "tracks_count", "playlist");
  playlist.duration = optional_int64_field(object, "duration", "playlist");
  playlist.is_public = optional_bool_field(object, "is_public", "playlist");
  playlist.is_collaborative =
      optional_bool_field(object, "is_collaborative", "playlist");
  return playlist;
}

TrackDetails parse_track_details(const Json &json) {
  const Json &object = require_object(json, "track/get");
  TrackDetails track;
  track.raw = json;
  track.id = scalar_field(object, "id");
  track.title = nullable_string_field(object, "title");
  track.version = nullable_string_field(object, "version");
  track.isrc = nullable_string_field(object, "isrc");
  track.work = nullable_string_field(object, "work");
  track.artist_name = nested_name_field(object, "artist");
  track.composer_name = nested_name_field(object, "composer");
  if (const Json *album = object.find("album");
      album != nullptr && album->is_object()) {
    track.album_id = scalar_field(*album, "id");
    track.album_title = nullable_string_field(*album, "title");
  }
  track.duration = optional_int_field(object, "duration", "track/get");
  track.parental_warning =
      optional_bool_field(object, "parental_warning", "track/get");
  track.has_lyrics = optional_bool_field(object, "has_lyrics", "track/get");
  track.streamable = optional_bool_field(object, "streamable", "track/get");
  track.previewable = optional_bool_field(object, "previewable", "track/get");
  return track;
}

StorySummary parse_story_summary(const Json &json) {
  const Json &object = require_object(json, "story");
  StorySummary story;
  story.raw = json;
  story.id = scalar_field(object, "id");
  story.title = nullable_string_field(object, "title");
  story.description = nullable_string_field(object, "description_short");
  if (story.description.empty()) {
    story.description = nullable_string_field(object, "description");
  }
  story.image = nullable_string_field(object, "image");
  story.display_date = optional_int64_field(object, "display_date", "story");
  if (!story.display_date.has_value()) {
    story.display_date = optional_int64_field(object, "displayed_at", "story");
  }
  story.authors = named_string_list(object, "authors");
  story.rubric_slugs = named_string_list(object, "section_slugs");
  if (story.rubric_slugs.empty()) {
    story.rubric_slugs = named_string_list(object, "rubric_slugs");
  }
  return story;
}

LegacyMediaFile parse_legacy_media_file(const Json &json) {
  const Json &object = require_object(json, "track/getFileUrl");
  LegacyMediaFile file;
  file.raw = json;
  file.track_id = scalar_field(object, "track_id");
  if (file.track_id.empty()) {
    file.track_id = scalar_field(object, "id");
  }
  file.url = nullable_string_field(object, "url");
  if (file.url.empty() || !is_https_url(file.url)) {
    throw Error(ErrorKind::MalformedResponse,
                "track/getFileUrl.url must be an https URL");
  }
  file.mime_type = nullable_string_field(object, "mime_type");
  file.blob = nullable_string_field(object, "blob");
  if (const auto format =
          optional_int_field(object, "format_id", "track/getFileUrl")) {
    file.format_id = *format;
  }
  if (const auto duration =
          optional_int_field(object, "duration", "track/getFileUrl")) {
    file.duration = *duration;
  }
  file.sampling_rate =
      optional_double_field(object, "sampling_rate", "track/getFileUrl")
          .value_or(0.0);
  file.bit_depth =
      optional_double_field(object, "bit_depth", "track/getFileUrl")
          .value_or(0.0);
  return file;
}

std::string FullMediaFile::segment_url(int segment_index) const {
  static constexpr std::string_view kPlaceholder = "$SEGMENT$";
  std::string out;
  out.reserve(url_template.size() + 8);
  std::size_t pos = 0;
  while (true) {
    const std::size_t found = url_template.find(kPlaceholder, pos);
    if (found == std::string::npos) {
      out.append(url_template, pos, std::string::npos);
      break;
    }
    out.append(url_template, pos, found - pos);
    out += std::to_string(segment_index);
    pos = found + kPlaceholder.size();
  }
  return out;
}

} // namespace kbproto
