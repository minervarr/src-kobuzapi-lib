#pragma once

// JSON (de)serialization for the models — port of serde derives plus the
// flexible helpers in src/models/deserialization.rs. Built on arc::json (src_ArchiveEngine/json)
// ADL: `j.get<kb::Track>()` etc. Parsing failures throw; use kb::parse_json
// for the Result-returning boundary.

#include <memory>
#include <optional>
#include <string>

#include <arc/json.hh>

#include "errors.hh"
#include "models.hh"

namespace kb {

namespace jsonu {

inline bool present(const arc::json::Value &j, const char *key) {
    const arc::json::Value *v = j.find(key);
    return v && !v->is_null();
}

// Missing/null-tolerant field read (serde's Option<T> semantics).
template <typename T>
void get_opt(const arc::json::Value &j, const char *key, T &out) {
    out = T{};
    if (present(j, key)) j.at(key).get_to(out);
}

// deserialize_flexible_name: string, {"display": "..."} or any scalar.
std::optional<std::string> flexible_name(const arc::json::Value &j, const char *key);

// deserialize_flexible_string_id: string or number, stringified.
std::optional<std::string> flexible_string_id(const arc::json::Value &j, const char *key);

// deserialize_picture: object -> Image, string URL / null -> absent.
std::optional<Image> picture(const arc::json::Value &j, const char *key);

} // namespace jsonu

void from_json(const arc::json::Value &j, Goody &v);
void from_json(const arc::json::Value &j, Image &v);
void from_json(const arc::json::Value &j, Label &v);
void from_json(const arc::json::Value &j, Genre &v);
void from_json(const arc::json::Value &j, Biography &v);
void from_json(const arc::json::Value &j, Artist &v);
void from_json(const arc::json::Value &j, AudioInfo &v);
void from_json(const arc::json::Value &j, Album &v);
void from_json(const arc::json::Value &j, Track &v);
void from_json(const arc::json::Value &j, Credential &v);
void from_json(const arc::json::Value &j, Subscription &v);
void from_json(const arc::json::Value &j, User &v);
void from_json(const arc::json::Value &j, PlaylistOwner &v);
void from_json(const arc::json::Value &j, Playlist &v);
void from_json(const arc::json::Value &j, FileUrl &v);
void from_json(const arc::json::Value &j, AlbumSearchResponse &v);
void from_json(const arc::json::Value &j, ArtistSearchResponse &v);
void from_json(const arc::json::Value &j, TrackSearchResponse &v);
void from_json(const arc::json::Value &j, PlaylistSearchResponse &v);
void from_json(const arc::json::Value &j, SearchResult &v);
void from_json(const arc::json::Value &j, UserFavorites &v);

template <typename T>
void from_json(const arc::json::Value &j, ItemSearchResult<T> &v) {
    jsonu::get_opt(j, "items", v.items);
    jsonu::get_opt(j, "total", v.total);
    jsonu::get_opt(j, "limit", v.limit);
    jsonu::get_opt(j, "offset", v.offset);
}

// Parses a response body into T, converting throw-based failures into
// ApiResponseParse errors (content truncated like the Rust counterpart).
template <typename T>
Result<T> parse_json(const std::string &body) {
    try {
        return arc::json::Value::parse(body).get<T>();
    } catch (const std::exception &e) {
        std::string content = body.size() > 500 ? body.substr(0, 500) + "..." : body;
        return parse_error(content, e.what());
    }
}

} // namespace kb
