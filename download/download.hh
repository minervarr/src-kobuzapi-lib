#pragma once

// Modern track/album/playlist/artist downloader. Full tracks are fetched
// through the current `file/url` endpoint as encrypted DASH segments, each
// segment is decrypted with the session-derived media key and the result is
// assembled as a fragmented MP4 (M4A). Direct preview downloads use Range
// resume and handle HTTP 416 (already complete) correctly.

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "../api/service.hh"
#include "../core/errors.hh"
#include "../metadata/config.hh"

namespace kb {

inline constexpr uint32_t MAX_DOWNLOAD_RETRIES = 3;
inline constexpr uint64_t DOWNLOAD_RETRY_BASE_DELAY_MS = 2000;

// Absolute per-track progress; total is 0 when unknown (DASH streams do not
// expose a whole-track Content-Length before all segments are fetched).
using TrackProgressFn =
    std::function<void(int track_id, uint64_t downloaded, uint64_t total)>;

struct DownloadOptions {
    // Metadata embedding configuration; disabled when unset.
    std::optional<MetadataConfig> metadata;
    // Concurrent track downloads for album/playlist (default 8).
    std::optional<int> concurrency;
    // Concurrent segment downloads per track (default 2, clamped to 1..8).
    std::optional<int> segment_concurrency;
    // Checked between and during downloads.
    const std::atomic<bool> *cancel = nullptr;
    TrackProgressFn progress;
    // If a restricted track returns only a preview descriptor, download the
    // preview file. Disabled by default so a download never silently replaces
    // the full track with a 30-second preview.
    bool allow_preview = false;
};

// `Some(size)` when a non-empty file exists at path.
std::optional<uint64_t> detect_partial_file(const std::string &path);

// Everything below is ID-addressed: albums are directories named by Qobuz
// album id, tracks are files named "{track_id}.{format_id}.{ext}". Modern
// full downloads use .m4a (fragmented MP4 with FLAC or MP3-in-MP4 audio);
// direct preview downloads choose the extension from the MIME type.

Result<std::string> download_track(const QobuzApiService &service, int track_id,
                                   int format_id, const std::string &output_dir,
                                   const DownloadOptions &options = {});

Result<std::vector<std::string>> download_album(const QobuzApiService &service,
                                                const std::string &album_id,
                                                int format_id,
                                                const std::string &output_dir,
                                                const DownloadOptions &options = {});

Result<std::vector<std::string>> download_playlist(
    const QobuzApiService &service, const std::string &playlist_id,
    int format_id, const std::string &output_dir,
    const DownloadOptions &options = {});

Result<std::vector<std::string>> download_artist(const QobuzApiService &service,
                                                 int artist_id, int format_id,
                                                 const std::string &output_dir,
                                                 const DownloadOptions &options = {});

} // namespace kb
