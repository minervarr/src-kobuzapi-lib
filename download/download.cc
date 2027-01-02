#include "download.hh"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <fstream>
#include <future>
#include <map>
#include <mutex>
#include <thread>

#include "arc/log.hh"
#include "../metadata/embedder.hh"
#include "../metadata/extractor.hh"
#include "kbproto/bytes.hpp"
#include "kbproto/signing.hpp"
#include "kbproto/error.hpp"
#include "kbproto/streaming.hpp"

namespace kb {

namespace fs = std::filesystem;

namespace {

Result<void> check_cancel(const std::atomic<bool> *cancel) {
    if (cancel && cancel->load(std::memory_order_relaxed)) return canceled_error();
    return {};
}

void backoff_sleep(uint32_t attempt, const std::atomic<bool> *cancel = nullptr) {
    uint64_t delay = DOWNLOAD_RETRY_BASE_DELAY_MS << std::min<uint32_t>(attempt, 3);
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(delay);
    while (std::chrono::steady_clock::now() < deadline) {
        if (cancel && cancel->load(std::memory_order_relaxed)) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

Result<void> create_dir_all(const std::string &dir) {
    std::error_code ec;
    fs::create_directories(fs::u8path(dir), ec);
    if (ec) return io_error("cannot create directory " + dir + ": " + ec.message());
    return {};
}

std::string trim_copy(std::string s) {
    const char *ws = " \t\r\n";
    const size_t a = s.find_first_not_of(ws);
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(ws) - a + 1);
}

std::string extension_for_mime(std::string mime) {
    mime = trim_copy(mime);
    for (char &c : mime) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (mime.rfind("audio/mpeg", 0) == 0) return "mp3";
    if (mime.rfind("audio/flac", 0) == 0) return "flac";
    if (mime.rfind("audio/mp4", 0) == 0 || mime.rfind("audio/aac", 0) == 0 ||
        mime.rfind("audio/x-m4a", 0) == 0) return "m4a";
    if (mime.rfind("audio/ogg", 0) == 0) return "ogg";
    return "bin";
}

std::string track_file_name(int track_id, int format_id, const char *ext) {
    return std::to_string(track_id) + "." + std::to_string(format_id) + "." + ext;
}

std::string track_path(const std::string &dir, int track_id, int format_id,
                       const char *ext) {
    return (fs::u8path(dir) / fs::u8path(track_file_name(track_id, format_id, ext)))
        .u8string();
}

Result<size_t> bounded_concurrency(std::optional<int> requested, size_t fallback,
                                   size_t maximum) {
    int value = requested.value_or(static_cast<int>(fallback));
    if (value <= 0) value = static_cast<int>(fallback);
    size_t out = static_cast<size_t>(value);
    if (out > maximum) out = maximum;
    if (out == 0) out = 1;
    return out;
}

void run_bounded(size_t count, size_t concurrency, const std::atomic<bool> *cancel,
                 const std::function<void(size_t)> &fn) {
    if (count == 0) return;
    std::atomic<size_t> next{0};
    size_t workers_n = std::min(concurrency, count);
    if (workers_n == 0) workers_n = 1;
    std::vector<std::thread> workers;
    workers.reserve(workers_n);
    for (size_t w = 0; w < workers_n; ++w) {
        workers.emplace_back([&] {
            for (;;) {
                if (cancel && cancel->load(std::memory_order_relaxed)) return;
                size_t idx = next.fetch_add(1);
                if (idx >= count) return;
                fn(idx);
            }
        });
    }
    for (auto &t : workers) t.join();
}

class ProgressReporter {
public:
    ProgressReporter(TrackProgressFn fn, int track_id)
        : fn_(std::move(fn)), track_id_(track_id) {}

    void update(uint64_t downloaded, uint64_t total = 0) {
        if (!fn_) return;
        std::lock_guard<std::mutex> lock(mutex_);
        last_ = downloaded;
        fn_(track_id_, downloaded, total);
    }

    void finish(uint64_t total) {
        if (!fn_) return;
        std::lock_guard<std::mutex> lock(mutex_);
        last_ = total;
        fn_(track_id_, total, total);
    }

private:
    TrackProgressFn fn_;
    int track_id_;
    std::mutex mutex_;
    uint64_t last_ = 0;
};

std::string binary_to_string(const kbproto::Bytes &bytes) {
    return std::string(bytes.begin(), bytes.end());
}

kbproto::Bytes string_to_binary(const std::string &text) {
    return kbproto::Bytes(text.begin(), text.end());
}

Result<void> write_all(std::ofstream &out, const std::string &path,
                       const std::string &data) {
    if (!data.empty()) {
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
    }
    if (!out) return io_error("failed writing " + path);
    return {};
}

Result<std::string> fetch_init_segment(const QobuzApiService &service,
                                       const FullMediaFile &full,
                                       int track_id,
                                       const DownloadOptions &options) {
    const std::string url = full.segment_url(0);
    if (!kbproto::is_https_url(url)) {
        return download_error("init segment URL must use https");
    }
    std::optional<Error> last_error;
    for (uint32_t attempt = 0; attempt <= MAX_DOWNLOAD_RETRIES; ++attempt) {
        auto cancel = check_cancel(options.cancel);
        if (!cancel.ok()) return cancel.error();
        auto response = service.cdn_get(url, {}, options.cancel);
        if (!response.ok()) {
            Error error = response.error();
            if (is_retryable_network_error(error) && attempt < MAX_DOWNLOAD_RETRIES) {
                last_error = error;
                backoff_sleep(attempt, options.cancel);
                continue;
            }
            return error;
        }
        const long status = response.value().status;
        if (status < 200 || status >= 300) {
            Error error = make_error(ErrorCode::Http,
                                     "HTTP error " + std::to_string(status) +
                                         " downloading init segment for track " +
                                         std::to_string(track_id),
                                     static_cast<int>(status));
            if ((status == 429 || status >= 500) &&
                attempt < MAX_DOWNLOAD_RETRIES) {
                last_error = error;
                backoff_sleep(attempt, options.cancel);
                continue;
            }
            return error;
        }
        const std::string &body = response.value().body;
        if (body.empty()) {
            last_error = download_error("empty init segment for track " +
                                        std::to_string(track_id));
            if (attempt < MAX_DOWNLOAD_RETRIES) {
                backoff_sleep(attempt, options.cancel);
                continue;
            }
            return *last_error;
        }
        try {
            kbproto::validate_init_segment(kbproto::view(std::string_view(body)));
        } catch (const kbproto::Error &error) {
            last_error = download_error(std::string("invalid init segment for track ") +
                                        std::to_string(track_id) + ": " + error.what());
            if (attempt < MAX_DOWNLOAD_RETRIES) {
                backoff_sleep(attempt, options.cancel);
                continue;
            }
            return *last_error;
        }
        return body;
    }
    return last_error ? *last_error
                      : download_error("init segment failed after retries");
}

Result<std::string> fetch_decrypted_segment(const QobuzApiService &service,
                                            const FullMediaFile &full,
                                            int index, int track_id,
                                            const DownloadOptions &options) {
    const std::string url = full.segment_url(index);
    if (!kbproto::is_https_url(url)) {
        return download_error("media segment URL must use https");
    }
    std::optional<Error> last_error;
    for (uint32_t attempt = 0; attempt <= MAX_DOWNLOAD_RETRIES; ++attempt) {
        auto cancel = check_cancel(options.cancel);
        if (!cancel.ok()) return cancel.error();
        auto response = service.cdn_get(url, {}, options.cancel);
        if (!response.ok()) {
            Error error = response.error();
            if (is_retryable_network_error(error) && attempt < MAX_DOWNLOAD_RETRIES) {
                last_error = error;
                backoff_sleep(attempt, options.cancel);
                continue;
            }
            return error;
        }
        const long status = response.value().status;
        if (status < 200 || status >= 300) {
            Error error = make_error(
                ErrorCode::Http,
                "HTTP error " + std::to_string(status) + " downloading segment " +
                    std::to_string(index) + " of track " + std::to_string(track_id),
                static_cast<int>(status));
            if ((status == 429 || status >= 500) &&
                attempt < MAX_DOWNLOAD_RETRIES) {
                last_error = error;
                backoff_sleep(attempt, options.cancel);
                continue;
            }
            return error;
        }
        const std::string &body = response.value().body;
        if (body.empty()) {
            last_error = download_error("empty segment " + std::to_string(index) +
                                        " for track " + std::to_string(track_id));
            if (attempt < MAX_DOWNLOAD_RETRIES) {
                backoff_sleep(attempt, options.cancel);
                continue;
            }
            return *last_error;
        }
        try {
            kbproto::Bytes segment = string_to_binary(body);
            const kbproto::SegmentMetadata metadata =
                kbproto::decrypt_segment_inplace(segment,
                                                 kbproto::view(full.secret_key));
            (void)metadata;
            return binary_to_string(segment);
        } catch (const kbproto::Error &error) {
            last_error = download_error(
                std::string("segment ") + std::to_string(index) +
                " of track " + std::to_string(track_id) + " is corrupt: " +
                error.what());
            if (attempt < MAX_DOWNLOAD_RETRIES) {
                backoff_sleep(attempt, options.cancel);
                continue;
            }
            return *last_error;
        }
    }
    return last_error ? *last_error
                      : download_error("segment failed after retries");
}

Result<void> download_full_dash(const QobuzApiService &service,
                                const FullMediaFile &full, int track_id,
                                const std::string &path,
                                const DownloadOptions &options,
                                ProgressReporter &progress) {
    if (full.segments_count < 0) {
        return download_error("media descriptor has a negative segment count");
    }
    auto init = fetch_init_segment(service, full, track_id, options);
    if (!init.ok()) return init.error();

    const std::string part_path = path + ".part";
    std::error_code ec;
    fs::remove(fs::u8path(part_path), ec);

    std::ofstream out(fs::u8path(part_path), std::ios::binary | std::ios::trunc);
    if (!out) return io_error("cannot create " + part_path);

    auto cleanup = [&]() {
        out.close();
        std::error_code ignore;
        fs::remove(fs::u8path(part_path), ignore);
    };

    uint64_t downloaded = 0;
    auto write_result = write_all(out, part_path, init.value());
    if (!write_result.ok()) {
        cleanup();
        return write_result.error();
    }
    downloaded += init.value().size();
    progress.update(downloaded, 0);

    auto seg_conc_result = bounded_concurrency(options.segment_concurrency, 2, 8);
    const size_t segment_workers = seg_conc_result.value();
    const int total_segments = full.segments_count;

    struct SegmentFuture {
        int index = 0;
        std::future<Result<std::string>> future;
    };
    std::deque<SegmentFuture> window;
    int next_index = 1;
    auto issue = [&](int index) {
        SegmentFuture item;
        item.index = index;
        item.future = std::async(std::launch::async, [&, index]() {
            return fetch_decrypted_segment(service, full, index, track_id, options);
        });
        window.push_back(std::move(item));
    };

    while (next_index <= total_segments &&
           window.size() < segment_workers) {
        issue(next_index++);
    }

    auto abort_window = [&]() {
        // Drain futures before leaving so captured references stay valid.
        while (!window.empty()) {
            auto item = std::move(window.front());
            window.pop_front();
            try { (void)item.future.get(); } catch (...) {}
        }
    };

    for (int index = 1; index <= total_segments; ++index) {
        auto cancel = check_cancel(options.cancel);
        if (!cancel.ok()) {
            abort_window();
            cleanup();
            return cancel.error();
        }
        if (window.empty() || window.front().index != index) {
            abort_window();
            cleanup();
            return download_error("internal segment window ordering error");
        }
        auto item = std::move(window.front());
        window.pop_front();
        std::optional<Result<std::string>> segment;
        try {
            segment = item.future.get();
        } catch (const std::exception &error) {
            abort_window();
            cleanup();
            return download_error(std::string("segment worker failed: ") + error.what());
        }
        if (!segment || !segment->ok()) {
            Error error = segment ? segment->error()
                                  : download_error("empty segment result");
            abort_window();
            cleanup();
            return error;
        }
        auto written = write_all(out, part_path, segment->value());
        if (!written.ok()) {
            abort_window();
            cleanup();
            return written.error();
        }
        downloaded += segment->value().size();
        progress.update(downloaded, 0);
        if (next_index <= total_segments) issue(next_index++);
    }

    out.flush();
    if (!out) {
        cleanup();
        return io_error("failed flushing " + part_path);
    }
    out.close();

    fs::rename(fs::u8path(part_path), fs::u8path(path), ec);
    if (ec) {
        cleanup();
        return io_error("cannot rename " + part_path + " to " + path + ": " +
                        ec.message());
    }
    progress.finish(downloaded);
    return {};
}

Result<void> download_direct_preview(const QobuzApiService &service,
                                     const std::string &url, int track_id,
                                     const std::string &path,
                                     const DownloadOptions &options,
                                     ProgressReporter &progress) {
    if (!kbproto::is_https_url(url)) {
        return download_error("preview URL must use https");
    }
    const std::string part_path = path + ".part";
    uint64_t offset = 0;
    if (auto partial = detect_partial_file(part_path)) offset = *partial;

    std::vector<std::string> headers;
    if (offset > 0) {
        headers.push_back("Range: bytes=" + std::to_string(offset) + "-");
    }
    auto response = service.cdn_get(url, headers, options.cancel);
    if (!response.ok()) return response.error();

    const long status = response.value().status;
    if (offset > 0 && status == 416 && fs::exists(fs::u8path(part_path))) {
        std::error_code ec;
        fs::rename(fs::u8path(part_path), fs::u8path(path), ec);
        if (ec) return io_error("cannot rename completed preview " + part_path);
        if (auto size = detect_partial_file(path)) progress.finish(*size);
        return {};
    }
    if (status < 200 || status >= 300) {
        return make_error(ErrorCode::Http,
                          "HTTP error " + std::to_string(status) +
                              " downloading preview for track " +
                              std::to_string(track_id),
                          static_cast<int>(status));
    }

    const std::string &body = response.value().body;
    if (body.empty()) {
        return download_error("empty preview for track " +
                              std::to_string(track_id));
    }
    const bool resumed = offset > 0 && status == 206;
    if (offset > 0 && !resumed) {
        ARC_LOGW("track %d: server ignored Range request for preview", track_id);
    }

    std::ofstream out(fs::u8path(part_path),
                      std::ios::binary |
                          (resumed ? std::ios::app : std::ios::trunc));
    if (!out) return io_error("cannot create " + part_path);
    if (!body.empty()) {
        out.write(body.data(), static_cast<std::streamsize>(body.size()));
    }
    out.flush();
    if (!out) {
        out.close();
        std::error_code ignore;
        fs::remove(fs::u8path(part_path), ignore);
        return io_error("failed writing " + part_path);
    }
    out.close();

    std::error_code ec;
    fs::rename(fs::u8path(part_path), fs::u8path(path), ec);
    if (ec) {
        return io_error("cannot rename " + part_path + " to " + path + ": " +
                        ec.message());
    }
    if (auto size = detect_partial_file(path)) progress.finish(*size);
    return {};
}

Result<std::string> download_media_once(const QobuzApiService &service,
                                        int track_id, int format_id,
                                        const std::string &dir,
                                        const DownloadOptions &options,
                                        ProgressReporter &progress) {
    // Fast path: an existing complete full download.
    const std::string m4a = track_path(dir, track_id, format_id, "m4a");
    if (auto existing = detect_partial_file(m4a)) {
        (void)existing;
        return m4a;
    }

    auto media = service.get_media_file(track_id, format_id, "import");
    if (!media.ok()) return media.error();

    if (const auto *full = std::get_if<FullMediaFile>(&media.value())) {
        const std::string path = track_path(dir, track_id, format_id, "m4a");
        if (detect_partial_file(path)) return path;
        auto result = download_full_dash(service, *full, track_id, path,
                                         options, progress);
        if (!result.ok()) return result.error();
        return path;
    }

    if (const auto *preview = std::get_if<PreviewMediaResult>(&media.value())) {
        if (!options.allow_preview) {
            return download_error(
                "track " + std::to_string(track_id) +
                " is only available as a preview (format " +
                std::to_string(format_id) + "); download requires a full entitlement");
        }
        const std::string ext = extension_for_mime(preview->mime_type);
        const std::string path = track_path(dir, track_id, format_id, ext.c_str());
        if (detect_partial_file(path)) return path;
        auto result = download_direct_preview(service, preview->url, track_id, path,
                                              options, progress);
        if (!result.ok()) return result.error();
        return path;
    }

    if (const auto *unknown = std::get_if<UnknownMediaFile>(&media.value())) {
        return unsupported_media_error("unknown file_type: " + unknown->file_type);
    }
    return unexpected_response_error("empty media result");
}

Result<std::string> download_media_with_retries(
    const QobuzApiService &service, int track_id, int format_id,
    const std::string &dir, const DownloadOptions &options,
    ProgressReporter &progress) {
    std::optional<Error> last_error;
    for (uint32_t attempt = 0; attempt <= MAX_DOWNLOAD_RETRIES; ++attempt) {
        auto cancel = check_cancel(options.cancel);
        if (!cancel.ok()) return cancel.error();
        auto result = download_media_once(service, track_id, format_id, dir,
                                          options, progress);
        if (result.ok()) return result;
        const Error &error = result.error();
        if (error.code == ErrorCode::Canceled) return error;
        if (is_retryable_network_error(error) && attempt < MAX_DOWNLOAD_RETRIES) {
            last_error = error;
            ARC_LOGW("track %d download failed (attempt %u): %s", track_id,
                     attempt, error.message.c_str());
            backoff_sleep(attempt, options.cancel);
            continue;
        }
        return error;
    }
    return last_error ? *last_error
                      : download_error("Track " + std::to_string(track_id) +
                                       " failed after retries");
}

std::optional<std::vector<uint8_t>> fetch_cover_bytes(
    const QobuzApiService &service, const std::string &url) {
    if (!kbproto::is_https_url(url)) return std::nullopt;
    auto response = service.cdn_get(url);
    if (!response.ok() || response.value().status < 200 ||
        response.value().status >= 300) {
        ARC_LOGD("Cover art download failed for %s", url.c_str());
        return std::nullopt;
    }
    const std::string &body = response.value().body;
    return std::vector<uint8_t>(body.begin(), body.end());
}

Result<void> embed_single_track_metadata(const QobuzApiService &service,
                                         const Track &track, const Album *album,
                                         const std::string &path,
                                         const MetadataConfig &config) {
    ComprehensiveMetadata meta =
        extract_comprehensive_metadata(track, album, nullptr);
    if (config.is_enabled(MetadataField::CoverArt) && meta.cover_art_url) {
        meta.cover_art_data = fetch_cover_bytes(service, *meta.cover_art_url);
    }
    return embed_metadata_in_file(path, meta, config);
}

Result<void> embed_album_metadata(const QobuzApiService &service,
                                  const Album &album,
                                  const std::vector<int> &track_ids,
                                  const std::vector<std::string> &paths,
                                  const MetadataConfig &config,
                                  size_t concurrency) {
    std::optional<std::vector<uint8_t>> cover_data;
    if (config.is_enabled(MetadataField::CoverArt) && album.image) {
        if (auto url = best_cover_url(*album.image)) {
            cover_data = fetch_cover_bytes(service, *url);
        }
    }

    std::map<int, const Track *> by_id;
    if (album.tracks && album.tracks->items) {
        for (const auto &t : *album.tracks->items) {
            if (t && t->id) by_id.emplace(*t->id, t.get());
        }
    }

    const size_t count = std::min(track_ids.size(), paths.size());
    std::mutex error_mutex;
    std::optional<Error> first_error;

    run_bounded(count, std::max<size_t>(concurrency, 1), nullptr, [&](size_t i) {
        {
            std::lock_guard<std::mutex> lock(error_mutex);
            if (first_error) return;
        }
        const Track *track = nullptr;
        Result<Track> fetched = Track{};
        auto it = by_id.find(track_ids[i]);
        if (it != by_id.end()) {
            track = it->second;
        } else {
            fetched = service.get_track(track_ids[i]);
            if (!fetched.ok()) {
                std::lock_guard<std::mutex> lock(error_mutex);
                if (!first_error) first_error = fetched.error();
                return;
            }
            track = &fetched.value();
        }
        ComprehensiveMetadata meta =
            extract_comprehensive_metadata(*track, &album, nullptr);
        meta.cover_art_data = cover_data;
        auto embedded = embed_metadata_in_file(paths[i], meta, config);
        if (!embedded.ok()) {
            std::lock_guard<std::mutex> lock(error_mutex);
            if (!first_error) first_error = embedded.error();
        }
    });

    if (first_error) return *first_error;
    return {};
}

struct AlbumDirectory {
    std::vector<int> track_ids;
    std::string dir;
};

Result<AlbumDirectory> prepare_album_directory(const Album &album,
                                               const std::string &album_id,
                                               const std::string &output_dir) {
    const std::string dir =
        (fs::u8path(output_dir) /
         fs::u8path(album.id.value_or(album_id)))
            .u8string();
    auto created = create_dir_all(dir);
    if (!created.ok()) return created.error();

    AlbumDirectory out;
    out.dir = dir;
    if (album.track_ids && !album.track_ids->empty()) {
        out.track_ids = *album.track_ids;
    } else if (album.tracks && album.tracks->items) {
        for (const auto &track : *album.tracks->items) {
            if (track && track->id) out.track_ids.push_back(*track->id);
        }
    }
    return out;
}

} // namespace

std::optional<uint64_t> detect_partial_file(const std::string &path) {
    std::error_code ec;
    auto size = fs::file_size(fs::u8path(path), ec);
    if (ec || size == 0) return std::nullopt;
    return size;
}

Result<std::string> download_track(const QobuzApiService &service, int track_id,
                                   int format_id, const std::string &output_dir,
                                   const DownloadOptions &options) {
    auto cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    auto track = service.get_track(track_id);
    if (!track.ok()) return track.error();

    cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    const Album *track_album = track.value().album.get();
    std::string dir = output_dir;
    if (track_album && track_album->id) {
        dir = (fs::u8path(output_dir) / fs::u8path(*track_album->id)).u8string();
    }
    auto created = create_dir_all(dir);
    if (!created.ok()) return created.error();

    ProgressReporter progress(options.progress, track_id);
    auto result = download_media_with_retries(service, track_id, format_id, dir,
                                              options, progress);
    if (!result.ok()) return result.error();
    const std::string path = result.value();

    cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    ARC_LOGI("track %d downloaded to %s", track_id, path.c_str());
    if (options.metadata) {
        auto embedded = embed_single_track_metadata(service, track.value(),
                                                    track_album, path,
                                                    *options.metadata);
        if (!embedded.ok()) return embedded.error();
    }
    return path;
}

Result<std::vector<std::string>> download_album(
    const QobuzApiService &service, const std::string &album_id, int format_id,
    const std::string &output_dir, const DownloadOptions &options) {
    auto cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    auto album = service.get_album(album_id, std::optional<std::string>("track_ids"));
    if (!album.ok()) return album.error();

    cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    auto prepared = prepare_album_directory(album.value(), album_id, output_dir);
    if (!prepared.ok()) return prepared.error();
    const auto &track_ids = prepared.value().track_ids;
    const std::string &dir = prepared.value().dir;
    if (track_ids.empty()) return download_error("No tracks in album");

    const size_t concurrency =
        bounded_concurrency(options.concurrency, 8, 64).value();
    std::vector<std::optional<Result<std::string>>> results(track_ids.size());

    run_bounded(track_ids.size(), concurrency, options.cancel, [&](size_t idx) {
        ProgressReporter progress(options.progress, track_ids[idx]);
        results[idx] = download_media_with_retries(
            service, track_ids[idx], format_id, dir, options, progress);
    });

    cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    std::vector<int> downloaded_ids;
    std::vector<std::string> paths;
    size_t failed = 0;
    for (size_t i = 0; i < results.size(); ++i) {
        if (results[i] && results[i]->ok()) {
            downloaded_ids.push_back(track_ids[i]);
            paths.push_back(results[i]->value());
        } else {
            if (results[i]) {
                ARC_LOGE("track %d failed: %s", track_ids[i],
                         results[i]->error().message.c_str());
            }
            ++failed;
        }
    }

    if (paths.empty() && failed > 0) {
        return download_error("All " + std::to_string(failed) +
                              " track(s) failed to download");
    }
    if (failed > 0) {
        ARC_LOGW("%zu track(s) failed, %zu succeeded", failed, paths.size());
    }
    ARC_LOGI("album %s download complete (%zu tracks)", album_id.c_str(),
             paths.size());

    if (options.metadata) {
        auto embedded = embed_album_metadata(service, album.value(),
                                             downloaded_ids, paths,
                                             *options.metadata, concurrency);
        if (!embedded.ok()) return embedded.error();
    }
    return paths;
}

Result<std::vector<std::string>> download_playlist(
    const QobuzApiService &service, const std::string &playlist_id,
    int format_id, const std::string &output_dir,
    const DownloadOptions &options) {
    auto cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    auto playlist = service.get_playlist(playlist_id,
                                         std::optional<std::string>("tracks"));
    if (!playlist.ok()) return playlist.error();

    cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    auto created = create_dir_all(output_dir);
    if (!created.ok()) return created.error();

    std::vector<int> track_ids;
    if (playlist.value().tracks && playlist.value().tracks->items) {
        for (const auto &t : *playlist.value().tracks->items) {
            if (t && t->id) track_ids.push_back(*t->id);
        }
    }
    if (track_ids.empty()) return download_error("No tracks in playlist");

    const size_t concurrency =
        bounded_concurrency(options.concurrency, 8, 64).value();
    std::vector<std::optional<Result<std::string>>> results(track_ids.size());

    run_bounded(track_ids.size(), concurrency, options.cancel, [&](size_t idx) {
        results[idx] =
            download_track(service, track_ids[idx], format_id, output_dir, options);
    });

    cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    std::vector<std::string> paths;
    size_t failed = 0;
    for (size_t i = 0; i < results.size(); ++i) {
        if (results[i] && results[i]->ok()) {
            paths.push_back(results[i]->value());
        } else {
            if (results[i]) {
                ARC_LOGE("track %d failed: %s", track_ids[i],
                         results[i]->error().message.c_str());
            }
            ++failed;
        }
    }
    if (paths.empty() && failed > 0) {
        return download_error("All " + std::to_string(failed) +
                              " track(s) failed to download");
    }
    if (failed > 0) {
        ARC_LOGW("%zu track(s) failed, %zu succeeded", failed, paths.size());
    }
    ARC_LOGI("playlist %s download complete (%zu tracks)", playlist_id.c_str(),
             paths.size());
    return paths;
}

Result<std::vector<std::string>> download_artist(
    const QobuzApiService &service, int artist_id, int format_id,
    const std::string &output_dir, const DownloadOptions &options) {
    constexpr size_t ALBUM_CONCURRENCY = 2;

    auto cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    auto releases = service.get_release_list(artist_id, 50, std::nullopt);
    if (!releases.ok()) return releases.error();

    cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    std::vector<std::string> album_ids;
    if (releases.value().items) {
        for (const auto &a : *releases.value().items) {
            if (a && a->id) album_ids.push_back(*a->id);
        }
    }
    if (album_ids.empty()) return download_error("No releases found for artist");

    std::vector<std::optional<Result<std::vector<std::string>>>> results(album_ids.size());
    run_bounded(album_ids.size(), ALBUM_CONCURRENCY, options.cancel,
                [&](size_t idx) {
                    results[idx] = download_album(service, album_ids[idx],
                                                  format_id, output_dir, options);
                });

    cancel = check_cancel(options.cancel);
    if (!cancel.ok()) return cancel.error();

    std::vector<std::string> all_paths;
    size_t failed = 0;
    for (size_t i = 0; i < results.size(); ++i) {
        if (results[i] && results[i]->ok()) {
            const auto &paths = results[i]->value();
            all_paths.insert(all_paths.end(), paths.begin(), paths.end());
        } else {
            if (results[i]) {
                ARC_LOGE("album %s failed: %s", album_ids[i].c_str(),
                         results[i]->error().message.c_str());
            }
            ++failed;
        }
    }
    if (all_paths.empty() && failed > 0) {
        return download_error("All " + std::to_string(failed) +
                              " album(s) failed to download");
    }
    if (failed > 0) {
        ARC_LOGW("%zu album(s) failed, %zu tracks succeeded", failed,
                 all_paths.size());
    }
    ARC_LOGI("artist %d download complete (%zu tracks)", artist_id,
             all_paths.size());
    return all_paths;
}

} // namespace kb
