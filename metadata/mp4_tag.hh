#pragma once

// Native MP4/M4A metadata writer for modern Qobuz full downloads
// (fragmented MP4, FLAC or MP3-in-MP4). Writes standard iTunes-style
// moov/udta/meta/ilst atoms and free-form `----` fields; the audio bytes are
// never re-encoded.

#include <string>

#include "arc/tag.hh"
#include "../core/errors.hh"

namespace kb {

Result<void> write_mp4_tags(const std::string &path, const arc::TagData &tags);

} // namespace kb
