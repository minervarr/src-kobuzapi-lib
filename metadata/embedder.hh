#pragma once

// Builds the tag payload from ComprehensiveMetadata (format-specific
// artist/composer/date handling) and writes it through arc_tag (FLAC/MP3)
// or the native MP4 writer.

#include <string>

#include "../core/errors.hh"
#include "config.hh"
#include "extractor.hh"

namespace kb {

// FLAC -> Vorbis Comments, MP3 -> ID3v2, MP4/M4A -> moov/udta/meta/ilst
// (container sniffed from the file, falling back to extension). Existing
// tags are replaced.
Result<void> embed_metadata_in_file(const std::string &path,
                                    const ComprehensiveMetadata &meta,
                                    const MetadataConfig &config);

} // namespace kb
