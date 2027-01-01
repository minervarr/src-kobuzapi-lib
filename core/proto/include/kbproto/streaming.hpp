#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "kbproto/bytes.hpp"
#include "kbproto/models.hpp"

namespace kbproto {

Bytes parse_secret_key_hex(std::string_view hex);

// SessionDto.infos is "<base64url salt>.<base64url info>". The returned key is
// HKDF-SHA256(salt, IKM=hex-decoded appSecret, info, length=16).
Bytes derive_session_key(std::string_view app_secret_hex,
                         std::string_view session_infos);

// DashMediaFileDto.key is "<id>.<base64url ciphertext>.<base64url iv>". The
// plaintext is the ASCII lowercase hex encoding of the segment AES key.
std::string decrypt_dash_key_hex(std::string_view encrypted_key,
                                 ByteView session_key);
Bytes decrypt_dash_key(std::string_view encrypted_key, ByteView session_key);

FullMediaFile build_full_media_file(const DashMediaDescriptor &descriptor,
                                    ByteView session_key);

struct SegmentFrame {
  std::uint32_t index = 0;
  std::uint32_t offset = 0;
  std::uint32_t length = 0;
  std::uint16_t samples_count = 0;
  bool encrypted = false;
  std::array<std::uint8_t, 8> iv{};
};

struct SegmentMetadata {
  std::uint32_t metadata_size = 0;
  std::string type;
  std::string uuid;
  std::string flags;
  std::string version;
  std::uint8_t vector_size = 0;
  std::uint32_t frames_count = 0;
  std::uint32_t audio_offset = 0;
  std::vector<SegmentFrame> frames;
};

SegmentMetadata parse_segment_metadata(ByteView segment);

// Decrypts encrypted frames of a media DASH segment in place. The init segment
// (segment index 0) is plain MP4 and must not be passed here.
SegmentMetadata decrypt_segment_inplace(Bytes &segment, ByteView secret_key);
Bytes decrypt_segment(ByteView segment, ByteView secret_key);

// Validates that a plain init segment is made of complete MP4 boxes and
// contains a top-level "moov" box.
void validate_init_segment(ByteView segment);

} // namespace kbproto
