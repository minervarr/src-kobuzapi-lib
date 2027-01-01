#include "kbproto/streaming.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "kbproto/crypto.hpp"
#include "kbproto/error.hpp"
#include "kbproto/signing.hpp"

namespace kbproto {
namespace {

std::uint32_t read_be32(ByteView data, std::size_t offset) {
  if (offset + 4 > data.size()) {
    throw Error(ErrorKind::MalformedResponse, "truncated big-endian u32");
  }
  return (static_cast<std::uint32_t>(data[offset]) << 24) |
         (static_cast<std::uint32_t>(data[offset + 1]) << 16) |
         (static_cast<std::uint32_t>(data[offset + 2]) << 8) |
         static_cast<std::uint32_t>(data[offset + 3]);
}

std::uint32_t read_be24(ByteView data, std::size_t offset) {
  if (offset + 3 > data.size()) {
    throw Error(ErrorKind::MalformedResponse, "truncated big-endian u24");
  }
  return (static_cast<std::uint32_t>(data[offset]) << 16) |
         (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
         static_cast<std::uint32_t>(data[offset + 2]);
}

std::uint16_t read_be16(ByteView data, std::size_t offset) {
  if (offset + 2 > data.size()) {
    throw Error(ErrorKind::MalformedResponse, "truncated big-endian u16");
  }
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(data[offset]) << 8) |
      static_cast<std::uint16_t>(data[offset + 1]));
}

std::uint64_t read_be64(ByteView data, std::size_t offset) {
  if (offset + 8 > data.size()) {
    throw Error(ErrorKind::MalformedResponse, "truncated big-endian u64");
  }
  std::uint64_t value = 0;
  for (int i = 0; i < 8; ++i) {
    value = (value << 8) | static_cast<std::uint64_t>(data[offset + i]);
  }
  return value;
}

std::string read_ascii(ByteView data, std::size_t offset, std::size_t length) {
  if (offset + length > data.size()) {
    throw Error(ErrorKind::MalformedResponse, "truncated segment field");
  }
  return string_from_bytes(data.substr(offset, length));
}

void validate_aes_key_size(ByteView key) {
  if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
    throw Error(ErrorKind::Crypto, "AES key must be 16, 24, or 32 bytes");
  }
}

} // namespace

Bytes parse_secret_key_hex(std::string_view hex) {
  if (hex.empty()) {
    throw Error(ErrorKind::MalformedResponse, "empty secret key");
  }
  Bytes key = from_hex(hex);
  validate_aes_key_size(view(key));
  return key;
}

Bytes derive_session_key(std::string_view app_secret_hex,
                         std::string_view session_infos) {
  const std::size_t dot = session_infos.find('.');
  if (dot == std::string_view::npos) {
    throw Error(ErrorKind::MalformedResponse,
                "session infos does not have two dot-separated parts");
  }
  const std::size_t next_dot = session_infos.find('.', dot + 1);
  const std::string_view first = session_infos.substr(0, dot);
  const std::string_view second =
      next_dot == std::string_view::npos
          ? session_infos.substr(dot + 1)
          : session_infos.substr(dot + 1, next_dot - dot - 1);
  if (first.empty() || second.empty()) {
    throw Error(ErrorKind::MalformedResponse,
                "session infos contains an empty part");
  }
  const Bytes salt = base64url_decode(first);
  const Bytes info = base64url_decode(second);
  Bytes ikm = from_hex(app_secret_hex);
  if (ikm.empty()) {
    throw Error(ErrorKind::Configuration, "app secret is empty");
  }
  Bytes key = hkdf_sha256(view(salt), view(ikm), view(info), 16);
  secure_wipe(ikm);
  return key;
}

std::string decrypt_dash_key_hex(std::string_view encrypted_key,
                                 ByteView session_key) {
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  while (start <= encrypted_key.size()) {
    const std::size_t dot = encrypted_key.find('.', start);
    if (dot == std::string_view::npos) {
      parts.push_back(encrypted_key.substr(start));
      break;
    }
    parts.push_back(encrypted_key.substr(start, dot - start));
    start = dot + 1;
  }
  if (parts.size() < 3 || parts[1].empty() || parts[2].empty()) {
    throw Error(ErrorKind::MalformedResponse,
                "media key is not in '<id>.<ciphertext>.<iv>' form");
  }
  const Bytes ciphertext = base64url_decode(parts[1]);
  Bytes iv = base64url_decode(parts[2]);
  if (iv.size() < 16) {
    iv.resize(16, 0);
  } else if (iv.size() > 16) {
    throw Error(ErrorKind::MalformedResponse,
                "media key IV is longer than 16 bytes");
  }
  validate_aes_key_size(session_key);
  Bytes plaintext =
      aes_cbc_decrypt_pkcs7(session_key, view(iv), view(ciphertext));
  std::string hex = to_hex(view(plaintext));
  secure_wipe(plaintext);
  return hex;
}

Bytes decrypt_dash_key(std::string_view encrypted_key, ByteView session_key) {
  std::string hex = decrypt_dash_key_hex(encrypted_key, session_key);
  try {
    Bytes key = parse_secret_key_hex(hex);
    secure_wipe(hex);
    return key;
  } catch (...) {
    secure_wipe(hex);
    throw;
  }
}

FullMediaFile build_full_media_file(const DashMediaDescriptor &descriptor,
                                    ByteView session_key) {
  if (descriptor.file_type != "full") {
    throw Error(ErrorKind::UnsupportedMedia,
                "expected file_type=full, got " + descriptor.file_type);
  }
  if (!is_https_url(descriptor.url_template)) {
    throw Error(ErrorKind::MalformedResponse,
                "media url_template must be an https URL");
  }
  const MimeType mime = parse_mime_type(descriptor.mime_type);
  FullMediaFile file;
  file.format_id = descriptor.format_id;
  file.bits_depth = descriptor.bits_depth;
  file.channels_count = descriptor.channels_count;
  file.sampling_rate = descriptor.sampling_rate;
  file.segments_count = descriptor.segments_count;
  file.track_id = descriptor.track_id;
  file.duration = descriptor.duration;
  file.mime_type = mime.base;
  file.audio_file_id = descriptor.audio_file_id;
  file.codec = mime.codec;
  file.secret_key_hex = decrypt_dash_key_hex(descriptor.key, session_key);
  file.secret_key = parse_secret_key_hex(file.secret_key_hex);
  file.url_template = descriptor.url_template;
  file.tracking_blob = descriptor.tracking_blob;
  return file;
}

SegmentMetadata parse_segment_metadata(ByteView segment) {
  if (segment.size() < 60) {
    throw Error(ErrorKind::MalformedResponse,
                "segment is shorter than 60 bytes");
  }
  if (read_be32(segment, 0) != 24) {
    throw Error(ErrorKind::MalformedResponse,
                "segment leading atom size is not 24");
  }
  SegmentMetadata metadata;
  metadata.metadata_size = read_be32(segment, 24);
  if (metadata.metadata_size < 36 || metadata.metadata_size >= 262145) {
    throw Error(ErrorKind::MalformedResponse,
                "segment metadata box size is out of bounds");
  }
  if (static_cast<std::size_t>(metadata.metadata_size) + 24 > segment.size()) {
    throw Error(ErrorKind::MalformedResponse,
                "segment metadata box is truncated");
  }
  metadata.type = read_ascii(segment, 28, 4);
  metadata.uuid = to_hex(segment.substr(32, 16));
  metadata.flags = to_hex(segment.substr(48, 3));
  metadata.version = to_hex(segment.substr(51, 1));
  const std::uint32_t raw_audio_offset = read_be32(segment, 52);
  if (raw_audio_offset > std::numeric_limits<std::uint32_t>::max() - 24U) {
    throw Error(ErrorKind::MalformedResponse, "segment audio offset overflow");
  }
  metadata.audio_offset = raw_audio_offset + 24U;
  metadata.vector_size = segment[56];
  metadata.frames_count = read_be24(segment, 57);
  if (metadata.vector_size != 8) {
    throw Error(ErrorKind::MalformedResponse,
                "segment frame vector size is not 8");
  }
  if (metadata.frames_count == 0) {
    throw Error(ErrorKind::MalformedResponse,
                "segment metadata contains no frames");
  }
  const std::size_t frame_table_end =
      60 + static_cast<std::size_t>(metadata.frames_count) * 16;
  if (frame_table_end > segment.size()) {
    throw Error(ErrorKind::MalformedResponse,
                "segment frame table is truncated");
  }
  if (metadata.audio_offset < frame_table_end) {
    throw Error(ErrorKind::MalformedResponse,
                "segment audio offset overlaps the frame table");
  }
  std::uint32_t cursor = metadata.audio_offset;
  metadata.frames.reserve(metadata.frames_count);
  for (std::uint32_t i = 0; i < metadata.frames_count; ++i) {
    const std::size_t entry = 60 + static_cast<std::size_t>(i) * 16;
    SegmentFrame frame;
    frame.index = i + 1;
    frame.offset = cursor;
    frame.length = read_be32(segment, entry);
    frame.samples_count = read_be16(segment, entry + 4);
    frame.encrypted = read_be16(segment, entry + 6) != 0;
    for (std::size_t j = 0; j < 8; ++j) {
      frame.iv[j] = segment[entry + 8 + j];
    }
    if (frame.length == 0 || frame.length > 8388608U) {
      throw Error(ErrorKind::MalformedResponse,
                  "segment frame length is out of bounds");
    }
    if (static_cast<std::uint64_t>(frame.offset) + frame.length >
        segment.size()) {
      throw Error(ErrorKind::MalformedResponse,
                  "segment frame data is truncated");
    }
    if (frame.length > std::numeric_limits<std::uint32_t>::max() - cursor) {
      throw Error(ErrorKind::MalformedResponse,
                  "segment frame offsets overflow");
    }
    cursor += frame.length;
    metadata.frames.push_back(frame);
  }
  return metadata;
}

SegmentMetadata decrypt_segment_inplace(Bytes &segment, ByteView secret_key) {
  validate_aes_key_size(secret_key);
  const SegmentMetadata metadata = parse_segment_metadata(view(segment));
  for (const auto &frame : metadata.frames) {
    if (!frame.encrypted) {
      continue;
    }
    std::array<std::uint8_t, 16> iv{};
    for (std::size_t i = 0; i < 8; ++i) {
      iv[i] = frame.iv[i];
    }
    aes_ctr_crypt_inplace(secret_key, ByteView(iv.data(), iv.size()),
                          segment.data() + frame.offset, frame.length);
  }
  return metadata;
}

Bytes decrypt_segment(ByteView segment, ByteView secret_key) {
  Bytes copy(segment.begin(), segment.end());
  decrypt_segment_inplace(copy, secret_key);
  return copy;
}

void validate_init_segment(ByteView segment) {
  if (segment.size() < 8) {
    throw Error(ErrorKind::MalformedResponse, "init segment is too short");
  }
  std::size_t offset = 0;
  bool has_moov = false;
  while (offset < segment.size()) {
    if (segment.size() - offset < 8) {
      throw Error(ErrorKind::MalformedResponse,
                  "init segment has a truncated box header");
    }
    std::uint64_t box_size = read_be32(segment, offset);
    std::size_t header = 8;
    if (box_size == 1) {
      if (segment.size() - offset < 16) {
        throw Error(ErrorKind::MalformedResponse,
                    "init segment has a truncated extended box header");
      }
      box_size = read_be64(segment, offset + 8);
      header = 16;
    } else if (box_size == 0) {
      box_size = segment.size() - offset;
    }
    if (box_size < header || box_size > segment.size() - offset) {
      throw Error(ErrorKind::MalformedResponse,
                  "init segment has an invalid box size");
    }
    const std::string type = read_ascii(segment, offset + 4, 4);
    if (type == "moov") {
      has_moov = true;
    }
    offset += static_cast<std::size_t>(box_size);
  }
  if (!has_moov) {
    throw Error(ErrorKind::MalformedResponse,
                "init segment does not contain a top-level moov box");
  }
}

} // namespace kbproto
