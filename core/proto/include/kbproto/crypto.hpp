#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "kbproto/bytes.hpp"

namespace kbproto {

std::array<std::uint8_t, 16> md5_digest(ByteView data);
std::string md5_hex(std::string_view data);

Bytes sha256(ByteView data);
Bytes hmac_sha256(ByteView key, ByteView data);
Bytes hkdf_sha256(ByteView salt, ByteView ikm, ByteView info,
                  std::size_t output_length);

std::string base64url_encode(ByteView data, bool padding = false);
Bytes base64url_decode(std::string_view text);

Bytes aes_cbc_encrypt_pkcs7(ByteView key, ByteView iv, ByteView plaintext);
Bytes aes_cbc_decrypt_pkcs7(ByteView key, ByteView iv, ByteView ciphertext);
void aes_ctr_crypt_inplace(ByteView key, ByteView iv, std::uint8_t *data,
                           std::size_t size);
Bytes aes_ctr_crypt(ByteView key, ByteView iv, ByteView data);

} // namespace kbproto
