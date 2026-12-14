// Self-contained SHA-256 / HMAC-SHA256 / base64url, used to verify the iLink 3
// HMAC signatures on Negotiate and Establish (HMACVersion "CME-1-SHA-256").
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ilink3 {

using Sha256Digest = std::array<uint8_t, 32>;

Sha256Digest sha256(std::string_view data);
Sha256Digest hmacSha256(std::string_view key, std::string_view message);

// Decodes base64url (RFC 4648 section 5). Standard base64 characters and '=' padding are also accepted.
std::optional<std::string> base64UrlDecode(std::string_view in);
std::string base64UrlEncode(std::string_view in);

// Constant-time comparison.
bool secureEquals(std::string_view a, std::string_view b);

}  // namespace ilink3
