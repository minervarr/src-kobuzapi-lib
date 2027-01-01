#pragma once

// Application credentials and .env persistence.
//
// The current Qobuz application uses a fixed set of official OAuth
// credentials discovered in the shipped Android client (10.4.0.0). The old
// web-player bundle scraper was removed: its secret extraction broke whenever
// the minifier changed and it cannot produce the OAuth secret required for
// token refresh. An explicit Config (or a .env file) may still override the
// values for testing, but an empty configuration always falls back to the
// official values.

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "errors.hh"

namespace kb {

inline constexpr const char kOfficialAppId[] = "312369995";
inline constexpr const char kOfficialAppSecret[] =
    "e79f8b9be485692b0e5f9dd895826368";
inline constexpr const char kOfficialOAuthSecret[] =
    "828193befd12dc579e9cc1d402d3be1e";
inline constexpr const char kOfficialBaseUrl[] =
    "https://www.qobuz.com/api.json/0.2";
inline constexpr const char kOfficialAppVersion[] = "10.4.0.0";
inline constexpr const char kOfficialUserAgentSuffix[] =
    "QobuzMobileAndroid/10.4.0.0-b26122209";

// Reads QOBUZ_APP_ID / QOBUZ_APP_SECRET from a .env file. Missing file or
// missing keys yield an empty optional (not an error).
Result<std::optional<std::pair<std::string, std::string>>> load_app_credentials(
    const std::string &env_path);

// Writes/updates QOBUZ_APP_ID and QOBUZ_APP_SECRET in a .env file,
// preserving unrelated lines and replacing commented placeholders.
Result<void> save_app_credentials(const std::string &env_path,
                                  const std::string &app_id,
                                  const std::string &app_secret);

// Parses a .env file into key-value pairs (comments/blank lines skipped,
// surrounding quotes stripped).
Result<std::vector<std::pair<std::string, std::string>>> parse_env_file(
    const std::string &env_path);

} // namespace kb
