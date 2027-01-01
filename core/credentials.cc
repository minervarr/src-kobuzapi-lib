#include "credentials.hh"

#include <filesystem>
#include <fstream>
#include <sstream>

namespace kb {

namespace {

std::string trim(const std::string &s) {
    size_t begin = s.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) return {};
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(begin, end - begin + 1);
}

std::string unquote(const std::string &s) {
    if (s.size() < 2) return s;
    char first = s.front(), last = s.back();
    if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

std::optional<std::pair<std::string, std::string>> parse_env_line(
    const std::string &line) {
    std::string trimmed = trim(line);
    if (trimmed.empty() || trimmed.front() == '#') return std::nullopt;
    size_t eq = trimmed.find('=');
    if (eq == std::string::npos) return std::nullopt;
    std::string key = trim(trimmed.substr(0, eq));
    std::string value = unquote(trim(trimmed.substr(eq + 1)));
    return std::make_pair(std::move(key), std::move(value));
}

bool starts_with(const std::string &s, const char *prefix) {
    return s.rfind(prefix, 0) == 0;
}

} // namespace

Result<std::vector<std::pair<std::string, std::string>>> parse_env_file(
    const std::string &env_path) {
    std::ifstream in(env_path, std::ios::binary);
    if (!in) return credentials_error("Failed to read .env file: " + env_path);

    std::vector<std::pair<std::string, std::string>> pairs;
    std::string line;
    while (std::getline(in, line)) {
        if (auto kv = parse_env_line(line)) pairs.push_back(std::move(*kv));
    }
    return pairs;
}

Result<std::optional<std::pair<std::string, std::string>>>
load_app_credentials(const std::string &env_path) {
    std::error_code ec;
    if (!std::filesystem::exists(env_path, ec)) {
        return std::optional<std::pair<std::string, std::string>>{};
    }

    auto pairs = parse_env_file(env_path);
    if (!pairs.ok()) return pairs.error();

    std::optional<std::string> app_id, app_secret;
    for (auto &[key, value] : pairs.value()) {
        if (key == "QOBUZ_APP_ID") app_id = value;
        else if (key == "QOBUZ_APP_SECRET") app_secret = value;
    }

    if (app_id && app_secret && !app_id->empty() && !app_secret->empty()) {
        return std::optional<std::pair<std::string, std::string>>{
            std::make_pair(std::move(*app_id), std::move(*app_secret))};
    }
    return std::optional<std::pair<std::string, std::string>>{};
}

Result<void> save_app_credentials(const std::string &env_path,
                                  const std::string &app_id,
                                  const std::string &app_secret) {
    std::string existing;
    {
        std::ifstream in(env_path, std::ios::binary);
        if (in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            existing = ss.str();
        }
    }

    std::vector<std::string> lines;
    {
        std::istringstream ss(existing);
        std::string line;
        while (std::getline(ss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            lines.push_back(line);
        }
    }

    bool id_written = false, secret_written = false;
    for (auto &line : lines) {
        if (starts_with(line, "QOBUZ_APP_ID=") || line == "# QOBUZ_APP_ID=") {
            line = "QOBUZ_APP_ID=" + app_id;
            id_written = true;
        } else if (starts_with(line, "QOBUZ_APP_SECRET=") ||
                   line == "# QOBUZ_APP_SECRET=") {
            line = "QOBUZ_APP_SECRET=" + app_secret;
            secret_written = true;
        }
    }
    if (!id_written) lines.push_back("QOBUZ_APP_ID=" + app_id);
    if (!secret_written) lines.push_back("QOBUZ_APP_SECRET=" + app_secret);

    std::ofstream out(env_path, std::ios::binary | std::ios::trunc);
    if (!out) return io_error("cannot write " + env_path);
    for (size_t i = 0; i < lines.size(); ++i) {
        if (i) out << '\n';
        out << lines[i];
    }
    if (!out) return io_error("failed writing " + env_path);

    std::error_code ec;
    std::filesystem::permissions(
        env_path,
        std::filesystem::perms::owner_read |
            std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace, ec);
    return {};
}

} // namespace kb
