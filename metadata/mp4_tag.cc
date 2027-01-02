#include "mp4_tag.hh"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <vector>

namespace kb {

namespace {

namespace fs = std::filesystem;

using Bytes = std::vector<uint8_t>;

struct TopAtom {
    uint64_t offset = 0;
    uint64_t size = 0;
    uint64_t header_size = 0;
    std::string type;
};

uint32_t read_be32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint64_t read_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

void put_be32(Bytes &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(v & 0xff));
}

void put_be16(Bytes &out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(v & 0xff));
}

void put_bytes(Bytes &out, const void *data, size_t n) {
    const auto *p = static_cast<const uint8_t *>(data);
    out.insert(out.end(), p, p + n);
}

void put_str(Bytes &out, const std::string &s) {
    out.insert(out.end(), s.begin(), s.end());
}

std::string type4(const char *s) { return std::string(s, 4); }
std::string type_copyright(const char *s) {
    std::string out = "\xA9";
    out.append(s, 3);
    return out;
}

void append_atom(Bytes &out, const std::string &type, const Bytes &payload) {
    const uint64_t total = 8 + payload.size();
    if (total > 0xffffffffULL) return; // caller checks sizes; tags are small
    put_be32(out, static_cast<uint32_t>(total));
    put_bytes(out, type.data(), 4);
    out.insert(out.end(), payload.begin(), payload.end());
}

Bytes data_atom(uint32_t type_indicator, const Bytes &payload) {
    Bytes body;
    put_be32(body, type_indicator);
    put_be32(body, 0);
    body.insert(body.end(), payload.begin(), payload.end());
    Bytes out;
    append_atom(out, type4("data"), body);
    return out;
}

Bytes text_data(const std::string &text) {
    Bytes payload(text.begin(), text.end());
    return data_atom(1, payload);
}

void append_text_item(Bytes &ilst, const std::string &type, const std::string &value) {
    if (value.empty()) return;
    Bytes payload = text_data(value);
    append_atom(ilst, type, payload);
}

void append_freeform(Bytes &ilst, const std::string &name,
                     const std::vector<std::string> &values) {
    std::vector<std::string> nonempty;
    for (const auto &v : values) {
        if (!v.empty()) nonempty.push_back(v);
    }
    if (nonempty.empty()) return;

    Bytes inner;
    Bytes mean_payload;
    put_be32(mean_payload, 0);
    put_str(mean_payload, "com.apple.iTunes");
    append_atom(inner, type4("mean"), mean_payload);
    Bytes name_payload;
    put_be32(name_payload, 0);
    put_str(name_payload, name);
    append_atom(inner, type4("name"), name_payload);
    for (const auto &v : nonempty) {
        Bytes data = text_data(v);
        inner.insert(inner.end(), data.begin(), data.end());
    }
    append_atom(ilst, type4("----"), inner);
}

void append_fixed_item(Bytes &ilst, const std::string &type,
                       const std::vector<uint8_t> &payload) {
    Bytes body = data_atom(0, payload);
    append_atom(ilst, type, body);
}

bool parse_int_prefix(const std::string &s, uint16_t &out) {
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
    if (i >= s.size() || s[i] < '0' || s[i] > '9') return false;
    unsigned long value = 0;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
        value = value * 10 + static_cast<unsigned long>(s[i] - '0');
        if (value > 65535) value = 65535;
        ++i;
    }
    out = static_cast<uint16_t>(value);
    return true;
}

std::pair<uint16_t, uint16_t> parse_number_and_total(const std::string &no,
                                                     const std::string &total) {
    uint16_t n = 0, t = 0;
    if (!parse_int_prefix(no, n)) return {0, 0};
    if (!parse_int_prefix(total, t)) {
        const size_t slash = no.find('/');
        if (slash != std::string::npos) parse_int_prefix(no.substr(slash + 1), t);
    }
    return {n, t};
}

std::string upper(std::string s) {
    for (char &c : s) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}

Bytes build_ilst(const arc::TagData &tags) {
    std::map<std::string, std::vector<std::string>> fields;
    for (const auto &[raw_key, value] : tags.fields) {
        if (raw_key.empty() || value.empty()) continue;
        fields[upper(raw_key)].push_back(value);
    }
    auto first = [&](const char *key) -> std::string {
        auto it = fields.find(key);
        if (it == fields.end() || it->second.empty()) return {};
        return it->second.front();
    };
    Bytes ilst;
    append_text_item(ilst, type_copyright("nam"), first("TITLE"));
    append_text_item(ilst, type_copyright("ART"), first("ARTIST"));
    append_text_item(ilst, type4("aART"), first("ALBUMARTIST"));
    append_text_item(ilst, type_copyright("wrt"), first("COMPOSER"));
    append_text_item(ilst, type_copyright("alb"), first("ALBUM"));

    std::string date = first("DATE");
    const std::string released = first("RELEASEDATE");
    if (date.empty() || (released.size() > date.size() && released.find('-') != std::string::npos)) {
        if (!released.empty()) date = released;
    }
    if (date.empty()) date = first("YEAR");
    append_text_item(ilst, type_copyright("day"), date);
    append_text_item(ilst, type_copyright("gen"), first("GENRE"));
    append_text_item(ilst, type4("cprt"), first("COPYRIGHT"));
    append_text_item(ilst, type_copyright("cmt"), first("COMMENT"));

    auto track = parse_number_and_total(first("TRACKNUMBER"), first("TRACKTOTAL"));
    if (track.first != 0 || track.second != 0) {
        Bytes payload;
        put_be16(payload, 0);
        put_be16(payload, track.first);
        put_be16(payload, track.second);
        put_be16(payload, 0);
        append_fixed_item(ilst, type4("trkn"), payload);
    }
    auto disc = parse_number_and_total(first("DISCNUMBER"), first("DISCTOTAL"));
    if (disc.first != 0 || disc.second != 0) {
        Bytes payload;
        put_be16(payload, 0);
        put_be16(payload, disc.first);
        put_be16(payload, disc.second);
        put_be16(payload, 0);
        append_fixed_item(ilst, type4("disk"), payload);
    }

    if (tags.cover && !tags.cover->data.empty()) {
        const Bytes &data = tags.cover->data;
        bool png = data.size() >= 8 && data[0] == 0x89 && data[1] == 0x50 &&
                   data[2] == 0x4e && data[3] == 0x47;
        if (!png && tags.cover->mime_type.find("png") != std::string::npos) png = true;
        Bytes payload = data;
        Bytes body = data_atom(png ? 14 : 13, payload);
        append_atom(ilst, type4("covr"), body);
    }

    // Standard / iTunes-native fields that do not fit the basic atoms.
    // Publisher/label: write both the iTunes ©pub atom and a free-form LABEL
    // so players that expose either name can read it.
    const std::string label = first("LABEL");
    if (!label.empty()) {
        append_text_item(ilst, type_copyright("pub"), label);
    }

    static const std::set<std::string> handled = {
        "TITLE", "ARTIST", "ALBUMARTIST", "COMPOSER", "ALBUM", "DATE",
        "RELEASEDATE", "YEAR", "GENRE", "COPYRIGHT", "COMMENT",
        "TRACKNUMBER", "TRACKTOTAL", "DISCNUMBER", "DISCTOTAL", "LABEL",
    };
    for (const auto &[key, values] : fields) {
        if (handled.count(key)) {
            if (key == "LABEL") append_freeform(ilst, "LABEL", values);
            continue;
        }
        if (key == "ITUNESADVISORY") {
            const std::string &v = values.front();
            const bool explicit_flag = v == "1" || v == "true" || v == "yes";
            Bytes payload{static_cast<uint8_t>(explicit_flag ? 1 : 0)};
            append_fixed_item(ilst, type4("rtng"), payload);
            append_freeform(ilst, key, values);
            continue;
        }
        if (key == "URL" || key == "COMMERCIALINFORMATIONURL") {
            append_freeform(ilst, "URL", values);
            continue;
        }
        append_freeform(ilst, key, values);
    }
    return ilst;
}

Bytes build_hdlr() {
    Bytes payload;
    put_be32(payload, 0); // version/flags
    put_be32(payload, 0); // pre_defined
    put_bytes(payload, "mdir", 4);
    put_bytes(payload, "appl", 4);
    for (int i = 0; i < 9; ++i) payload.push_back(0);
    Bytes out;
    append_atom(out, type4("hdlr"), payload);
    return out;
}

Bytes build_udta(const arc::TagData &tags) {
    Bytes meta_payload;
    put_be32(meta_payload, 0); // meta full box version/flags
    Bytes hdlr = build_hdlr();
    meta_payload.insert(meta_payload.end(), hdlr.begin(), hdlr.end());
    Bytes ilst = build_ilst(tags);
    append_atom(meta_payload, type4("ilst"), ilst);
    Bytes meta;
    append_atom(meta, type4("meta"), meta_payload);
    Bytes udta;
    append_atom(udta, type4("udta"), meta);
    return udta;
}

bool is_container_type(const std::string &type) {
    static const std::set<std::string> containers = {
        "moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "mvex", "moof", "traf",
    };
    return containers.count(type) != 0;
}

// Adjust absolute chunk offsets (stco/co64) inside moov when the moov size
// changes and data after it shifts. Fragmented MP4 files (Qobuz full
// downloads) have no stco/co64; this protects ordinary MP4 inputs.
void adjust_stco_region(Bytes &buf, size_t start, size_t end, uint64_t old_moov_end,
                        int64_t delta) {
    size_t off = start;
    while (off + 8 <= end) {
        uint64_t size = read_be32(&buf[off]);
        size_t header = 8;
        if (size == 1) {
            if (off + 16 > end) return;
            size = read_be64(&buf[off + 8]);
            header = 16;
        } else if (size == 0) {
            size = end - off;
        }
        if (size < header || off + size > end) return;
        const std::string type(reinterpret_cast<const char *>(&buf[off + 4]), 4);
        if (type == "stco") {
            if (size >= header + 8) {
                const uint32_t count = read_be32(&buf[off + header + 4]);
                size_t pos = off + header + 8;
                for (uint32_t i = 0; i < count && pos + 4 <= off + size; ++i, pos += 4) {
                    uint32_t value = read_be32(&buf[pos]);
                    if (value >= old_moov_end) {
                        const int64_t updated = static_cast<int64_t>(value) + delta;
                        if (updated >= 0) {
                            buf[pos] = static_cast<uint8_t>((updated >> 24) & 0xff);
                            buf[pos + 1] = static_cast<uint8_t>((updated >> 16) & 0xff);
                            buf[pos + 2] = static_cast<uint8_t>((updated >> 8) & 0xff);
                            buf[pos + 3] = static_cast<uint8_t>(updated & 0xff);
                        }
                    }
                }
            }
        } else if (type == "co64") {
            if (size >= header + 8) {
                const uint32_t count = read_be32(&buf[off + header + 4]);
                size_t pos = off + header + 8;
                for (uint32_t i = 0; i < count && pos + 8 <= off + size; ++i, pos += 8) {
                    uint64_t value = read_be64(&buf[pos]);
                    if (value >= old_moov_end) {
                        const uint64_t updated = static_cast<uint64_t>(
                            static_cast<int64_t>(value) + delta);
                        for (int j = 0; j < 8; ++j) {
                            buf[pos + j] = static_cast<uint8_t>(
                                (updated >> (56 - 8 * j)) & 0xff);
                        }
                    }
                }
            }
        } else if (is_container_type(type)) {
            adjust_stco_region(buf, off + header, off + static_cast<size_t>(size),
                               old_moov_end, delta);
        }
        off += static_cast<size_t>(size);
    }
}

Result<std::vector<TopAtom>> scan_top_atoms(std::ifstream &in, uint64_t file_size) {
    std::vector<TopAtom> atoms;
    uint64_t offset = 0;
    while (offset < file_size) {
        if (file_size - offset < 8) {
            return metadata_error("truncated MP4 atom header");
        }
        uint8_t hdr[16] = {};
        in.seekg(static_cast<std::streamoff>(offset));
        if (!in.read(reinterpret_cast<char *>(hdr), 8)) {
            return metadata_error("cannot read MP4 atom header");
        }
        uint64_t size = read_be32(hdr);
        uint64_t header_size = 8;
        if (size == 1) {
            if (!in.read(reinterpret_cast<char *>(hdr + 8), 8)) {
                return metadata_error("cannot read MP4 extended atom header");
            }
            size = read_be64(hdr + 8);
            header_size = 16;
        } else if (size == 0) {
            size = file_size - offset;
        }
        if (size < header_size || size > file_size - offset) {
            return metadata_error("invalid MP4 atom size");
        }
        TopAtom atom;
        atom.offset = offset;
        atom.size = size;
        atom.header_size = header_size;
        atom.type = std::string(reinterpret_cast<const char *>(hdr + 4), 4);
        atoms.push_back(std::move(atom));
        offset += size;
    }
    return atoms;
}

Result<std::vector<uint8_t>> read_range(std::ifstream &in, uint64_t offset, uint64_t size) {
    if (size > 256ull * 1024 * 1024) {
        return metadata_error("MP4 moov atom is unreasonably large");
    }
    std::vector<uint8_t> data(static_cast<size_t>(size));
    in.seekg(static_cast<std::streamoff>(offset));
    if (size != 0 && !in.read(reinterpret_cast<char *>(data.data()),
                              static_cast<std::streamsize>(size))) {
        return metadata_error("cannot read MP4 moov atom");
    }
    return data;
}

Result<void> copy_range(std::ifstream &in, std::ofstream &out, uint64_t offset,
                        uint64_t size) {
    in.seekg(static_cast<std::streamoff>(offset));
    std::vector<char> buffer(1u << 20);
    uint64_t remaining = size;
    while (remaining > 0) {
        const size_t want = static_cast<size_t>(std::min<uint64_t>(remaining, buffer.size()));
        if (!in.read(buffer.data(), static_cast<std::streamsize>(want))) {
            return io_error("failed reading MP4 input");
        }
        out.write(buffer.data(), static_cast<std::streamsize>(want));
        if (!out) return io_error("failed writing MP4 output");
        remaining -= want;
    }
    return {};
}

} // namespace

Result<void> write_mp4_tags(const std::string &path, const arc::TagData &tags) {
    std::ifstream in(fs::u8path(path), std::ios::binary);
    if (!in) return metadata_error("cannot open MP4 file: " + path);
    in.seekg(0, std::ios::end);
    const std::streamoff end_off = in.tellg();
    if (end_off < 0) return metadata_error("cannot determine MP4 size: " + path);
    const uint64_t file_size = static_cast<uint64_t>(end_off);

    auto atoms_result = scan_top_atoms(in, file_size);
    if (!atoms_result.ok()) return atoms_result.error();
    const auto &atoms = atoms_result.value();
    const TopAtom *moov = nullptr;
    size_t moov_index = 0;
    for (size_t i = 0; i < atoms.size(); ++i) {
        if (atoms[i].type == "moov") {
            if (moov) return metadata_error("MP4 has multiple moov atoms");
            moov = &atoms[i];
            moov_index = i;
        }
    }
    if (!moov) return metadata_error("MP4 has no moov atom: " + path);

    auto moov_data_result = read_range(in, moov->offset, moov->size);
    if (!moov_data_result.ok()) return moov_data_result.error();
    std::vector<uint8_t> old_moov = moov_data_result.take();
    const size_t children_start = static_cast<size_t>(moov->header_size);
    if (old_moov.size() < children_start) return metadata_error("truncated moov atom");

    // Keep every direct moov child except existing udta (clear_existing).
    std::vector<uint8_t> new_children;
    size_t off = children_start;
    while (off + 8 <= old_moov.size()) {
        uint64_t size = read_be32(&old_moov[off]);
        size_t header = 8;
        if (size == 1) {
            if (off + 16 > old_moov.size()) return metadata_error("truncated moov child");
            size = read_be64(&old_moov[off + 8]);
            header = 16;
        } else if (size == 0) {
            size = old_moov.size() - off;
        }
        if (size < header || size > old_moov.size() - off) {
            return metadata_error("invalid moov child size");
        }
        const std::string type(reinterpret_cast<const char *>(&old_moov[off + 4]), 4);
        if (type != "udta") {
            new_children.insert(new_children.end(), old_moov.begin() + off,
                                old_moov.begin() + off + static_cast<size_t>(size));
        }
        off += static_cast<size_t>(size);
    }
    if (off != old_moov.size()) return metadata_error("trailing bytes in moov atom");

    Bytes new_udta = build_udta(tags);
    if (new_children.size() + new_udta.size() + 8 > 0xffffffffULL) {
        return metadata_error("MP4 moov atom is too large");
    }
    std::vector<uint8_t> new_moov;
    put_be32(new_moov, static_cast<uint32_t>(new_children.size() + new_udta.size() + 8));
    put_bytes(new_moov, "moov", 4);
    new_moov.insert(new_moov.end(), new_children.begin(), new_children.end());
    new_moov.insert(new_moov.end(), new_udta.begin(), new_udta.end());

    const int64_t delta = static_cast<int64_t>(new_moov.size()) -
                          static_cast<int64_t>(old_moov.size());
    if (delta != 0) {
        adjust_stco_region(new_moov, 8, new_moov.size(),
                           moov->offset + moov->size, delta);
    }

    const std::string tmp_path = path + ".qobuzapi.tmp";
    {
        std::ofstream out(fs::u8path(tmp_path), std::ios::binary | std::ios::trunc);
        if (!out) return metadata_error("cannot create " + tmp_path);
        // Copy every top-level atom before moov.
        for (size_t i = 0; i < moov_index; ++i) {
            auto copied = copy_range(in, out, atoms[i].offset, atoms[i].size);
            if (!copied.ok()) {
                std::error_code ignore;
                fs::remove(fs::u8path(tmp_path), ignore);
                return copied.error();
            }
        }
        out.write(reinterpret_cast<const char *>(new_moov.data()),
                  static_cast<std::streamsize>(new_moov.size()));
        if (!out) {
            std::error_code ignore;
            fs::remove(fs::u8path(tmp_path), ignore);
            return io_error("failed writing MP4 moov");
        }
        // Copy every top-level atom after moov.
        for (size_t i = moov_index + 1; i < atoms.size(); ++i) {
            auto copied = copy_range(in, out, atoms[i].offset, atoms[i].size);
            if (!copied.ok()) {
                std::error_code ignore;
                fs::remove(fs::u8path(tmp_path), ignore);
                return copied.error();
            }
        }
        out.flush();
        if (!out) {
            std::error_code ignore;
            fs::remove(fs::u8path(tmp_path), ignore);
            return io_error("failed flushing MP4 output");
        }
    }
    in.close();

    std::error_code ec;
    const auto status = fs::status(fs::u8path(path), ec);
    if (!ec) fs::permissions(fs::u8path(tmp_path), status.permissions(), ec);
    ec.clear();
    fs::rename(fs::u8path(tmp_path), fs::u8path(path), ec);
    if (ec) {
        std::error_code ignore;
        fs::remove(fs::u8path(tmp_path), ignore);
        return io_error("cannot replace MP4 " + path + ": " + ec.message());
    }
    return {};
}

} // namespace kb
