#include "models.hh"

namespace kb {

std::string FullMediaFile::segment_url(int segment_index) const {
    static const std::string placeholder = "$SEGMENT$";
    std::string out;
    out.reserve(url_template.size() + 8);
    std::size_t pos = 0;
    while (true) {
        const std::size_t found = url_template.find(placeholder, pos);
        if (found == std::string::npos) {
            out.append(url_template, pos, std::string::npos);
            break;
        }
        out.append(url_template, pos, found - pos);
        out += std::to_string(segment_index);
        pos = found + placeholder.size();
    }
    return out;
}

} // namespace kb
