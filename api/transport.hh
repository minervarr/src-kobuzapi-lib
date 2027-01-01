#pragma once

// Adapter between the portable kbproto transport interface and the bounded
// libcurl client used by src_QobuzApi.

#include <memory>
#include <string>

#include "curl_http.hh"
#include "kbproto/http.hpp"

namespace kb {

class ArcTransport : public kbproto::Transport {
public:
    explicit ArcTransport(std::shared_ptr<CurlHttpClient> client);

    kbproto::HttpResponse execute(const kbproto::HttpRequest &request) override;

private:
    std::shared_ptr<CurlHttpClient> client_;
};

} // namespace kb
