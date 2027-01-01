#include "transport.hh"

#include <string>
#include <utility>
#include <vector>

#include "kbproto/error.hpp"

namespace kb {

ArcTransport::ArcTransport(std::shared_ptr<CurlHttpClient> client)
    : client_(std::move(client)) {}

kbproto::HttpResponse ArcTransport::execute(const kbproto::HttpRequest &request) {
    if (!client_) {
        throw kbproto::Error(kbproto::ErrorKind::Configuration,
                             "HTTP client is not configured");
    }
    std::vector<std::string> headers;
    headers.reserve(request.headers.size());
    for (const auto &[name, value] : request.headers) {
        headers.push_back(name + ": " + value);
    }
    auto result = client_->request(request.method, request.url, headers,
                                   request.body);
    if (!result.ok()) {
        const Error &error = result.error();
        throw kbproto::Error(kbproto::ErrorKind::Transport,
                             error.message, error.api_code);
    }
    kbproto::HttpResponse response;
    response.status = static_cast<int>(result.value().status);
    response.body = result.value().body;
    return response;
}

} // namespace kb
