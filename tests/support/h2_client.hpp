#pragma once

#include "runtime_fixture.hpp"

#include <nghttp2/nghttp2.h>

namespace mtdd::test {

class H2Client {
public:
    using Headers = std::vector<std::pair<std::string, std::string>>;
    struct Stream {
        std::map<std::string, std::string> headers;
        Bytes incoming;
        Bytes outgoing;
        bool upload_done{false};
        bool response_done{false};
        int status{0};
    };

    // Drops the TCP side: the server sees EOF.
    void close() { fd_.reset(); }

    explicit H2Client(io::UniqueFd fd) : fd_(std::move(fd)) {
        nghttp2_session_callbacks* raw = nullptr;
        if (nghttp2_session_callbacks_new(&raw) != 0) throw std::runtime_error("h2 callbacks");
        const std::unique_ptr<nghttp2_session_callbacks, decltype(&nghttp2_session_callbacks_del)>
            callbacks(raw, nghttp2_session_callbacks_del);
        nghttp2_session_callbacks_set_on_header_callback(callbacks.get(), receive_header);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks.get(), receive_body);
        nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks.get(), receive_frame);
        nghttp2_session* session = nullptr;
        if (nghttp2_session_client_new(&session, callbacks.get(), this) != 0)
            throw std::runtime_error("h2 test client");
        session_.reset(session);
        if (nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, nullptr, 0) != 0)
            throw std::runtime_error("h2 test settings");
    }

    std::int32_t request(Headers fields, bool upload) {
        std::vector<nghttp2_nv> headers;
        for (auto& [name, value] : fields) {
            headers.push_back({reinterpret_cast<std::uint8_t*>(name.data()),
                               reinterpret_cast<std::uint8_t*>(value.data()),
                               name.size(), value.size(), NGHTTP2_NV_FLAG_NONE});
        }
        nghttp2_data_provider provider{};
        provider.read_callback = upload_body;
        const auto id = nghttp2_submit_request(session_.get(), nullptr, headers.data(), headers.size(),
                                               upload ? &provider : nullptr, nullptr);
        if (id > 0) streams_.try_emplace(id);
        return id;
    }

    bool send(std::int32_t id, std::span<const std::uint8_t> body, bool end = false) {
        auto& stream = streams_.at(id);
        stream.outgoing.insert(stream.outgoing.end(), body.begin(), body.end());
        stream.upload_done = end;
        (void)nghttp2_session_resume_data(session_.get(), id);
        return flush();
    }

    bool flush() {
        while (true) {
            const std::uint8_t* data = nullptr;
            const auto sent = nghttp2_session_mem_send(session_.get(), &data);
            if (sent < 0) return false;
            if (sent == 0) return true;
            if (!send_all(fd_.get(), std::span(data, static_cast<std::size_t>(sent)))) return false;
        }
    }

    template <typename Predicate>
    bool until(Predicate predicate) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        if (!flush()) return false;
        while (!predicate()) {
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (ms <= 0 || !receive(static_cast<int>(ms)) || !flush()) return false;
        }
        return true;
    }

    bool receive(int timeout_ms) {
        pollfd event{fd_.get(), POLLIN, 0};
        if (::poll(&event, 1, timeout_ms) <= 0) return false;
        std::array<std::uint8_t, 32768> data;
        const auto count = ::recv(fd_.get(), data.data(), data.size(), 0);
        return count > 0 && nghttp2_session_mem_recv(session_.get(), data.data(),
                                                     static_cast<std::size_t>(count)) == count;
    }

    bool cancel(std::int32_t id) {
        return nghttp2_submit_rst_stream(session_.get(), NGHTTP2_FLAG_NONE, id, NGHTTP2_CANCEL) == 0 && flush();
    }
    bool connect_enabled() const {
        return nghttp2_session_get_remote_settings(session_.get(), NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL) == 1;
    }
    std::int32_t upload_credit(std::int32_t id) const {
        return nghttp2_session_get_stream_remote_window_size(session_.get(), id);
    }
    Stream& stream(std::int32_t id) { return streams_.at(id); }

private:
    static int receive_header(nghttp2_session*, const nghttp2_frame* frame, const std::uint8_t* name,
                              std::size_t name_size, const std::uint8_t* value, std::size_t value_size,
                              std::uint8_t, void* context) {
        auto& response = static_cast<H2Client*>(context)->stream(frame->hd.stream_id);
        const std::string key(reinterpret_cast<const char*>(name), name_size);
        const std::string text(reinterpret_cast<const char*>(value), value_size);
        if (key == ":status") response.status = std::stoi(text);
        else response.headers[key] = text;
        return 0;
    }
    static int receive_body(nghttp2_session*, std::uint8_t, std::int32_t id, const std::uint8_t* data,
                            std::size_t count, void* context) {
        auto& target = static_cast<H2Client*>(context)->stream(id).incoming;
        target.insert(target.end(), data, data + count);
        return 0;
    }
    static int receive_frame(nghttp2_session*, const nghttp2_frame* frame, void* context) {
        if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) &&
            (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0)
            static_cast<H2Client*>(context)->stream(frame->hd.stream_id).response_done = true;
        return 0;
    }
    static ssize_t upload_body(nghttp2_session*, std::int32_t id, std::uint8_t* output,
                               std::size_t capacity, std::uint32_t* flags, nghttp2_data_source*, void* context) {
        auto& stream = static_cast<H2Client*>(context)->stream(id);
        const auto count = std::min(capacity, stream.outgoing.size());
        if (count != 0) {
            std::copy_n(stream.outgoing.begin(), count, output);
            stream.outgoing.erase(stream.outgoing.begin(), stream.outgoing.begin() + static_cast<std::ptrdiff_t>(count));
        }
        if (stream.outgoing.empty() && stream.upload_done) *flags |= NGHTTP2_DATA_FLAG_EOF;
        else if (count == 0) return NGHTTP2_ERR_DEFERRED;
        return static_cast<ssize_t>(count);
    }

    io::UniqueFd fd_;
    std::map<std::int32_t, Stream> streams_;
    std::unique_ptr<nghttp2_session, decltype(&nghttp2_session_del)> session_{nullptr, nghttp2_session_del};
};

}  // namespace mtdd::test
