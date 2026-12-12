export module httpant:client.llhttp;

import httpant.dependencies.llhttp;
import std;
import :trait;
import :message;
import :error;
import :validate.llhttp;
import :parse.llhttp;
import :serialize.llhttp;

export namespace http::v1 {

    // ─── HTTP/1.1 client (RFC 9112) ──────────────────────────────

    template <byte_stream S> class client {
    public:
        // HTTP/1.1 is the protocol of a connection when no ALPN was negotiated, so
        // it offers no identifier (RFC 7301). Its requests carry the authority in a
        // Host field, not in :authority.
        static constexpr std::string_view alpn = "";
        static constexpr bool uses_host_field = true;

        explicit client(S& transport) : transport_(transport) {}

        using response_body = body_reader<HTTP_RESPONSE, S>;

        // Send the head, stream the body, and return the response head plus a lazy
        // body reader. Pass an http::buffer_body (or any body_stream) for the body;
        // omit it for a request without content.
    public:
        template <body_stream Body> auto request(http::request head, Body& body) -> http::detail::operation<http::received<http::response, response_body>> {
            // RFC 9112 §9.6 — a client must not send further requests on a closed
            // connection, and a 101 switches the connection to another protocol.
            if (closed_ || parser_.connection_closed())
                throw usage_error("http/1.1: connection closed after previous response");
            if (parser_.connection_upgraded())
                throw usage_error("http/1.1: connection switched protocols (101 or CONNECT tunnel)");
            if (response_lifecycle_ && !response_lifecycle_->consumed)
                throw usage_error("http/1.1: previous response body not consumed");

            http::detail::operation_scope upload;
            std::stop_source reader;
            auto stop = co_await current_stop_token();
            std::stop_callback cancel{stop, [&upload, reader] {
                                          auto read_stop = reader;
                                          upload.request_stop();
                                          read_stop.request_stop();
                                      }};
            std::exception_ptr failure;
            std::exception_ptr write_failure;
            bool waiting = false;
            try {
                auto [mode, length] = co_await detail::write_request_head(transport_, head, body);
                closed_ = http::field_contains_token(head.fields, "connection", "close");
                auto send = [&] { upload.spawn(send_body(body, mode, length, reader, write_failure)); };
                if (mode != detail::framing::none) {
                    waiting = (mode == detail::framing::chunked || length != 0) && field_contains_token(head.fields, "expect", "100-continue");
                    if (!waiting)
                        send();
                }
                parser_.begin_message(head.method);
                while (!write_failure) {
                    co_await http::with_stop(reader.get_token(), parser_.read_headers(transport_));
                    auto status = parser_.state().status_code;
                    // RFC 9110 §15 — "All valid status codes are within the range
                    // of 100 to 599, inclusive." llhttp frames any three-digit
                    // status, so a value the typed status cannot hold is a
                    // malformed response.
                    if (parser_.state().status_overflow)
                        throw detail::protocol_violation("http/1.1: response status outside 100-599");
                    // RFC 9110 §9.3.2 — a HEAD response ends at the header section;
                    // RFC 9112 §6.3 item 2 — a successful CONNECT response — "A
                    // client MUST ignore any Content-Length or Transfer-Encoding
                    // header fields received in such a message"; RFC 9110 §15.2.2 —
                    // a 101 switches protocols. None of these frame a body, so
                    // their Transfer-Encoding is not decoded and not validated.
                    bool tunnel = head.method == method::CONNECT && is_successful(status);
                    bool bodyless = head.method == method::HEAD || tunnel || parser_.upgraded();
                    if (!is_informational(status) && !bodyless)
                        detail::validate_response_transfer_encoding(parser_.state().fields);
                    if (status == 101 && (parser_.state().http_major != 1 || parser_.state().http_minor != 1 || !parser_.upgraded() ||
                                          find_header(parser_.state().fields, "content-length") || find_header(parser_.state().fields, "transfer-encoding") ||
                                          !detail::valid_switch(detail::upgrade_protocols(head.fields), parser_.state().fields)))
                        throw detail::protocol_violation("http/1.1: invalid protocol switch");
                    if (parser_.upgraded() || !is_informational(status))
                        break;
                    if (status == 100 && std::exchange(waiting, false))
                        send();
                    // Skip the (empty) 1xx body to reach the next message.
                    std::array<std::byte, 1024> scratch;
                    while (co_await parser_.read_body(transport_, scratch, reader.get_token()) != 0) {
                    }
                    parser_.begin_message(head.method);
                }
            } catch (...) {
                failure = std::current_exception();
            }
            if (upload.running() || waiting) {
                closed_ = true;
                upload.request_stop();
            }
            co_await upload.join();
            if (write_failure || failure) {
                closed_ = true;
                if (write_failure)
                    std::rethrow_exception(write_failure);
                try {
                    std::rethrow_exception(failure);
                } catch (const protocol_error& error) {
                    if (error.info().condition == error_condition::malformed_message)
                        throw protocol_error{error.info(), close_connection{std::nullopt}, error.what()};
                    throw;
                }
            }

            auto head_out = http::response{
                .status = parser_.state().status_code,
                .reason = std::move(parser_.state().status_text),
                .fields = std::move(parser_.state().fields),
            };

            response_lifecycle_ = std::make_shared<typename response_body::lifecycle>();
            if (head.method == method::CONNECT && is_successful(head_out.status)) {
                // RFC 9112 §6.3 item 2 — "Any 2xx (Successful) response to a
                // CONNECT request implies that the connection will become a tunnel
                // immediately after the empty line that concludes the header
                // fields. A client MUST ignore any Content-Length or
                // Transfer-Encoding header fields received in such a message."
                // llhttp's upgrade flag is only set for Connection: Upgrade / 101 —
                // a plain 2xx CONNECT response is never flagged because a response
                // parser does not know the request method — so the tunnel is
                // latched here: the exchange ends at the header section, the
                // response framing fields are ignored, and the bytes retained
                // after the header section (take_pending) are tunnel data, never
                // a body or the next message.
                response_lifecycle_->consumed = true;
                parser_.mark_connect_tunnel();
            } else {
                response_lifecycle_->consumed = parser_.complete();
            }
            co_return http::received<http::response, response_body>{
                .head = std::move(head_out),
                .body = response_body{transport_, parser_, response_lifecycle_},
            };
        }

        // HTTP/1.1 runs nothing beside the application, so there is nothing to
        // start or to join.
        auto start() -> http::detail::operation<void> { co_return; }
        auto close() -> http::detail::operation<void> { co_return; }

    public:
        // RFC 9112 §9.6 — whether the connection is finished after the current
        // exchange (the peer sent "close", or the response body was close-delimited).
        [[nodiscard]] auto should_close() const noexcept -> bool { return closed_ || parser_.connection_closed(); }

        // RFC 9110 §15.2.2 / §9.3.6 — whether the last response switched the
        // connection to another protocol: a 101 (Switching Protocols), or a 2xx
        // response to a CONNECT request opening the tunnel. The connection now
        // runs the upgraded protocol and tunnel bytes are available via
        // take_pending().
        [[nodiscard]] auto upgraded() const noexcept -> bool { return parser_.connection_upgraded(); }

        [[nodiscard]] auto take_pending() -> std::vector<std::byte> { return parser_.take_pending(); }

    private:
        template <body_stream Body>
        auto send_body(Body& body, detail::framing mode, std::uint64_t length, std::stop_source& reader, std::exception_ptr& failure)
            -> http::detail::operation<void> {
            auto stop = co_await current_stop_token();
            try {
                co_await detail::stream_body(transport_, body, mode, length, false);
            } catch (...) {
                if (!stop.stop_requested()) {
                    failure = std::current_exception();
                    reader.request_stop();
                }
            }
        }

        S& transport_;
        detail::message_parser<HTTP_RESPONSE> parser_;
        std::shared_ptr<typename response_body::lifecycle> response_lifecycle_{};
        // A malformed response forces the connection closed (RFC 9112 §6.3); this
        // mirrors the server's `closed_` latch.
        bool closed_{false};
    };

} // namespace http::v1
