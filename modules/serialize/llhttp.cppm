export module httpant:serialize.llhttp;

import std;
import :trait;
import :message;
import :validate.llhttp;

export namespace http::v1 {

    namespace detail {

        // RFC 9110 §5.5 — "Field values containing CR, LF, or NUL characters are
        // invalid and dangerous, due to the varying ways that implementations might
        // parse and interpret those characters." On the send side there is no
        // recipient to perform the SP replacement the RFC offers, so CR/LF/NUL in any
        // outbound field name or value — the header-injection surface of RFC 9112
        // §11.1 — is rejected before it reaches the wire. The request-target and
        // reason-phrase are emitted verbatim on the start/status line and are checked
        // the same way.
        [[nodiscard]] inline auto has_crlf_nul(std::string_view s) -> bool {
            return s.find('\r') != std::string_view::npos || s.find('\n') != std::string_view::npos || s.find('\0') != std::string_view::npos;
        }

        inline void append_text(std::vector<std::byte>& out, std::string_view text) {
            auto bytes = std::as_bytes(std::span{text});
            out.insert(out.end(), bytes.begin(), bytes.end());
        }

        inline void validate_outbound_fields(const headers& fields) {
            for (const auto& h : fields) {
                if (has_crlf_nul(h.name) || has_crlf_nul(h.value))
                    throw usage_error("http/1.1: CR/LF/NUL in outbound field name or value");
                if (!http::detail::is_token(h.name))
                    throw usage_error("http/1.1: invalid outbound field name");
            }
        }

        [[nodiscard]] inline auto content_length_of(const headers& fields) -> std::uint64_t;
    } // namespace detail

    // ─── Head serialization (RFC 9112 §3, §4) ─────────────────────

    inline auto serialize_head(const request& req) -> std::vector<std::byte> {
        // RFC 9112 §3.2 — "A client MUST send a Host header field in all HTTP/1.1
        // request messages." An outbound request without exactly one Host field
        // line is refused (the value may be empty when the target URI has no
        // authority component — RFC 9112 §3.2 — "If the authority component is
        // missing or undefined for the target URI, then a client MUST send a Host
        // header field with an empty field value").
        if (count_headers(req.fields, "host") != 1)
            throw usage_error("http/1.1: request must carry exactly one Host header field");
        // RFC 9112 §3.2 — "No whitespace is allowed in the request-target."
        // request-target = origin-form / absolute-form / authority-form /
        // asterisk-form (RFC 9110 §7.1); none of the forms admits SP/HTAB (uri-
        // host, IP-literal, absolute-path, "*" — RFC 3986 §3.2.2 / RFC 9110
        // §4.1), so SP/HTAB are rejected alongside the CR/LF/NUL that would
        // inject or split header lines.
        if (req.target.find(' ') != std::string_view::npos || req.target.find('\t') != std::string_view::npos)
            throw usage_error("http/1.1: whitespace in outbound request target");
        if (detail::has_crlf_nul(req.target))
            throw usage_error("http/1.1: CR/LF/NUL in outbound request target");
        // RFC 9112 §3.2.4 — "asterisk-form = "*""; "The 'asterisk-form' of
        // request-target is only used for a server-wide OPTIONS request". RFC 9110
        // §7.1 — "These forms MUST NOT be used with other methods" — an outbound
        // asterisk-form target is only legal for OPTIONS.
        if (req.target == "*" && req.method != method::OPTIONS)
            throw usage_error("http/1.1: asterisk-form request-target requires OPTIONS");
        // RFC 7639 §2 — "Clients include the ALPN header field in an HTTP CONNECT
        // request to indicate the application-layer protocol that a client intends
        // to use within the tunnel." ALPN has no meaning on any other request;
        // emitting it would misdescribe the message, so it is refused — mirroring
        // the server-side rejection of the same condition (validate_request).
        if (req.method != method::CONNECT && find_header(req.fields, "alpn"))
            throw usage_error("http/1.1: ALPN header in non-CONNECT request");
        detail::validate_outbound_fields(req.fields);
        detail::validate_transfer_encoding(req.fields);
        if (find_header(req.fields, "content-length"))
            static_cast<void>(detail::content_length_of(req.fields));

        // RFC 9112 §3 — request-line = method SP request-target SP HTTP-version.
        // Built once, at its final size.
        constexpr std::string_view version_and_crlf = " HTTP/1.1\r\n";
        auto method_token = req.method.token();
        std::size_t size = method_token.size() + 1 + req.target.size() + version_and_crlf.size() + 2;
        for (auto& h : req.fields)
            size += h.name.size() + 2 + h.value.size() + 2;

        std::vector<std::byte> raw;
        raw.reserve(size);
        detail::append_text(raw, method_token);
        detail::append_text(raw, " ");
        detail::append_text(raw, req.target);
        detail::append_text(raw, version_and_crlf);
        for (auto& h : req.fields) {
            detail::append_text(raw, h.name);
            detail::append_text(raw, ": ");
            detail::append_text(raw, h.value);
            detail::append_text(raw, "\r\n");
        }
        detail::append_text(raw, "\r\n");
        return raw;
    }

    inline auto serialize_head(const response& res, method request_method = method::GET) -> std::vector<std::byte> {
        bool tunnel = request_method == method::CONNECT && is_successful(res.status);
        bool length = find_header(res.fields, "content-length").has_value();
        bool transfer = find_header(res.fields, "transfer-encoding").has_value();
        if ((is_informational(res.status) || res.status == 204 || tunnel) && (length || transfer))
            throw usage_error("http/1.1: framing fields forbidden for this response");
        detail::validate_transfer_encoding(res.fields);
        bool reset = res.status == 205 && !tunnel && request_method != method::HEAD;
        if (length && detail::content_length_of(res.fields) != 0 && reset)
            throw usage_error("http/1.1: 205 requires zero content length");
        // RFC 9110 §15.1 — reason-phrase = 1*( HTAB / SP / VCHAR / obs-text ); a
        // CR/LF/NUL here would inject a new status line or header section.
        if (detail::has_crlf_nul(res.reason))
            throw usage_error("http/1.1: CR/LF/NUL in outbound reason phrase");
        detail::validate_outbound_fields(res.fields);

        // RFC 9112 §4 — status-line = HTTP-version SP status-code SP reason-phrase.
        auto reason = res.reason.empty() ? std::string_view{default_reason_phrase(res.status)} : std::string_view{res.reason};
        std::vector<std::byte> raw;
        std::size_t size = 9 + 3 + 1 + reason.size() + 2 + 2;
        for (auto& h : res.fields)
            size += h.name.size() + 2 + h.value.size() + 2;
        raw.reserve(size);
        detail::append_text(raw, "HTTP/1.1 ");
        std::array<char, 3> status;
        auto* status_end = std::to_chars(status.data(), status.data() + status.size(), res.status.code()).ptr;
        detail::append_text(raw, {status.data(), status_end});
        detail::append_text(raw, " ");
        detail::append_text(raw, reason);
        detail::append_text(raw, "\r\n");
        if (reset && !length && !transfer)
            detail::append_text(raw, "content-length: 0\r\n");
        for (auto& h : res.fields) {
            detail::append_text(raw, h.name);
            detail::append_text(raw, ": ");
            detail::append_text(raw, h.value);
            detail::append_text(raw, "\r\n");
        }
        detail::append_text(raw, "\r\n");
        return raw;
    }

    namespace detail {

        // How a streaming body is framed on the wire.
        enum class framing : std::uint8_t { none, content_length, chunked };
        // RFC 9112 §6.3 — the body length of a request is delimited by Content-Length
        // or chunked; TRACE never has a body (RFC 9110 §9.3.8).
        [[nodiscard]] inline auto request_framing(const request& req) -> framing {
            validate_transfer_encoding(req.fields);
            if (req.method == method::TRACE) {
                // RFC 9110 §9.3.8 — "A client MUST NOT send content in a TRACE request."
                // A TRACE that *declares* content (a Transfer-Encoding or a
                // Content-Length greater than zero) is refused before the head goes out:
                // the framing would otherwise be none, the body would be dropped, and a
                // peer reading the declared Content-Length would wait for bytes that
                // never arrive — a framing mismatch on the connection (RFC 9112 §6.3).
                // A Content-Length of 0 declares no content and is acceptable.
                if (find_header(req.fields, "transfer-encoding"))
                    throw usage_error("http/1.1: TRACE request must not declare Transfer-Encoding");
                if (find_header(req.fields, "content-length") && content_length_of(req.fields) > 0)
                    throw usage_error("http/1.1: TRACE request must not declare content");
                return framing::none;
            }
            if (find_header(req.fields, "transfer-encoding"))
                return framing::chunked;
            if (find_header(req.fields, "content-length"))
                return framing::content_length;
            return framing::none;
        }

        [[nodiscard]] inline auto response_framing(const response& res) -> framing {
            if (find_header(res.fields, "transfer-encoding"))
                return framing::chunked;
            if (find_header(res.fields, "content-length"))
                return framing::content_length;
            return framing::none;
        }

        // Append one body chunk to `out`, framed per `f`. For content_length framing
        // the chunk must not exceed the declared remaining length; for chunked framing
        // it is emitted as a single chunk (RFC 9112 §7.1).
        inline void append_framed_chunk(std::vector<std::byte>& out, std::span<const std::byte> chunk, framing f, std::uint64_t& remaining) {
            if (f == framing::none)
                return;
            if (f == framing::content_length) {
                // RFC 9112 §6.3 — a body longer than Content-Length is a framing error.
                if (chunk.size() > remaining)
                    throw usage_error("http/1.1: body exceeds content-length");
                out.insert(out.end(), chunk.begin(), chunk.end());
                remaining -= chunk.size();
                return;
            }
            // RFC 9112 §7.1 — "chunk = chunk-size [ chunk-ext ] CRLF chunk-data CRLF".
            std::array<char, 2 * sizeof(std::size_t)> digits;
            auto* end = std::to_chars(digits.data(), digits.data() + digits.size(), chunk.size(), 16).ptr;
            std::string_view hex{digits.data(), end};
            out.reserve(out.size() + hex.size() + chunk.size() + 4);
            out.append_range(std::as_bytes(std::span{hex}));
            append_text(out, "\r\n");
            out.insert(out.end(), chunk.begin(), chunk.end());
            out.append_range(std::as_bytes(std::span{std::string_view{"\r\n"}}));
        }

        // Append the framing terminator. For chunked that is the last-chunk plus the
        // empty trailer line (RFC 9112 §7.1); for content_length a short body is a
        // framing error.
        inline void finish_framing(std::vector<std::byte>& out, framing f, std::uint64_t remaining) {
            if (f == framing::content_length && remaining != 0)
                throw usage_error("http/1.1: body shorter than content-length");
            if (f == framing::chunked) {
                // RFC 9112 §7.1 — "last-chunk = 1*("0") [ chunk-ext ] CRLF" then the
                // trailer section and the terminating empty line.
                constexpr std::string_view term = "0\r\n\r\n";
                out.append_range(std::as_bytes(std::span{term}));
            }
        }

        // Stream a body from `body` into `transport`, framing it per `f`. A framing of
        // none either emits nothing (a message whose status terminates at the header
        // section — RFC 9110 §15.2/§15.3.5/§15.3.6/§15.4.5 — or an empty body) or
        // streams the raw bytes of a close-delimited response (RFC 9112 §6.3 item 8 —
        // "Otherwise, this is a response message without a declared message body
        // length, so the message body length is determined by the number of octets
        // received prior to the server closing the connection"). The close-delimited
        // shape is only reachable for responses whose status allows a body and that
        // carry neither Content-Length nor Transfer-Encoding; write_request refuses
        // the request-side equivalent before the head is emitted.
        template <byte_stream S, body_stream Body>
        inline auto stream_body(S& transport, Body& body, framing f, std::uint64_t content_length, bool close_delimited) -> http::detail::operation<void> {
            auto& stop = co_await current_stop_token();
            if (f == framing::none && !close_delimited) {
                // Consume the body so the caller's body lifecycle completes; no bytes
                // are emitted (the status terminates the message at the header
                // section).
                std::array<std::byte, 512> scratch;
                while (co_await body.async_read(scratch, stop) != 0) {
                }
                co_return;
            }
            std::array<std::byte, io_buffer_size> buf;
            std::uint64_t remaining = content_length;
            std::vector<std::byte> framed;
            for (;;) {
                auto n = co_await body.async_read(buf, stop);
                if (n == 0)
                    break;
                if (f == framing::none) {
                    // RFC 9112 §6.3 item 8 — close-delimited response body: the raw
                    // bytes follow the header section until the connection closes.
                    co_await http::detail::write_all(transport, std::span<const std::byte>{buf.data(), n});
                    continue;
                }
                if (f == framing::content_length) {
                    if (n > remaining)
                        throw usage_error("http/1.1: body exceeds content-length");
                    remaining -= n;
                    co_await http::detail::write_all(transport, std::span<const std::byte>{buf.data(), n});
                    continue;
                }
                framed.clear();
                append_framed_chunk(framed, std::span<const std::byte>{buf.data(), n}, f, remaining);
                co_await http::detail::write_all(transport, std::span<const std::byte>{framed});
            }
            framed.clear();
            finish_framing(framed, f, remaining);
            if (!framed.empty())
                co_await http::detail::write_all(transport, std::span<const std::byte>{framed});
        }

        // Drain a body_stream into an in-memory buffer (used by the buffered
        // serialize() helpers; the streaming write path streams instead).
        template <body_stream Body> inline auto drain_body(Body& body) -> http::detail::operation<std::vector<std::byte>> {
            auto& stop = co_await current_stop_token();
            std::vector<std::byte> out;
            std::array<std::byte, io_buffer_size> buf;
            for (;;) {
                auto n = co_await body.async_read(buf, stop);
                if (n == 0)
                    break;
                out.insert(out.end(), buf.data(), buf.data() + n);
            }
            co_return out;
        }

        // RFC 9112 §6.3 — parse the Content-Length header (already known present by the
        // caller) as a decimal octet count: RFC 9110 §8.6 — "Content-Length = 1*DIGIT";
        // trailing junk or an unrepresentable value is a framing error, not a prefix
        // parse.
        [[nodiscard]] inline auto content_length_of(const headers& fields) -> std::uint64_t {
            auto values = find_all_headers(fields, "content-length");
            if (values.empty())
                throw usage_error("http/1.1: missing content-length");

            std::uint64_t parsed = 0;
            bool first = true;
            for (auto raw : values) {
                auto v = trim_ows(raw);
                std::uint64_t value = 0;
                auto [ptr, ec] = std::from_chars(v.data(), v.data() + v.size(), value);
                if (ec != std::errc{} || ptr != v.data() + v.size())
                    throw usage_error("http/1.1: invalid content-length");
                if (first) {
                    parsed = value;
                    first = false;
                } else if (value != parsed) {
                    // RFC 9110 §8.6 — conflicting Content-Length field values make
                    // the framing ambiguous; refuse instead of emitting a message
                    // whose body length differs by field line.
                    throw usage_error("http/1.1: conflicting content-length field values");
                }
            }
            return parsed;
        }

        // Assemble a fully buffered message: head bytes followed by the framed body.
        template <byte_stream S, body_stream Body> inline auto write_request(S& transport, const request& head, Body& body) -> http::detail::operation<void> {
            auto f = request_framing(head);
            if (f == framing::none) {
                // RFC 9112 §6.3 item 7 — for a request without Content-Length or
                // Transfer-Encoding "the message body length is zero (no message body
                // is present)", and — RFC 9112 §6.3 — "A user agent that sends a
                // request that contains a message body MUST send either a valid
                // Content-Length header field or use the chunked transfer coding"
                // (RFC 9110 §9.3.8 — "A client MUST NOT send content in a TRACE
                // request"). Unlike the buffered serialize() path, which infers a
                // Content-Length for the drained body, the streaming path cannot
                // retroactively add the header after the head is written, so a
                // non-empty body is refused before anything goes out — it would
                // otherwise be silently dropped from the wire.
                std::array<std::byte, 1> probe; // one byte shows whether a body exists
                if (co_await body.async_read(probe, co_await current_stop_token()) != 0)
                    throw usage_error("http/1.1: request body present without Content-Length or Transfer-Encoding");
            }

            auto data = serialize_head(head);
            auto content_length = (f == framing::content_length) ? content_length_of(head.fields) : 0;
            co_await http::detail::write_all(transport, std::span<const std::byte>{data});
            co_await stream_body(transport, body, f, content_length, false);
        }

        template <byte_stream S, body_stream Body> inline auto write_response(S& transport, const response& head, Body& body) -> http::detail::operation<void> {
            auto data = serialize_head(head);
            auto f = response_framing(head);
            auto content_length = (f == framing::content_length) ? content_length_of(head.fields) : 0;
            co_await http::detail::write_all(transport, std::span<const std::byte>{data});
            bool close_delimited = f == framing::none;
            co_await stream_body(transport, body, f, content_length, close_delimited);
        }

        inline auto empty_response(const response& head, method request_method) -> std::vector<std::byte> {
            auto data = serialize_head(head, request_method);
            if (head.status == 205 && request_method != method::HEAD && find_header(head.fields, "transfer-encoding"))
                finish_framing(data, framing::chunked, 0);
            return data;
        }

        template <byte_stream S> inline auto write_response_head(S& transport, const response& head, method request_method) -> http::detail::operation<void> {
            auto data = empty_response(head, request_method);
            co_await http::detail::write_all(transport, std::span<const std::byte>{data.data(), data.size()});
        }

        // Append a fully drained body to the head, honoring the message framing. The
        // body length is validated against Content-Length (RFC 9112 §6.3) or framed as
        // chunks (RFC 9112 §7.1); a framing of none emits no body bytes.
        [[nodiscard]] inline auto append_body(std::vector<std::byte> head, framing f, std::uint64_t content_length, const std::vector<std::byte>& body)
            -> std::vector<std::byte> {
            auto out = std::move(head);
            if (f == framing::content_length) {
                // RFC 9112 §6.3 — a body whose length differs from Content-Length is a
                // framing error on a persistent connection.
                if (body.size() != content_length)
                    throw usage_error("http/1.1: body length does not match content-length");
                out.insert(out.end(), body.begin(), body.end());
            } else if (f == framing::chunked) {
                std::uint64_t unused = 0;
                if (!body.empty())
                    append_framed_chunk(out, std::span<const std::byte>{body.data(), body.size()}, f, unused);
                finish_framing(out, f, 0);
            }
            return out;
        }

        // Serialize a complete message into an in-memory buffer. Unlike the streaming
        // write path, the buffered form can infer a Content-Length for a non-empty body
        // (RFC 9110 §8.6) when the caller supplied neither Content-Length nor
        // Transfer-Encoding.
        template <body_stream Body> inline auto serialize_request(const request& head, Body& body) -> http::detail::operation<std::vector<std::byte>> {
            auto body_buf = co_await drain_body(body);
            auto f = request_framing(head);
            http::request effective = head;
            // RFC 9110 §9.3.8 — TRACE never has content, so no Content-Length is
            // inferred for it.
            if (f == framing::none && head.method != method::TRACE && !body_buf.empty()) {
                effective.fields.push_back({"content-length", std::to_string(body_buf.size())});
                f = framing::content_length;
            }
            auto content_length = (f == framing::content_length) ? content_length_of(effective.fields) : 0;
            co_return append_body(serialize_head(effective), f, content_length, body_buf);
        }

        template <body_stream Body> inline auto serialize_response(const response& head, Body& body) -> http::detail::operation<std::vector<std::byte>> {
            if (!status_allows_body(head.status))
                co_return empty_response(head, method::GET);
            auto body_buf = co_await drain_body(body);
            auto f = response_framing(head);
            http::response effective = head;
            if (f == framing::none && !body_buf.empty()) {
                effective.fields.push_back({"content-length", std::to_string(body_buf.size())});
                f = framing::content_length;
            }
            auto content_length = (f == framing::content_length) ? content_length_of(effective.fields) : 0;
            co_return append_body(serialize_head(effective), f, content_length, body_buf);
        }

    } // namespace detail

    // Serialize a complete message: the head plus a streamed body framed per the
    // message's Content-Length / Transfer-Encoding (RFC 9112 §6.3, §7.1). Returns a
    // task producing the fully buffered wire bytes.
    template <body_stream Body> inline auto serialize(const request& req, Body& body) -> http::detail::operation<std::vector<std::byte>> {
        return detail::serialize_request(req, body);
    }

    template <body_stream Body> inline auto serialize(const response& res, Body& body) -> http::detail::operation<std::vector<std::byte>> {
        return detail::serialize_response(res, body);
    }

    // Convenience overload for a message without a body.
    inline auto serialize(const request& req) -> http::detail::operation<std::vector<std::byte>> {
        http::buffer_body empty;
        co_return co_await detail::serialize_request(req, empty);
    }

    inline auto serialize(const response& res) -> http::detail::operation<std::vector<std::byte>> {
        http::buffer_body empty;
        co_return co_await detail::serialize_response(res, empty);
    }

} // namespace http::v1
