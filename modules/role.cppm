export module httpant:role;

import std;
import :trait;
import :message;

// Version-free server-role machinery shared by the HTTP/1.1 (llhttp), HTTP/2
// (nghttp2), and HTTP/3 (nghttp3) engines: the exchange-token ownership guard,
// the incoming-request aggregate, and the response body-suppression predicate.
// Each engine server aliases the token and the aggregate as its public nested
// `exchange_token` / `incoming_request` names and keeps engine-specific
// payloads in the token handle; the predicate is the single implementation of
// a suppression rule all three respond paths share.
export namespace http {

    // Whether a response to |method| with |status| may carry content on the wire.
    // The three version-free suppression rules:
    // RFC 9110 §9.3.2 — "The HEAD method is identical to GET except that the
    // server MUST NOT send content in the response."
    // RFC 9110 §9.3.6 — a successful CONNECT response must not carry content (the
    // connection becomes a tunnel, RFC 9112 §9.6).
    [[nodiscard]] constexpr auto response_has_body(method m, status s) -> bool {
        return m != method::HEAD && !(m == method::CONNECT && is_successful(s)) && status_allows_body(s);
    }

    namespace detail {

        inline void validate_inform(const response& head) {
            if (!is_informational(head.status) || head.status == 101)
                throw usage_error("inform requires an interim status other than 101");
            if (find_header(head.fields, "content-length") || find_header(head.fields, "transfer-encoding"))
                throw usage_error("interim response cannot declare framing");
        }

        inline void prepare_response(response& head, method m) {
            if (head.status.empty())
                throw usage_error("missing response status");
            if (!prepare_fields(head.fields, false))
                throw usage_error("invalid response field");
            if (auto length = find_header(head.fields, "content-length")) {
                if (head.status == 204 || is_informational(head.status) || (m == method::CONNECT && is_successful(head.status)))
                    throw usage_error("content-length forbidden for this response");
                if (head.status == 205 && length->find_first_not_of('0') != std::string_view::npos)
                    throw usage_error("205 requires zero content length");
            }
        }

        template <typename Make> auto response_fields(const response& head, std::array<char, 3>& status, Make make) {
            auto end = std::to_chars(status.data(), status.data() + status.size(), head.status.code()).ptr;
            std::vector<decltype(make(":status", std::string_view{}))> fields;
            fields.reserve(head.fields.size() + 1);
            fields.push_back(make(":status", {status.data(), end}));
            for (const auto& field : head.fields)
                fields.push_back(make(field.name, field.value));
            return fields;
        }

        // The engine's diagnostic prefix, declared by every server type that mints an
        // exchange token ("http/1.1: ", "http/2: ", "http/3: "). The protocol's text is
        // a property of the type, so the token reads it from the owner instead of
        // taking it as an argument that could carry another protocol's string.
        template <typename Owner>
        concept prefixed_owner = requires {
            { Owner::message_prefix } -> std::convertible_to<std::string_view>;
        };

        // ─── Server exchange-token shell ─────────────────────────────

        // The move-only ownership guard every server's public exchange_token is built
        // on: it binds an engine-specific handle payload (v1's per-exchange lifecycle
        // record, the v2/v3 stream_data) to the server instance that minted it, so a
        // token from one connection can never respond on another. The engines alias
        // this core as their nested public `exchange_token`; respond() routes the
        // null-handle and wrong-owner checks through the core's members and consumes
        // the handle (take_handle) so a second respond with the same token fails.
        template <typename Owner, typename Handle> class exchange_token {
        public:
            exchange_token(exchange_token&&) noexcept = default;
            auto operator=(exchange_token&&) noexcept -> exchange_token& = default;
            exchange_token(const exchange_token&) = delete;
            auto operator=(const exchange_token&) -> exchange_token& = delete;

            // Minted by the owning server, which passes itself. The handle moves out
            // of the token in respond(), so a consumed token is invalid.
            exchange_token(Owner& owner, Handle handle) : owner_(&owner), handle_(std::move(handle)) {}

            // A consumed token — its handle already moved out by respond() — must not
            // be reused.
            [[nodiscard]] auto valid() const noexcept -> bool { return handle_ != nullptr; }

            // The engine payload, readable without consuming the token (the v2 push
            // path reads the associated stream id).
            [[nodiscard]] auto handle() const noexcept -> const Handle& { return handle_; }

            // Move the payload out, consuming the token; check_owner must have passed
            // first.
            auto take_handle() -> Handle { return std::exchange(handle_, {}); }

            // The uniform wrong-owner rejection: a token minted by another server must
            // not respond on this connection, with the owning protocol's own wording.
            void check_owner(const Owner& expected) const
                requires prefixed_owner<Owner>
            {
                if (owner_ != &expected)
                    throw usage_error(std::string(Owner::message_prefix) + "exchange token does not belong to server");
            }

        private:
            Owner* owner_{};
            Handle handle_{};
        };

        // ─── Server incoming-request aggregate ───────────────────────

        // A completed request delivered by receive(): the request head, its lazy body
        // reader, and the exchange token that atomically correlates the response with
        // this request. Engines alias this as their public nested `incoming_request`.
        template <typename Body, typename Token> struct incoming_request {
            http::request head;
            Body body;
            Token token;
        };

    } // namespace detail

} // namespace http
