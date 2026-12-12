export module httpant:client.nghttp2;

import httpant.dependencies.nghttp2;
import std;
import :endpoint.nghttp2;
import :serialize.nghttp2;
import :session.nghttp2;
import :parse.nghttp2;
import :trait;
import :message;
import :session.core;

export namespace http::v2 {

    template <template <class> class Queue = http::queues::local> struct pushed_exchange {
        request promised_request;
        response pushed_response;
        body_reader<Queue> body;
    };

    // ─── HTTP/2 client (RFC 9113) ─────────────────────────────────

    template <byte_stream S, template <class> class Queue = http::queues::local> class client {
    public:
        // RFC 7301 — the ALPN protocol identifier of HTTP/2 (RFC 9113 §3.1 — "h2").
        // The authority goes in :authority, not in a Host field.
        static constexpr std::string_view alpn = "h2";
        static constexpr bool uses_host_field = false;

        explicit client(S& transport, configuration configuration = {})
            : transport_(transport), configuration_(configuration), runtime_(transport_, session_, ctx_) {
            session_ = detail::create_session(detail::endpoint_role::client, ctx_, configuration_);
        }

        client(const client&) = delete;
        client& operator=(const client&) = delete;
        client(client&&) = delete;
        auto operator=(client&&) -> client& = delete;

    public:
        auto start() -> http::detail::operation<void> {
            co_await runtime_.start();
            co_await runtime_.handshake();
        }

        // Send the request head, stream the body, and return the response head plus
        // a lazy body reader once the response headers have arrived.
        template <body_stream Body>
        auto request(http::request head, Body& body) -> http::detail::operation<http::received<http::response, body_reader<Queue>>> {
            // RFC 9113 §6.8 — "Receivers of a GOAWAY frame MUST NOT open additional streams on the
            // connection, although a new connection can be established for new streams."
            if (ctx_.core.goaway_received)
                throw detail::make_goaway_rejection(std::nullopt);

            // RFC 9113 §8.3.1 / §8.5 — request pseudo-fields and CONNECT omission
            // rules are shared HTTP semantics with HTTP/3; the message partition
            // validates and orders the backend descriptors over this request.
            auto fields = http::detail::make_request_field_block(head, detail::make_nv);
            if (!fields)
                throw usage_error(std::string{"http/2: "} + std::string{http::detail::request_field_error_name(fields.error())});

            auto sd = std::make_shared<detail::stream_data<Queue>>();

            auto binding = detail::bind_outbound_body(body);
            binding.state->length = http::detail::measure_body(head.fields, body, head.method == method::TRACE);
            if (head.method == method::TRACE && !(co_await binding.bridge->refill()))
                throw usage_error("trace cannot carry content");

            if (head.method != method::CONNECT) {
                auto scheme = request_scheme(head);
                auto authority = request_authority(head);
                // RFC 9110 §4.3 — a client sends requests for a single origin on one connection
                // (CONNECT tunneling aside). Record the origin of the first request so pushed
                // requests can be checked for authority (RFC 9113 §8.4). Once set, it is fixed;
                // a request for a different origin is the caller's responsibility to put on a new
                // connection.
                if (!ctx_.origin_scheme) {
                    ctx_.origin_scheme = std::string(*scheme);
                    ctx_.origin_authority = std::string(*authority);
                }
            }

            auto stream_id = detail::check_stream_id(
                nghttp2_submit_request2(session_.get(), nullptr, fields->data(), fields->size(), &binding.provider, nullptr), "submit_request");
            sd->core.id = stream_id;
            ctx_.core.streams[stream_id] = sd;
            ctx_.core.outbound_bodies[stream_id] = binding.state;

            // Let nghttp2 emit the HEADERS and observe the initially empty provider.
            // Only a provider that returned NGHTTP2_ERR_DEFERRED can be resumed.
            co_await runtime_.flush();

            // Drive the request body through nghttp2's data provider: refill the
            // bridge, resume the stream, and flush until the body is exhausted.
            co_await detail::stream_outbound_body(runtime_, session_.get(), ctx_, stream_id, sd, *binding.state, *binding.bridge);

            // Wait for the response header section before returning. The connection
            // error is re-checked after each wake: the driver latched the failure
            // and aborted the streams, so the loop below surfaces it exactly once.
            while (!sd->core.headers_done) {
                // RFC 9113 §6.8 — "If the receiver of the GOAWAY has sent data on streams with a
                // higher stream identifier than what is indicated in the GOAWAY frame, those streams
                // are not or will not be processed." — a stream above the GOAWAY last-stream-id that
                // has not started its response is rejected; the typed rejection takes
                // precedence over the generic stream-abort the peer's GOAWAY also causes.
                if (ctx_.core.goaway_received && stream_id > ctx_.goaway_last_stream_id)
                    throw detail::make_goaway_rejection(static_cast<std::uint64_t>(stream_id));
                if (ctx_.core.connection_error)
                    std::rethrow_exception(ctx_.core.connection_error);
                if (sd->core.aborted)
                    detail::throw_stream_abort(*sd);

                co_await detail::response_headers(ctx_, sd);
            }

            auto head_out = http::response{
                .status = sd->core.status_code,
                .reason = {},
                .fields = std::move(sd->core.decoded.regular),
            };

            co_return http::received<http::response, body_reader<Queue>>{
                .head = std::move(head_out),
                .body = body_reader<Queue>{ctx_, sd, detail::credit_return{runtime_, stream_id}},
            };
        }

        auto close() -> http::detail::operation<void> { return runtime_.close(); }

    public:
        // RFC 9113 §6.7 — see detail::endpoint_runtime::ping.
        auto ping() -> http::detail::operation<void> { return runtime_.ping(); }

        // RFC 9113 §9.1 / §6.8 — send a GOAWAY with the clamped
        // last-stream-id before the connection closes (see
        // detail::endpoint_runtime::shutdown).
        auto shutdown() -> http::detail::operation<void> { return runtime_.shutdown(); }

        auto update_settings(std::span<const setting> settings) -> http::detail::operation<settings_ticket> { return runtime_.update_settings(settings); }

        [[nodiscard]] auto acknowledged(settings_ticket ticket) const noexcept -> bool { return runtime_.acknowledged(ticket); }

        auto expire_settings(settings_ticket ticket) -> http::detail::operation<void> { return runtime_.expire_settings(ticket); }

        [[nodiscard]] auto compression_state() const -> hpack_state { return runtime_.compression_state(configuration_.compression); }

        auto take_push() -> std::optional<pushed_exchange<Queue>> {
            if (ctx_.pushes.empty())
                return std::nullopt;
            auto stream = std::move(ctx_.pushes.front());
            ctx_.pushes.pop_front();
            --ctx_.pending_pushes;
            if (stream->core.aborted)
                detail::throw_stream_abort(*stream);
            auto id = stream->core.id;
            ctx_.last_processed_peer_stream_id = std::max(ctx_.last_processed_peer_stream_id, id);
            return pushed_exchange<Queue>{
                .promised_request = std::move(*stream->promise),
                .pushed_response = {.status = stream->core.status_code, .fields = std::move(stream->core.decoded.regular)},
                .body = body_reader<Queue>{ctx_, stream, detail::credit_return{runtime_, id}},
            };
        }

        auto receive_push() -> http::detail::operation<pushed_exchange<Queue>> {
            auto ready = [&] {
                return !ctx_.pushes.empty() || ctx_.core.connection_error || ((!ctx_.limits.enable_push || ctx_.core.goaway_received) && !ctx_.pending_pushes);
            };
            while (!ready())
                co_await http::detail::park_until{ctx_.push_waiter, ready};
            if (auto push = take_push())
                co_return std::move(*push);
            detail::rethrow_connection_error(ctx_);
            if (!ctx_.limits.enable_push)
                throw usage_error("http/2: push disabled");
            throw detail::make_goaway_rejection(std::nullopt);
        }

        [[nodiscard]] auto goaway_received() const -> bool { return ctx_.core.goaway_received; }
        // RFC 9113 §5.2 — see detail::endpoint_runtime.
        [[nodiscard]] auto remote_window_size() const -> std::int32_t { return runtime_.remote_window_size(); }
        [[nodiscard]] auto local_window_size() const -> std::int32_t { return runtime_.local_window_size(); }

    private:
        S& transport_;
        detail::session_handle session_{};
        detail::session_context<Queue> ctx_{};
        configuration configuration_{};
        detail::endpoint_runtime<S, Queue> runtime_;
    };

} // namespace http::v2
