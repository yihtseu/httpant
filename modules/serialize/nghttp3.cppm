export module httpant:serialize.nghttp3;

import httpant.dependencies.nghttp3;
import std;
import :trait;
import :message;
import :session.nghttp3;

export namespace http::v3 {

    namespace detail {

        // Request/response objects own these strings through submit; the library
        // copies names and values because neither NO_COPY flag is set.
        inline auto make_nv(std::string_view name, std::string_view value) -> nghttp3_nv {
            return {
                .name = reinterpret_cast<const std::uint8_t*>(name.data()),
                .value = reinterpret_cast<const std::uint8_t*>(value.data()),
                .namelen = name.size(),
                .valuelen = value.size(),
                .flags = static_cast<std::uint8_t>(http::detail::is_sensitive_field_name(name) ? NGHTTP3_NV_FLAG_NEVER_INDEX : NGHTTP3_NV_FLAG_NONE),
            };
        }

        // RFC 9114 §4.2.2 — "The size of a field list is calculated based on the
        // uncompressed size of fields, including the length of the name and value in
        // bytes plus an overhead of 32 bytes for each field."
        inline auto field_section_size(std::span<const nghttp3_nv> fields) -> std::uint64_t {
            std::uint64_t size = 0;
            for (const auto& field : fields)
                size += static_cast<std::uint64_t>(field.namelen) + field.valuelen + field_entry_overhead;
            return size;
        }

        // RFC 9114 §4.2.2 — "An implementation that has received this parameter
        // SHOULD NOT send an HTTP message header that exceeds the indicated size, as
        // the peer will likely refuse to process it." (RFC 9114 §7.2.4.2 — "An HTTP
        // implementation MUST NOT send frames or requests that would be invalid based
        // on its current understanding of the peer's settings.") The peer's
        // SETTINGS_MAX_FIELD_SECTION_SIZE defaults to unlimited until a SETTINGS
        // frame arrives, so before that point every outbound field section passes.
        template <template <class> class Queue> inline void check_outbound_field_section(const conn_context<Queue>& ctx, std::span<const nghttp3_nv> fields) {
            if (field_section_size(fields) > ctx.peer_max_field_section_size)
                throw usage_error("http/3: field section exceeds peer SETTINGS_MAX_FIELD_SECTION_SIZE");
        }

        template <body_stream Body, template <class> class Queue>
        inline auto fill_outbound_body(Body& body, outbound_body_state<Queue>& state) -> http::detail::operation<void> {
            std::vector<std::byte> data(body_buffer_limit);
            auto stop = co_await current_stop_token();
            std::stop_callback cancel{stop, [&] { state.source.request_stop(); }};
            std::size_t size;
            try {
                size = co_await body.async_read(std::span{data}, state.source.get_token());
            } catch (...) {
                if (!state.terminated || stop.stop_requested())
                    throw;
                co_return;
            }
            if (state.terminated)
                co_return;
            if (size > data.size())
                throw usage_error("http/3: body source returned an invalid byte count");
            if (!state.length.accept(size))
                throw usage_error("body length does not match content-length or method");
            if (size == data.size())
                state.data = std::move(data);
            else
                state.data.assign(data.begin(), data.begin() + size);
            state.eof = size == 0;
        }

        template <body_stream Body, stream_factory S, template <class> class Queue>
        inline auto pump_outbound_body(Body& body, outbound_body_state<Queue>& state, std::int64_t stream_id, nghttp3_conn* connection,
                                       endpoint_runtime<S, Queue>& runtime) -> http::detail::operation<void> {
            for (;;) {
                co_await runtime.flush(stream_id);
                if (state.terminated || state.eof)
                    co_return;
                if (!state.data.empty())
                    throw usage_error("http/3: body provider made no progress");
                co_await fill_outbound_body(body, state);
                if (state.terminated)
                    co_return;
                check(nghttp3_conn_resume_stream(connection, stream_id), "resume_stream");
            }
        }

        template <template <class> class Queue>
        inline auto read_outbound_body(nghttp3_conn*, std::int64_t id, nghttp3_vec* vec, std::size_t veccnt, std::uint32_t* flags, void* user_data,
                                       void* stream_user_data) noexcept -> nghttp3_ssize {
            auto& ctx = *static_cast<conn_context<Queue>*>(user_data);
            try {
                auto* state = static_cast<outbound_body_state<Queue>*>(stream_user_data);
                if (state == nullptr)
                    throw std::logic_error("http/3: missing outbound body stream state");
                if (veccnt == 0)
                    throw std::logic_error("http/3: outbound body read called with no vector capacity");
                // RFC 9114 §4.1 — "After sending a request, a client MUST close the stream for sending. After sending a final response, the server MUST close
                // the stream for sending."
                if (state->eof && state->data.empty()) {
                    *flags |= NGHTTP3_DATA_FLAG_EOF;
                    return 0;
                }
                if (state->data.empty())
                    return NGHTTP3_ERR_WOULDBLOCK;
                auto& data = ctx.inputs[id].retained.emplace_back(std::exchange(state->data, {}));
                vec[0].base = reinterpret_cast<std::uint8_t*>(data.data());
                vec[0].len = data.size();
                return 1;
            } catch (...) {
                ctx.core.pending_callback_failure = std::current_exception();
                return NGHTTP3_ERR_CALLBACK_FAILURE;
            }
        }

    } // namespace detail

} // namespace http::v3
