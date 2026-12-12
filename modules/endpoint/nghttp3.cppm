export module httpant:endpoint.nghttp3;

import httpant.dependencies.nghttp3;
import std;
import :trait;
import :error;
import :session.nghttp3;
import :parse.nghttp3;

export namespace http::v3 {

    namespace detail {

        enum class endpoint_role {
            client,
            server,
        };

        inline auto make_settings(const configuration& config) -> nghttp3_settings {
            nghttp3_settings settings;
            nghttp3_settings_default(&settings);
            settings.max_field_section_size = config.maximum_field_section_size;
            settings.qpack_max_dtable_capacity = config.compression.decoder_capacity;
            settings.qpack_encoder_max_dtable_capacity = config.compression.encoder_capacity;
            settings.qpack_blocked_streams = config.compression.blocked_streams;
            settings.qpack_indexing_strat = NGHTTP3_QPACK_INDEXING_STRAT_EAGER;
            return settings;
        }

        template <template <class> class Queue>
        inline auto create_connection(endpoint_role role, conn_context<Queue>& context, const configuration& config) -> connection_handle {
            if (config.maximum_pending_bytes == 0 || config.maximum_pending_writes == 0)
                throw usage_error("http/3: pending write limits must be positive");
            auto callbacks = make_callbacks<Queue>();
            auto settings = make_settings(config);
            nghttp3_conn* raw_connection = nullptr;
            auto result = role == endpoint_role::client ? nghttp3_conn_client_new(&raw_connection, &callbacks, &settings, nghttp3_mem_default(), &context)
                                                        : nghttp3_conn_server_new(&raw_connection, &callbacks, &settings, nghttp3_mem_default(), &context);
            if (result != 0) {
                connection_handle cleanup{raw_connection};
                throw make_error(role == endpoint_role::client ? "conn_client_new" : "conn_server_new", result);
            }
            context.is_client = role == endpoint_role::client;
            context.local_configuration = config;
            return connection_handle{raw_connection};
        }

        template <template <class> class Queue> [[nodiscard]] inline auto compression_state(const conn_context<Queue>& context) -> qpack_state {
            return qpack_state{
                .decoder_capacity = context.local_configuration.compression.decoder_capacity,
                .blocked_streams = context.local_configuration.compression.blocked_streams,
                .encoder_capacity = context.local_configuration.compression.encoder_capacity,
                .peer_decoder_capacity = context.peer_decoder_capacity,
                .peer_blocked_streams = context.peer_blocked_streams,
            };
        }

        template <template <class> class Queue> inline void close_finished_stream(conn_context<Queue>& ctx, nghttp3_conn* conn, std::int64_t id) {
            auto input = ctx.inputs.find(id);
            if ((id & 2) || input == ctx.inputs.end() || !input->second.closed || (!input->second.fin_acknowledged && !input->second.write_stopped) ||
                input->second.finished)
                return;
            if (auto exchange = ctx.core.streams.find(id); exchange != ctx.core.streams.end() && !exchange->second->core.complete)
                return; // QPACK can still be decoding a field section received at FIN.
            input->second.finished = true;
            check(nghttp3_conn_close_stream(conn, id, NGHTTP3_H3_NO_ERROR), "close_stream");
        }

        template <stream_factory S, template <class> class Queue> class endpoint_runtime {
        public:
            using stream_pointer = std::shared_ptr<typename S::stream_type>;
            using stream_map = std::unordered_map<std::int64_t, stream_pointer>;

            endpoint_runtime(S& transport, nghttp3_conn* connection, conn_context<Queue>& context, stream_map& streams)
                : transport_(transport), connection_(connection), context_(context), streams_(streams) {}

            endpoint_runtime(const endpoint_runtime&) = delete;
            auto operator=(const endpoint_runtime&) -> endpoint_runtime& = delete;

            auto start() -> http::detail::operation<void> {
                if (context_.core.connection_error)
                    std::rethrow_exception(context_.core.connection_error);
                if (started_)
                    co_return;
                started_ = true;

                try {
                    auto& stop = co_await current_stop_token();
                    auto control = co_await transport_.async_open_unidirectional(stop);
                    auto encoder = co_await transport_.async_open_unidirectional(stop);
                    auto decoder = co_await transport_.async_open_unidirectional(stop);
                    auto control_id = to_stream_id(control.identifier());
                    auto encoder_id = to_stream_id(encoder.identifier());
                    auto decoder_id = to_stream_id(decoder.identifier());
                    streams_[control_id] = std::make_shared<typename S::stream_type>(std::move(control));
                    streams_[encoder_id] = std::make_shared<typename S::stream_type>(std::move(encoder));
                    streams_[decoder_id] = std::make_shared<typename S::stream_type>(std::move(decoder));
                    bound_streams_ = {control_id, encoder_id, decoder_id};

                    check(nghttp3_conn_bind_control_stream(connection_, control_id), "bind_control");
                    check(nghttp3_conn_bind_qpack_streams(connection_, encoder_id, decoder_id), "bind_qpack");
                    context_.local_control_stream_id = control_id;
                    co_await flush();
                    scope_.spawn(accept_loop());
                } catch (...) {
                    // No driver can repair a failed initialization. Keep this endpoint
                    // terminal and wake existing waiters; a new connection needs a
                    // new endpoint and transport, instead of rebinding partial state.
                    fail_connection(context_, std::current_exception());
                    throw;
                }
            }

            // Stops the accept loop and every stream reader and waits for them to
            // finish. Exchanges still parked on this connection are woken with
            // http::stopped.
            auto close() -> http::detail::operation<void> {
                scope_.request_stop();
                context_.wake_writers();
                co_await scope_.join();
                fail_connection(context_, std::make_exception_ptr(http::stopped{}));
            }

            auto flush(std::int64_t target = -1) -> http::detail::operation<void> {
                ++flushing_;
                try {
                    co_await flush_output(target, scope_.stop_token());
                    reap_closed_streams();
                } catch (...) {
                    finish_flush();
                    throw;
                }
                finish_flush();
            }

            auto shutdown() -> http::detail::operation<void> {
                check(nghttp3_conn_submit_shutdown_notice(connection_), "submit_shutdown_notice");
                check(nghttp3_conn_shutdown(connection_), "shutdown");
                co_await flush();
                // Closing the connection abandons unacknowledged stream data.
                auto drained = [this] { return flushing_ == 0 && unacknowledged_ == 0; };
                while (!drained())
                    co_await http::detail::park_until{acknowledged_, drained};
                if (context_.core.connection_error)
                    std::rethrow_exception(context_.core.connection_error);
                if (!context_.connection_close_started) {
                    context_.connection_close_started = true;
                    // RFC 9114 §8.1 — H3_NO_ERROR indicates a graceful connection
                    // close after the GOAWAY bytes have been accepted by the transport.
                    co_await transport_.async_close(application_error{NGHTTP3_H3_NO_ERROR});
                }
                co_await close();
            }

            void stop_upload(std::int64_t sid) {
                auto pos = context_.inputs.find(sid);
                if (pos == context_.inputs.end() || pos->second.write_stopped)
                    return;
                nghttp3_conn_shutdown_stream_write(connection_, sid);
                auto& input = pos->second;
                input.write_stopped = true;
                input.writes.clear();
                input.retained.clear();
                auto sender = input.writer;
                if (auto it = context_.core.outbound_bodies.find(sid); it != context_.core.outbound_bodies.end()) {
                    auto body = it->second;
                    terminate_outbound_body(*body);
                }
                sender.request_stop();
                context_.wake_writers();
                reap_closed_streams();
            }

            void read(stream_pointer stream, bool peer_initiated = true) {
                auto stream_id = to_stream_id(stream->identifier());
                streams_[stream_id] = stream;
                scope_.spawn(read_stream_guarded(std::move(stream), peer_initiated));
            }

        private:
            void finish_flush() noexcept {
                if (--flushing_ == 0 && unacknowledged_ == 0)
                    acknowledged_.resume();
            }

            template <typename Ready> auto wait_for_writer(Ready ready, std::stop_token stop) -> http::detail::operation<void> {
                auto waiter = std::make_shared<typename conn_context<Queue>::writer>();
                context_.writers.push_back(waiter);
                try {
                    co_await http::detail::park_until{*waiter, ready, stop};
                } catch (...) {
                    std::erase(context_.writers, waiter);
                    throw;
                }
            }

            auto flush_output(std::int64_t target, std::stop_token stop) -> http::detail::operation<void> {
                auto& caller = co_await current_stop_token();
                auto idle = [&] {
                    auto input = context_.inputs.find(target);
                    return input == context_.inputs.end() || !input->second.writing || context_.core.connection_error || stop.stop_requested();
                };
                std::int64_t sid = -1;
                int fin = 0;
                nghttp3_vec vec[8];
                for (;;) {
                    if (context_.core.connection_error)
                        std::rethrow_exception(context_.core.connection_error);
                    auto n = nghttp3_conn_writev_stream(connection_, &sid, &fin, vec, 8);
                    if (n < 0) {
                        rethrow_callback_failure(context_);
                        // RFC 9114 §8 — the negative code means the connection must be
                        // closed; infer the H3 application error code (Section 8.1) and
                        // record it for the upper layer to carry on CONNECTION_CLOSE.
                        auto code = nghttp3_err_infer_quic_app_error_code(static_cast<int>(n));
                        record_connection_error(context_, connection_, code);
                        throw protocol_error{error_info{
                                                 .scope = error_scope::connection,
                                                 .condition = error_condition::malformed_frame,
                                                 .exchange_identity = std::nullopt,
                                                 .library_code = static_cast<int>(n),
                                             },
                                             close_connection{code}, std::format("http/3: writev_stream failed ({})", n)};
                    }
                    rethrow_callback_failure(context_);
                    if (n == 0 && fin == 0) {
                        if (target < 0 || idle())
                            break;
                        co_await wait_for_writer(idle, caller);
                        continue;
                    }

                    auto it = streams_.find(sid);
                    if (it == streams_.end())
                        throw std::logic_error("http/3: write on an unknown stream");
                    // Held by value: an acknowledgement child can abandon the stream
                    // while this flush is suspended in a write.
                    auto stream = it->second;

                    // The read_data interface keeps each vec's bytes owned by the caller
                    // until acked; they are copied into one stable buffer per batch.
                    std::vector<std::byte> data;
                    auto count = static_cast<std::size_t>(n);
                    for (std::size_t i = 0; i < count; ++i) {
                        auto bytes = std::as_bytes(std::span{reinterpret_cast<const char*>(vec[i].base), vec[i].len});
                        data.insert(data.end(), bytes.begin(), bytes.end());
                    }

                    context_.inputs[sid].writing = true;
                    nghttp3_conn_block_stream(connection_, sid);
                    std::exception_ptr failure;
                    try {
                        co_await write_batch(sid, *stream, data, fin != 0, sid == target ? caller : stop);
                    } catch (const http::stream_reset& reset) {
                        stop_write(sid, reset);
                        if (critical(sid))
                            failure = context_.core.connection_error;
                    } catch (...) {
                        if (!write_stopped(sid) && (streams_.contains(sid) || !http::detail::is_stopped(std::current_exception())))
                            failure = std::current_exception();
                    }
                    if (auto input = context_.inputs.find(sid); input != context_.inputs.end())
                        input->second.writing = false;
                    auto result = write_stopped(sid) ? 0 : nghttp3_conn_unblock_stream(connection_, sid);
                    if (!context_.writers.empty()) {
                        http::detail::wake_queue<Queue> ready;
                        {
                            http::detail::wake_scope scope{ready};
                            context_.wake_writers();
                        }
                        co_await http::detail::dispatch_wakeups{ready};
                    }
                    if (failure)
                        std::rethrow_exception(failure);
                    check(result, "unblock_stream");
                }
            }

            auto write_batch(std::int64_t sid, typename S::stream_type& stream, std::span<const std::byte> remaining, bool fin, std::stop_token stop)
                -> http::detail::operation<void> {
                auto& budget = context_.budget;
                auto& limits = context_.local_configuration;
                auto available = [&] {
                    return stop.stop_requested() || context_.core.connection_error || !streams_.contains(sid) ||
                           ((!limits.maximum_pending_writes || budget.count < *limits.maximum_pending_writes) &&
                            (remaining.empty() || !limits.maximum_pending_bytes || budget.bytes < *limits.maximum_pending_bytes));
                };
                auto sender = context_.inputs[sid].writer;
                std::stop_callback shutdown{scope_.stop_token(), [sender] { std::stop_source{sender}.request_stop(); }};
                std::stop_callback cancelled{stop, [sender] { std::stop_source{sender}.request_stop(); }};
                while (!remaining.empty() || fin) {
                    while (!available())
                        co_await wait_for_writer(available, sender.get_token());
                    if (context_.core.connection_error)
                        std::rethrow_exception(context_.core.connection_error);
                    if (write_stopped(sid))
                        co_return;
                    if (sender.stop_requested())
                        throw http::stopped{};
                    if (!streams_.contains(sid))
                        co_return;
                    auto batch = remaining;
                    if (limits.maximum_pending_bytes)
                        batch = batch.first(std::min(batch.size(), *limits.maximum_pending_bytes - budget.bytes));
                    auto write = std::make_shared<detail::acknowledgement>(budget, batch.size(), batch.empty());
                    auto result = co_await stream.async_write(batch, write->fin, sender.get_token());
                    co_await std::move(result.buffer_release);
                    if (!streams_.contains(sid) || write_stopped(sid))
                        co_return;
                    if (!write->fin && result.accepted == 0)
                        throw usage_error("transport: stream write made no progress");
                    if (result.accepted > batch.size())
                        throw usage_error("transport: stream write accepted too many bytes");
                    budget.bytes -= write->size - result.accepted;
                    write->size = result.accepted;
                    check(nghttp3_conn_add_write_offset(connection_, sid, result.accepted), "add_write_offset");
                    context_.inputs[sid].writes.push_back(write);
                    ++unacknowledged_;
                    scope_.spawn(acknowledge(sid, std::move(result.acknowledgement), std::move(write), sender));
                    if (batch.empty())
                        co_return;
                    remaining = remaining.subspan(result.accepted);
                }
            }

            // A FIN acknowledgement completes the stream's sending side; shutdown
            // waits for every acknowledgement before closing the connection.
            template <typename Acknowledgement>
            auto acknowledge(std::int64_t sid, Acknowledgement acknowledgement, std::shared_ptr<detail::acknowledgement> write, std::stop_source sender)
                -> http::detail::operation<void> {
                std::stop_callback shutdown{scope_.stop_token(), [sender] { std::stop_source{sender}.request_stop(); }};
                http::detail::wake_queue<Queue> ready;
                try {
                    auto acknowledged = co_await std::move(acknowledgement);
                    if (acknowledged != write->size)
                        throw usage_error("transport: incomplete or excessive stream acknowledgement");
                    write->ready = true;
                    auto pos = context_.inputs.find(sid);
                    bool fin = false;
                    if (pos != context_.inputs.end() && streams_.contains(sid)) {
                        auto& writes = pos->second.writes;
                        while (!writes.empty() && writes.front()->ready) {
                            auto item = std::move(writes.front());
                            writes.pop_front();
                            check(nghttp3_conn_add_ack_offset(connection_, sid, item->size), "add_ack_offset");
                            rethrow_callback_failure(context_);
                            fin = item->fin;
                        }
                    }
                    if (fin) {
                        {
                            http::detail::wake_scope scope{ready};
                            context_.inputs[sid].fin_acknowledged = true;
                            if (auto it = context_.core.outbound_bodies.find(sid); it != context_.core.outbound_bodies.end()) {
                                it->second->fin_acknowledged = true;
                                it->second->resume_ack_waiter();
                            }
                            close_finished_stream(context_, connection_, sid);
                        }
                        co_await http::detail::dispatch_wakeups{ready};
                        reap_closed_streams();
                    }
                } catch (const http::stream_reset& reset) {
                    stop_write(sid, reset);
                } catch (...) {
                    if (!sender.stop_requested() && !scope_.stop_requested() && streams_.contains(sid))
                        fail_connection(context_, std::current_exception());
                }
                write.reset();
                {
                    http::detail::wake_scope scope{ready};
                    context_.wake_writers();
                }
                co_await http::detail::dispatch_wakeups{ready};
                if (--unacknowledged_ == 0 && flushing_ == 0)
                    acknowledged_.resume();
            }

            auto critical(std::int64_t id) const -> bool {
                return bound_streams_.contains(id) || context_.remote_control_stream_id == id || context_.remote_qpack_encoder_stream_id == id ||
                       context_.remote_qpack_decoder_stream_id == id;
            }

            auto close_critical() -> http::detail::operation<void> {
                if (!std::exchange(context_.connection_close_started, true)) {
                    try {
                        co_await transport_.async_close(application_error{NGHTTP3_H3_CLOSED_CRITICAL_STREAM});
                    } catch (...) {
                        co_return;
                    }
                }
            }

            bool write_stopped(std::int64_t sid) const {
                auto input = context_.inputs.find(sid);
                return input != context_.inputs.end() && input->second.write_stopped;
            }

            void stop_write(std::int64_t sid, const http::stream_reset& reset) {
                if (!context_.is_client || (sid & 2)) {
                    abandon(sid, reset);
                    return;
                }
                stop_upload(sid);
            }

            void abandon(std::int64_t sid, const http::stream_reset& reset) {
                if (critical(sid)) {
                    auto error = make_frame_error(context_, connection_, NGHTTP3_H3_CLOSED_CRITICAL_STREAM, "critical stream reset");
                    scope_.spawn(close_critical());
                    fail_connection(context_, std::make_exception_ptr(error));
                    return;
                }
                if (streams_.erase(sid) == 0)
                    return;
                if (nghttp3_conn_close_stream(connection_, sid, reset.error_code.value) != 0 || context_.core.outbound_bodies.contains(sid))
                    mark_stream_closed(context_, sid, reset.error_code.value);
                release_input(sid);
            }

            void release_input(std::int64_t sid) {
                context_.deferred_consumption.erase(sid);
                auto input = context_.inputs.extract(sid);
                if (!input.empty())
                    input.mapped().writer.request_stop();
                input = {};
                context_.wake_writers();
            }

            auto accept_loop() -> http::detail::operation<void> {
                try {
                    auto& stop = scope_.stop_token();
                    while (!stop.stop_requested()) {
                        auto stream = co_await transport_.async_accept(stop);
                        read(std::make_shared<typename S::stream_type>(std::move(stream)));
                    }
                } catch (...) {
                    if (!scope_.stop_requested())
                        fail_connection(context_, std::current_exception());
                }
            }

            auto read_stream_guarded(stream_pointer stream, bool peer_initiated) -> http::detail::operation<void> {
                auto stream_id = to_stream_id(stream->identifier());
                std::exception_ptr failure;
                try {
                    co_await read_stream(stream, peer_initiated);
                    co_return;
                } catch (const http::stream_reset& reset) {
                    auto input = context_.inputs.find(stream_id);
                    if (input == context_.inputs.end() || !input->second.discarded)
                        abandon(stream_id, reset);
                    co_return;
                } catch (...) {
                    failure = std::current_exception();
                }

                if (scope_.stop_requested() || (!streams_.contains(stream_id) && http::detail::is_stopped(failure)))
                    co_return;

                if (auto code = reset_code(failure)) {
                    // RFC 9204 §2.2.2.2 — "When a stream is reset or reading is
                    // abandoned, the decoder emits a Stream Cancellation instruction."
                    // nghttp3_conn_close_stream has already updated the sole QPACK
                    // owner; execute the typed QUIC stream action and flush any
                    // resulting decoder-stream instruction.
                    try {
                        stream->shutdown(stream_side::both, application_error{*code});
                        co_await flush();
                    } catch (...) {
                        failure = std::current_exception();
                        record_connection_error(context_, connection_, NGHTTP3_H3_INTERNAL_ERROR);
                    }
                    if (context_.connection_error_code == 0) {
                        // RFC 9114 §8 — "Stream errors are expressed as ... resets;
                        // they do not affect other streams or the connection." The
                        // typed stream action was executed; the connection and its
                        // other exchanges keep running. A server-side request-stream
                        // failure is delivered to receive() so the application sees
                        // the typed error; a client-side failure wakes its own
                        // request through mark_stream_closed (delivered by
                        // nghttp3_conn_close_stream in record_stream_error).
                        if (!context_.is_client) {
                            context_.core.streams.erase(stream_id);
                            streams_.erase(stream_id);
                            release_input(stream_id);
                            context_.server_stream_failures.push_back(failure);
                            context_.core.receive_waiter.resume();
                        }
                        co_return;
                    }
                }

                if (context_.connection_error_code != 0 && !context_.connection_close_started) {
                    context_.connection_close_started = true;
                    try {
                        // RFC 9114 §8 — the protocol layer selects the typed H3/QPACK
                        // application error; the factory only performs QUIC close.
                        co_await transport_.async_close(application_error{context_.connection_error_code});
                    } catch (...) {
                        // The protocol action was selected and attempted; failure of
                        // the transport action is now the terminal error and must not
                        // be swallowed behind the original protocol violation.
                        failure = std::current_exception();
                    }
                }
                fail_connection(context_, std::move(failure));
            }

            auto read_stream(stream_pointer stream, bool peer_initiated) -> http::detail::operation<void> {
                auto stream_id = to_stream_id(stream->identifier());
                auto unidirectional = peer_initiated ? accepted_stream_is_unidirectional(context_, connection_, stream->access()) : false;
                auto reader = context_.inputs[stream_id].reader;
                std::stop_callback cancel{scope_.stop_token(), [&reader] { reader.request_stop(); }};
                std::array<std::byte, io_buffer_size> buffer;
                for (;;) {
                    if (!streams_.contains(stream_id))
                        co_return;
                    if (auto it = context_.inputs.find(stream_id); it != context_.inputs.end() && it->second.discarded)
                        co_return;
                    if (auto it = context_.core.streams.find(stream_id);
                        it != context_.core.streams.end() && it->second->buffered_body_size >= body_buffer_limit) {
                        auto state = it->second;
                        co_await body_capacity(state);
                        if (state->core.aborted || state->core.complete)
                            co_return;
                        continue;
                    }
                    auto capacity = body_buffer_limit;
                    if (auto it = context_.core.streams.find(stream_id); it != context_.core.streams.end())
                        capacity -= it->second->buffered_body_size;
                    auto size = co_await stream->async_read(std::span{buffer}.first(capacity), reader.get_token());
                    if (!streams_.contains(stream_id))
                        co_return;
                    if (auto input = context_.inputs.find(stream_id); input != context_.inputs.end() && input->second.discarded)
                        co_return;
                    // The transport signals fin by returning zero bytes, so the fin
                    // flag passed to process_input is exactly "no bytes this read"; a
                    // partial frame left at fin therefore accumulated from earlier
                    // reads and is the stream's truncated last frame (RFC 9114 §7.1).
                    // nghttp3's callbacks wake parked coroutines; they are queued and
                    // resumed below, once this reader has suspended (see wake_scope).
                    // A failure is rethrown only after the wake-ups queued before it
                    // have been dispatched.
                    std::exception_ptr input_failure;
                    try {
                        http::detail::wake_scope scope{wakeups_};
                        auto consumed = process_input(context_, connection_, stream_id, unidirectional,
                                                      std::span<const std::byte>{buffer.data(), static_cast<std::size_t>(size)}, size == 0);
                        stream->consume(static_cast<std::size_t>(consumed));
                        for (auto it = context_.deferred_consumption.begin(); it != context_.deferred_consumption.end();) {
                            if (auto handle = streams_.find(it->first); handle != streams_.end())
                                handle->second->consume(it->second);
                            it = context_.deferred_consumption.erase(it);
                        }
                        if (size == 0) {
                            close_finished_stream(context_, connection_, stream_id);
                            if (auto it = context_.core.streams.find(stream_id); it != context_.core.streams.end())
                                it->second->core.resume_waiter();
                        }
                    } catch (...) {
                        input_failure = std::current_exception();
                    }
                    co_await http::detail::dispatch_wakeups{wakeups_};
                    if (input_failure)
                        std::rethrow_exception(input_failure);
                    if (size == 0) {
                        reap_closed_streams();
                        co_return;
                    }
                    co_await flush();
                }
            }

            // Reaps transport handles and input parsers whose exchange has fully
            // ended: the stream closed at the protocol layer, or (client side) the
            // completed exchange was released by the body_reader. The bound control /
            // QPACK streams and the peer's control / QPACK streams live until
            // connection teardown, so they are never reaped here.
            void reap_closed_streams() {
                std::erase_if(streams_, [&](const auto& entry) {
                    if (critical(entry.first))
                        return false;
                    if ((entry.first & 2) != 0) {
                        auto input = context_.inputs.find(entry.first);
                        if (input == context_.inputs.end() || !input->second.closed)
                            return false;
                        context_.inputs.erase(input);
                        return true;
                    }
                    if (auto pos = context_.inputs.find(entry.first); pos != context_.inputs.end() && pos->second.writing)
                        return false;
                    close_finished_stream(context_, connection_, entry.first);
                    auto it = context_.core.streams.find(entry.first);
                    auto input = context_.inputs.find(entry.first);
                    auto finished = input != context_.inputs.end() && input->second.finished;
                    if (!finished && input != context_.inputs.end() && !input->second.writes.empty())
                        return false;
                    if (!finished && it != context_.core.streams.end() && !it->second->core.closed)
                        return false;
                    // A server request stream whose state was released early keeps its
                    // handle: the response may still be written through it.
                    if (!finished && it == context_.core.streams.end() && !context_.is_client)
                        return false;
                    context_.inputs.erase(entry.first);
                    return true;
                });
            }

            S& transport_;
            nghttp3_conn* connection_;
            conn_context<Queue>& context_;
            stream_map& streams_;
            std::unordered_set<std::int64_t> bound_streams_{};
            http::detail::wake_queue<Queue> wakeups_{};
            std::size_t flushing_{};
            std::size_t unacknowledged_{0};
            http::detail::waiter_slot<Queue> acknowledged_{};
            bool started_{false};
            // Declared last: destroyed first, while the state its children use lives.
            http::detail::operation_scope scope_{};
        };

    } // namespace detail

} // namespace http::v3
