export module httpant.examples.asio;

import httpant.dependencies.asio;
export import httpant.tls;
import std;
import httpant;

export namespace httpant::examples {

    using tcp = asio::ip::tcp;

    namespace detail {

        // A failed Asio operation as the transport contract delivers it: a cancelled
        // operation completes with http::stopped, anything else with its error.
        inline auto failure(std::error_code ec, const char* what) -> std::exception_ptr {
            if (ec == asio::error::operation_aborted)
                return std::make_exception_ptr(http::stopped{});
            return std::make_exception_ptr(std::system_error(ec, what));
        }

        class socket_operation_state : public std::enable_shared_from_this<socket_operation_state> {
        public:
            explicit socket_operation_state(asio::any_io_executor executor) : executor_(std::move(executor)) {}
            auto slot() noexcept { return cancellation_.slot(); }

            void set_continuation(std::coroutine_handle<> continuation) {
                std::scoped_lock lock(mutex_);
                continuation_ = continuation;
            }

            void arm_stop(std::stop_token stop) {
                if (!stop.stop_possible())
                    return;
                std::scoped_lock lock(mutex_);
                if (completed_)
                    return;
                auto weak = weak_from_this();
                stop_callback_.emplace(stop, [weak] {
                    if (auto state = weak.lock())
                        state->cancel();
                });
            }

            void cancel() noexcept {
                // A stop callback runs on the requesting thread. The socket itself
                // belongs to its executor; also discard a queued cancel after the
                // original I/O completed so it cannot cancel a later operation.
                asio::post(executor_, [weak = weak_from_this()] {
                    if (auto state = weak.lock()) {
                        std::scoped_lock lock(state->mutex_);
                        if (!state->completed_)
                            state->cancellation_.emit(asio::cancellation_type::all);
                    }
                });
            }

            auto suspend() -> bool {
                std::scoped_lock lock(mutex_);
                starting_ = false;
                if (completed_)
                    continuation_ = {};
                return !completed_;
            }

            void complete(std::exception_ptr error, std::size_t result) {
                std::coroutine_handle<> continuation;
                {
                    std::scoped_lock lock(mutex_);
                    if (completed_)
                        return;
                    completed_ = true;
                    error_ = std::move(error);
                    result_ = result;
                    if (!starting_)
                        continuation = std::exchange(continuation_, {});
                }
                stop_callback_.reset();
                if (continuation)
                    continuation.resume();
            }

            void detach() {
                std::scoped_lock lock(mutex_);
                continuation_ = {};
            }

            auto result() -> std::size_t {
                std::scoped_lock lock(mutex_);
                if (error_)
                    std::rethrow_exception(error_);
                return result_;
            }

        private:
            std::mutex mutex_;
            asio::any_io_executor executor_;
            asio::cancellation_signal cancellation_;
            std::coroutine_handle<> continuation_{};
            std::exception_ptr error_{};
            std::size_t result_{0};
            bool completed_{false};
            bool starting_{true};
            std::optional<std::stop_callback<std::function<void()>>> stop_callback_{};
        };

        template <typename Start> class socket_operation {
        public:
            socket_operation(std::shared_ptr<socket_operation_state> state, std::stop_token stop, Start start)
                : state_(std::move(state)), stop_(stop), start_(std::move(start)) {}

            socket_operation(const socket_operation&) = delete;
            auto operator=(const socket_operation&) -> socket_operation& = delete;
            socket_operation(socket_operation&&) = default;
            auto operator=(socket_operation&&) -> socket_operation& = default;

            ~socket_operation() {
                if (state_)
                    state_->detach();
            }

            bool await_ready() const noexcept { return false; }

            auto await_suspend(std::coroutine_handle<> continuation) -> bool {
                auto state = state_;
                auto stop = stop_;
                auto start = std::move(start_);
                state->set_continuation(continuation);
                try {
                    start(state);
                    state->arm_stop(std::move(stop));
                } catch (...) {
                    state->detach();
                    throw;
                }
                return state->suspend();
            }

            auto await_resume() -> std::size_t { return state_->result(); }

        private:
            std::shared_ptr<socket_operation_state> state_;
            std::stop_token stop_;
            Start start_;
        };

        template <typename Start> socket_operation(std::shared_ptr<socket_operation_state>, std::stop_token, Start) -> socket_operation<Start>;

    } // namespace detail

    class tcp_socket_stream {
    public:
        explicit tcp_socket_stream(tcp::socket socket) : socket_(std::make_shared<tcp::socket>(std::move(socket))) {}

        // Copying a stream shares the underlying connection: for TCP/TLS a copy
        // is just another handle to the same socket.
        tcp_socket_stream(const tcp_socket_stream&) = default;
        auto operator=(const tcp_socket_stream&) -> tcp_socket_stream& = default;
        tcp_socket_stream(tcp_socket_stream&&) = default;
        auto operator=(tcp_socket_stream&&) -> tcp_socket_stream& = default;

        auto async_read(std::span<std::byte> buffer, std::stop_token stop) {
            auto socket = socket_;
            auto state = std::make_shared<detail::socket_operation_state>(socket->get_executor());
            auto start = [socket, buffer](std::shared_ptr<detail::socket_operation_state> state) {
                socket->async_read_some(asio::buffer(buffer.data(), buffer.size()),
                                        asio::bind_cancellation_slot(state->slot(), [state](std::error_code ec, std::size_t bytes_read) {
                                            auto error = std::exception_ptr{};
                                            if (ec && ec != asio::error::eof)
                                                error = detail::failure(ec, "socket read failed");
                                            state->complete(std::move(error), ec == asio::error::eof ? 0 : bytes_read);
                                        }));
            };
            return detail::socket_operation{std::move(state), stop, std::move(start)};
        }

        auto async_read(std::span<std::byte> buffer) { return async_read(buffer, std::stop_token{}); }

        auto async_write(std::span<const std::byte> buffer, bool fin, std::stop_token stop) {
            auto socket = socket_;
            auto state = std::make_shared<detail::socket_operation_state>(socket->get_executor());
            auto start = [socket, buffer, fin](std::shared_ptr<detail::socket_operation_state> state) {
                asio::async_write(*socket, asio::buffer(buffer.data(), buffer.size()),
                                  asio::bind_cancellation_slot(state->slot(), [socket, state, fin](std::error_code ec, std::size_t bytes_written) {
                                      auto error = std::exception_ptr{};
                                      if (ec) {
                                          error = detail::failure(ec, "socket write failed");
                                      } else if (fin) {
                                          std::error_code shutdown_error;
                                          socket->shutdown(tcp::socket::shutdown_send, shutdown_error);
                                          if (shutdown_error)
                                              error = detail::failure(shutdown_error, "socket shutdown failed");
                                      }
                                      state->complete(std::move(error), bytes_written);
                                  }));
            };
            return detail::socket_operation{std::move(state), stop, std::move(start)};
        }

        auto async_write(std::span<const std::byte> buffer, std::stop_token stop) { return async_write(buffer, false, stop); }

        auto async_write(std::span<const std::byte> buffer) { return async_write(buffer, false, std::stop_token{}); }

        auto async_write(std::span<const std::byte> buffer, bool fin) { return async_write(buffer, fin, std::stop_token{}); }

        auto socket() -> tcp::socket& { return *socket_; }

    private:
        std::shared_ptr<tcp::socket> socket_;
    };

    class tls_socket_stream : public http::tls::stream<tcp_socket_stream> {
    public:
        tls_socket_stream(tcp::socket socket, http::tls::context& context)
            : http::tls::stream<tcp_socket_stream>(tcp_socket_stream{std::move(socket)}, context, "h2") {}
        auto lowest_layer() -> tcp::socket& { return transport().socket(); }
    };

    class resolve_operation {
    public:
        resolve_operation(asio::any_io_executor executor, std::string host, std::string port, tcp::resolver::flags flags, std::string what)
            : resolver_(executor), host_(std::move(host)), port_(std::move(port)), flags_(flags), what_(std::move(what)) {}

        bool await_ready() const noexcept { return false; }

        void await_suspend(std::coroutine_handle<> continuation) {
            resolver_.async_resolve(host_, port_, flags_, [this, continuation](std::error_code ec, tcp::resolver::results_type results) mutable {
                if (ec)
                    error_ = detail::failure(ec, what_.c_str());
                else
                    results_ = std::move(results);
                continuation.resume();
            });
        }

        auto await_resume() -> tcp::endpoint {
            if (error_)
                std::rethrow_exception(error_);
            if (results_.empty())
                throw std::runtime_error(what_ + ": resolver returned no endpoints");
            return results_.begin()->endpoint();
        }

    private:
        tcp::resolver resolver_;
        std::string host_;
        std::string port_;
        tcp::resolver::flags flags_{};
        std::string what_;
        tcp::resolver::results_type results_{};
        std::exception_ptr error_{};
    };

    class connect_operation {
    public:
        connect_operation(tcp::socket& socket, tcp::endpoint endpoint, std::string what) : socket_(socket), endpoint_(endpoint), what_(std::move(what)) {}

        bool await_ready() const noexcept { return false; }

        void await_suspend(std::coroutine_handle<> continuation) {
            socket_.async_connect(endpoint_, [this, continuation](std::error_code ec) mutable {
                if (ec)
                    error_ = detail::failure(ec, what_.c_str());
                continuation.resume();
            });
        }

        void await_resume() {
            if (error_)
                std::rethrow_exception(error_);
        }

    private:
        tcp::socket& socket_;
        tcp::endpoint endpoint_;
        std::string what_;
        std::exception_ptr error_{};
    };

    class accept_operation {
    public:
        explicit accept_operation(tcp::acceptor& acceptor, std::string what) : acceptor_(acceptor), what_(std::move(what)) {}

        bool await_ready() const noexcept { return false; }

        void await_suspend(std::coroutine_handle<> continuation) {
            acceptor_.async_accept([this, continuation](std::error_code ec, tcp::socket socket) mutable {
                if (ec)
                    error_ = detail::failure(ec, what_.c_str());
                else
                    socket_ = std::move(socket);
                continuation.resume();
            });
        }

        auto await_resume() -> tcp::socket {
            if (error_)
                std::rethrow_exception(error_);
            if (!socket_.has_value())
                throw std::runtime_error(what_ + ": accept completed without a socket");
            return std::move(*socket_);
        }

    private:
        tcp::acceptor& acceptor_;
        std::string what_;
        std::optional<tcp::socket> socket_{};
        std::exception_ptr error_{};
    };

    [[nodiscard]] inline auto async_resolve_first(asio::any_io_executor executor, std::string host, std::string port,
                                                  tcp::resolver::flags flags = tcp::resolver::flags{}, std::string what = "resolver failed")
        -> resolve_operation {
        return resolve_operation(executor, std::move(host), std::move(port), flags, std::move(what));
    }

    [[nodiscard]] inline auto async_connect(tcp::socket& socket, tcp::endpoint endpoint, std::string what = "connect failed") -> connect_operation {
        return connect_operation(socket, endpoint, std::move(what));
    }

    [[nodiscard]] inline auto async_accept(tcp::acceptor& acceptor, std::string what = "accept failed") -> accept_operation {
        return accept_operation(acceptor, std::move(what));
    }

    [[nodiscard]] inline auto async_tls_handshake(tls_socket_stream& socket, bool server) -> http::task<void> { co_await socket.handshake(server, "h2"); }

} // namespace httpant::examples
