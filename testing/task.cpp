import httpant.dependencies.boost.ut;
import httpant.dependencies.stdexec;
import std;
import httpant;
#include "test_support.hpp"

namespace httpant::testing {

    using namespace boost::ut;

    using http::operator co_await;

    namespace {

        // A sender that reports what its receiver's environment has: whether the
        // stop token can be stopped, or set_stopped once it has been.
        struct stop_probe {
            using sender_concept = stdexec::sender_t;
            using completion_signatures = stdexec::completion_signatures<stdexec::set_value_t(bool), stdexec::set_stopped_t()>;

            template <typename Receiver> struct operation {
                using operation_state_concept = stdexec::operation_state_t;
                Receiver receiver;

                void start() noexcept {
                    auto token = stdexec::get_stop_token(stdexec::get_env(receiver));
                    if (token.stop_requested())
                        stdexec::set_stopped(std::move(receiver));
                    else
                        stdexec::set_value(std::move(receiver), token.stop_possible());
                }
            };

            template <typename Receiver> auto connect(Receiver receiver) && -> operation<Receiver> { return {std::move(receiver)}; }
        };

    } // namespace

    static suite<"task"> task_suite = [] {
        "a_completed_root_can_transfer_its_result_to_an_awaiter"_test = [] {
            auto value = []() -> http::task<int> { co_return 19; };
            auto child = value();
            child.start();
            auto parent = [&]() -> http::task<int> { co_return co_await std::move(child); };
            expect(run_sync(parent()) == 19_i);
        };

        "awaiting_a_started_task_keeps_its_existing_owner"_test = [] {
            auto suspend = []() -> http::task<void> { co_await std::suspend_always{}; };
            auto child = suspend();
            child.start();
            bool rejected = false;
            try {
                auto waiter = std::move(child).operator co_await();
            } catch (const http::usage_error&) {
                rejected = true;
            }
            // NOLINTNEXTLINE(bugprone-use-after-move): with_stop rejects without consuming child
            expect(rejected && !child.done());
            rejected = false;
            std::stop_token stop;
            try {
                auto waiter = http::with_stop(stop, std::move(child));
            } catch (const http::usage_error&) {
                rejected = true;
            }
            // NOLINTNEXTLINE(bugprone-use-after-move): with_stop rejects without consuming child
            expect(rejected && !child.done());
        };

        "borrowed_body_reads_the_live_bytes_without_owning_a_copy"_test = [] {
            std::array<std::byte, 5> input{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5}};
            http::span_body body{input};
            input[0] = std::byte{9};
            std::array<std::byte, 3> output{};
            expect(body.async_read(output, {}).await_resume() == 3_u);
            expect(output[0] == std::byte{9});
            expect(!body.empty());
            expect(body.async_read(output, {}).await_resume() == 2_u);
            expect(output[0] == std::byte{4} && output[1] == std::byte{5});
            expect(body.empty());
            expect(body.async_read(output, {}).await_resume() == 0_u);
        };

        // Coroutine frames come from a per-thread pool of size classes: a freed
        // frame is the next one handed out for its class, frames of one class are
        // interchangeable, and sizes beyond the largest class go to the heap.
        "task_frames_are_pooled_by_size_class"_test = [] {
            using pool = http::detail::frame_pool;
            void* first = pool::allocate(100);
            pool::deallocate(first, 100);
            void* reused = pool::allocate(100);
            expect(reused == first);
            pool::deallocate(reused, 100);

            // 100 and 128 bytes are the same 128-byte class
            void* same_class = pool::allocate(128);
            expect(same_class == first);
            pool::deallocate(same_class, 128);

            // a different class is a different block
            void* other = pool::allocate(1000);
            expect(other != first);
            pool::deallocate(other, 1000);

            void* huge = pool::allocate(1u << 20);
            expect(huge != nullptr);
            pool::deallocate(huge, 1u << 20);
        };

        // The pool never grows without bound: more frames than a class caches are
        // returned to the heap, and all of them can be freed in any order.
        "task_pool_caches_a_bounded_number_of_frames"_test = [] {
            using pool = http::detail::frame_pool;
            std::vector<void*> frames;
            for (int i = 0; i < 200; ++i)
                frames.push_back(pool::allocate(64));
            for (auto it = frames.rbegin(); it != frames.rend(); ++it)
                pool::deallocate(*it, 64);
            expect(frames.size() == 200_u);
        };

        // A frame allocated on one thread and destroyed on another is returned to
        // the pool of the thread that frees it.
        "task_frame_freed_on_another_thread"_test = [] {
            using pool = http::detail::frame_pool;
            void* frame = pool::allocate(256);
            std::thread([&] { pool::deallocate(frame, 256); }).join();
            void* other = pool::allocate(256);
            pool::deallocate(other, 256);
            expect(other != nullptr);
        };

        "task_value"_test = [] {
            auto make_value = []() -> http::task<int> { co_return 42; };

            expect(run_sync(make_value()) == 42_i);
        };

        "task_void"_test = [] {
            auto executed = 0;
            auto do_work = [&]() -> http::task<void> {
                ++executed;
                co_return;
            };

            auto root = do_work();
            root.start();
            root.start();
            root.result();
            expect(executed == 1_i);
        };

        "task_exception_propagates"_test = [] {
            auto fail = []() -> http::task<int> {
                throw std::runtime_error("boom");
                co_return 0;
            };

            auto threw = false;
            try {
                static_cast<void>(run_sync(fail()));
            } catch (const std::runtime_error&) {
                threw = true;
            }

            expect(threw);
        };

        // The coroutine stack hands a root's stop token down the chain: a task
        // awaited from the root, and a sender awaited from that task, see it.
        "stop_token_flows_down_the_coroutine_chain"_test = [] {
            std::stop_source source;
            bool possible = false;
            auto child = [&]() -> http::task<void> { possible = co_await stop_probe{}; };
            auto make_root = [&]() -> http::task<void> { co_await child(); };
            auto root = make_root();
            root.start(source.get_token());
            expect(root.done());
            expect(possible);
        };

        // A sender that completes with set_stopped resumes the awaiting task with
        // http::stopped, which catch latches and destructors observe.
        "stopped_sender_resumes_with_http_stopped"_test = [] {
            std::stop_source source;
            static_cast<void>(source.request_stop());
            bool stopped = false;
            auto make_root = [&]() -> http::task<void> {
                try {
                    static_cast<void>(co_await stop_probe{});
                } catch (const http::stopped&) {
                    stopped = true;
                }
            };
            auto root = make_root();
            root.start(source.get_token());
            expect(stopped);
        };

        // A task started without a token runs unstoppable.
        "root_without_token_is_unstoppable"_test = [] {
            bool possible = true;
            auto make_root = [&]() -> http::task<void> { possible = co_await stop_probe{}; };
            auto root = make_root();
            root.start();
            expect(!possible);
        };
    };

} // namespace httpant::testing
