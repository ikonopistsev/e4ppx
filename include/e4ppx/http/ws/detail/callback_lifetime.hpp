#pragma once

#include <memory>
#include <utility>

namespace e4ppx::http::ws::detail {

// A C callback may synchronously reset, replace or destroy its C++ owner.
// On that path only, the outermost call takes the unique_ptr until it returns.
// Normal dispatch just saves a stack address; all accesses are on one event loop.
template<class T>
class callback_lifetime final {
    std::unique_ptr<T>* cleanup_{};

    class call final {
        callback_lifetime& lifetime_;
        std::unique_ptr<T> retired_;
    public:
        explicit call(callback_lifetime& lifetime) noexcept : lifetime_(lifetime) {
            if (!lifetime_.cleanup_) lifetime_.cleanup_ = &retired_;
        }
        call(const call&) = delete;
        call& operator=(const call&) = delete;
        ~call() {
            if (lifetime_.cleanup_ == &retired_) lifetime_.cleanup_ = nullptr;
        }
    };
public:
    [[nodiscard]] call enter() noexcept { return call(*this); }
    void retire(std::unique_ptr<T> object) noexcept {
        if (cleanup_) *cleanup_ = std::move(object);
    }
};
} // namespace e4ppx::http::ws::detail
