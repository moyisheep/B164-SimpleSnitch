// FILE: src/core/ring.h
#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <utility>

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif

namespace ssn {

inline std::size_t RoundUpPow2(std::size_t v) {
    std::size_t n = 2;
    while (n < v && n < (static_cast<std::size_t>(1) << 30)) n <<= 1;
    return n;
}

template <typename T, std::size_t Capacity>
class Ring {
    static_assert((Capacity & (Capacity - 1)) == 0, "Capacity must be power of two");
    static_assert(Capacity >= 2, "Capacity must be >= 2");

    struct Slot {
        std::atomic<std::size_t> seq;
        T data;
    };

    std::array<Slot, Capacity> slots_;
    alignas(64) std::atomic<std::size_t> head_;
    alignas(64) std::atomic<std::size_t> tail_;
    alignas(64) std::atomic<std::size_t> pushed_;
    alignas(64) std::atomic<std::size_t> popped_;
    alignas(64) std::atomic<std::size_t> dropped_;

public:
    Ring() : head_(0), tail_(0), pushed_(0), popped_(0), dropped_(0) {
        for (std::size_t i = 0; i < Capacity; ++i) {
            slots_[i].seq.store(i, std::memory_order_relaxed);
            slots_[i].data = T();
        }
    }

    bool TryPush(const T& v) {
        std::size_t pos = head_.load(std::memory_order_relaxed);
        for (;;) {
            Slot& s = slots_[pos & (Capacity - 1)];
            const std::size_t seq = s.seq.load(std::memory_order_acquire);
            const std::ptrdiff_t diff =
                static_cast<std::ptrdiff_t>(seq) - static_cast<std::ptrdiff_t>(pos);
            if (diff == 0) {
                if (head_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    s.data = v;
                    s.seq.store(pos + 1, std::memory_order_release);
                    pushed_.fetch_add(1, std::memory_order_relaxed);
                    return true;
                }
            } else if (diff < 0) {
                dropped_.fetch_add(1, std::memory_order_relaxed);
                return false;
            } else {
                pos = head_.load(std::memory_order_relaxed);
            }
        }
    }

    bool TryPush(T&& v) {
        std::size_t pos = head_.load(std::memory_order_relaxed);
        for (;;) {
            Slot& s = slots_[pos & (Capacity - 1)];
            const std::size_t seq = s.seq.load(std::memory_order_acquire);
            const std::ptrdiff_t diff =
                static_cast<std::ptrdiff_t>(seq) - static_cast<std::ptrdiff_t>(pos);
            if (diff == 0) {
                if (head_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    s.data = std::move(v);
                    s.seq.store(pos + 1, std::memory_order_release);
                    pushed_.fetch_add(1, std::memory_order_relaxed);
                    return true;
                }
            } else if (diff < 0) {
                dropped_.fetch_add(1, std::memory_order_relaxed);
                return false;
            } else {
                pos = head_.load(std::memory_order_relaxed);
            }
        }
    }

    bool TryPop(T& out) {
        std::size_t pos = tail_.load(std::memory_order_relaxed);
        for (;;) {
            Slot& s = slots_[pos & (Capacity - 1)];
            const std::size_t seq = s.seq.load(std::memory_order_acquire);
            const std::ptrdiff_t diff =
                static_cast<std::ptrdiff_t>(seq) - static_cast<std::ptrdiff_t>(pos + 1);
            if (diff == 0) {
                if (tail_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    out = s.data;
                    s.data = T();
                    s.seq.store(pos + (Capacity - 1) + 1, std::memory_order_release);
                    popped_.fetch_add(1, std::memory_order_relaxed);
                    return true;
                }
            } else if (diff < 0) {
                return false;
            } else {
                pos = tail_.load(std::memory_order_relaxed);
            }
        }
    }

    std::size_t Drain(T* buf, std::size_t maxCount) {
        std::size_t n = 0;
        while (n < maxCount) {
            if (!TryPop(buf[n])) break;
            ++n;
        }
        return n;
    }

    std::size_t SizeApprox() const {
        const std::size_t h = head_.load(std::memory_order_relaxed);
        const std::size_t t = tail_.load(std::memory_order_relaxed);
        return (h >= t) ? (h - t) : 0;
    }

    bool Empty() const { return SizeApprox() == 0; }
    bool Full() const { return SizeApprox() >= Capacity; }
    std::size_t Pushed() const { return pushed_.load(std::memory_order_relaxed); }
    std::size_t Popped() const { return popped_.load(std::memory_order_relaxed); }
    std::size_t Dropped() const { return dropped_.load(std::memory_order_relaxed); }
    void ResetDropped() { dropped_.store(0, std::memory_order_relaxed); }
    static constexpr std::size_t CapacityOf() { return Capacity; }
};

class StopSignal {
    std::atomic<bool> flag_;

public:
    StopSignal() : flag_(false) {}
    void Request() { flag_.store(true, std::memory_order_release); }
    bool StopRequested() const { return flag_.load(std::memory_order_acquire); }
    void Reset() { flag_.store(false, std::memory_order_release); }
};

}  // namespace ssn

#ifdef _MSC_VER
#pragma warning(pop)
#endif
