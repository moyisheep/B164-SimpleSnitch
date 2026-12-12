#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <utility>

namespace ssn {

inline std::size_t RoundUpPow2(std::size_t v) {
    std::size_t p = 1;
    while (p < v && p < (static_cast<std::size_t>(1) << 31)) p <<= 1;
    return p;
}

inline std::uint64_t NowMs() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

inline std::uint64_t NowTicks() {
    return static_cast<std::uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
}

// Vyukov 有界 MPMC 环。队满时丢最老并计数，生产者路径绝不阻塞、绝不分配。
template <typename T>
class Ring {
public:
    struct Cell {
        std::atomic<std::size_t> seq;
        T val;
    };

    explicit Ring(std::size_t capacity = 1024)
        : cells_(new Cell[RoundUpPow2(capacity)]),
          mask_(RoundUpPow2(capacity) - 1) {
        for (std::size_t i = 0; i <= mask_; ++i)
            cells_[i].seq.store(i, std::memory_order_relaxed);
    }

    Ring(const Ring&) = delete;
    Ring& operator=(const Ring&) = delete;

    bool TryPush(const T& v) {
        if (PushOne(v)) return true;
        T scratch;
        if (PopOne(&scratch)) {
            ++dropped_;
            if (PushOne(v)) return true;
        }
        ++dropped_;
        return false;
    }

    bool TryPop(T* out) {
        return out != nullptr && PopOne(out);
    }

    std::size_t SizeApprox() const {
        const std::size_t t = tail_.load(std::memory_order_relaxed);
        const std::size_t h = head_.load(std::memory_order_relaxed);
        return (t >= h) ? (t - h) : 0;
    }

    std::size_t Capacity() const { return mask_ + 1; }
    std::uint64_t Dropped() const { return dropped_.load(std::memory_order_relaxed); }
    void ResetDropped() { dropped_.store(0, std::memory_order_relaxed); }

private:
    bool PushOne(const T& v) {
        std::size_t tail = tail_.load(std::memory_order_relaxed);
        for (int spin = 0; spin < 32; ++spin) {
            Cell& c = cells_[tail & mask_];
            const std::size_t seq = c.seq.load(std::memory_order_acquire);
            const std::int64_t diff =
                static_cast<std::int64_t>(seq) - static_cast<std::int64_t>(tail);
            if (diff == 0) {
                if (tail_.compare_exchange_weak(tail, tail + 1,
                                                std::memory_order_relaxed,
                                                std::memory_order_relaxed)) {
                    c.val = v;
                    c.seq.store(tail + 1, std::memory_order_release);
                    return true;
                }
                continue;
            }
            if (diff < 0) return false;
            tail = tail_.load(std::memory_order_relaxed);
        }
        return false;
    }

    bool PopOne(T* out) {
        std::size_t head = head_.load(std::memory_order_relaxed);
        for (int spin = 0; spin < 32; ++spin) {
            Cell& c = cells_[head & mask_];
            const std::size_t seq = c.seq.load(std::memory_order_acquire);
            const std::int64_t diff =
                static_cast<std::int64_t>(seq) - static_cast<std::int64_t>(head + 1);
            if (diff >= 0) {
                if (head_.compare_exchange_weak(head, head + 1,
                                                std::memory_order_relaxed,
                                                std::memory_order_relaxed)) {
                    *out = std::move(c.val);
                    c.seq.store(head + mask_ + 1, std::memory_order_release);
                    return true;
                }
                continue;
            }
            head = head_.load(std::memory_order_relaxed);
        }
        return false;
    }

    std::unique_ptr<Cell[]> cells_;
    std::size_t mask_;
    alignas(64) std::atomic<std::size_t> head_{ 0 };
    alignas(64) std::atomic<std::size_t> tail_{ 0 };
    alignas(64) std::atomic<std::uint64_t> dropped_{ 0 };
};

class StopSignal {
public:
    bool Stopped() const { return stop_.load(std::memory_order_acquire); }

    void Stop() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_.store(true, std::memory_order_release);
        }
        cv_.notify_all();
    }

    void Wake() { cv_.notify_all(); }

    bool Wait(std::uint64_t ms) {
        std::unique_lock<std::mutex> lk(mu_);
        if (stop_.load(std::memory_order_acquire)) return true;
        cv_.wait_for(lk, std::chrono::milliseconds(ms),
                     [this] { return stop_.load(std::memory_order_relaxed); });
        return stop_.load(std::memory_order_relaxed);
    }

    void Reset() { stop_.store(false, std::memory_order_release); }

private:
    std::atomic<bool> stop_{ false };
    std::mutex mu_;
    std::condition_variable cv_;
};

}  // namespace ssn
