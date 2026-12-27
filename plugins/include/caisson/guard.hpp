// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Matteo Pisani (@xonoxitron)
//
// CAISSON Safe-Dialect C++23 Header (`<caisson/guard.hpp>`).
// Shared identically between Plane-A jailed `ftlc-caisson` and Plane-B outer `clang++`
// (native ASan/UBSan/libFuzzer + `wasm32-wasi` MVP) for 0-bit dual-lineage parity.

#ifndef CAISSON_GUARD_HPP
#define CAISSON_GUARD_HPP

#include <stddef.h>
#include <stdint.h>

namespace caisson {

/// Hard compile-time resource ceilings mirrored in `caisson-protocol`.
inline constexpr uint32_t kMaxStackFrameBytes = 16384;
inline constexpr uint32_t kMaxWasmMemoryBytes = 1048576;
inline constexpr uint32_t kMaxRequestFuel = 50000;
inline constexpr uint8_t kMaxJsonDepth = 16;

/// Deterministic fail-closed verdict emitted by a `.bee` EnvoyWasm LangSec guard.
struct Verdict {
    bool allowed;
    uint16_t status_code;

    static constexpr Verdict Allow() noexcept { return Verdict{true, 200}; }
    static constexpr Verdict Deny(uint16_t code = 403) noexcept {
        return Verdict{false, code == 0 ? static_cast<uint16_t>(403) : code};
    }
};

/// Result of a `CAPLOCK` C7 parse-and-re-emit JCS declassifier invocation.
struct DeclassResult {
    bool ok;
    uint16_t status_code;
    size_t output_len;

    static constexpr DeclassResult Ok(size_t written) noexcept {
        return DeclassResult{true, 200, written};
    }
    static constexpr DeclassResult Deny(uint16_t code = 400) noexcept {
        return DeclassResult{false, code == 0 ? static_cast<uint16_t>(400) : code, 0};
    }
};

/// Bounds-checked non-owning byte slice (eliminates raw pointer arithmetic in guard specs).
template <typename T>
class Slice {
public:
    constexpr Slice(T* data, size_t len) noexcept : data_(data), len_(len) {}

    constexpr size_t size() const noexcept { return len_; }
    constexpr bool empty() const noexcept { return len_ == 0; }

    constexpr bool at(size_t idx, T& out) const noexcept {
        if (idx >= len_ || data_ == nullptr) {
            return false;
        }
        out = data_[idx];
        return true;
    }

    constexpr Slice<T> subslice(size_t offset, size_t count) const noexcept {
        if (offset > len_) {
            return Slice<T>(nullptr, 0);
        }
        const size_t avail = len_ - offset;
        const size_t take = count < avail ? count : avail;
        return Slice<T>(data_ + offset, take);
    }

    constexpr T* raw_unchecked_for_abi_only() const noexcept { return data_; }

private:
    T* data_;
    size_t len_;
};

/// Zero-copy bounds-checked big-endian wire cursor for LangSec protocol parsers.
class WireCursor {
public:
    explicit constexpr WireCursor(Slice<const uint8_t> buf) noexcept : buf_(buf), pos_(0) {}

    constexpr size_t remaining() const noexcept {
        return pos_ <= buf_.size() ? (buf_.size() - pos_) : 0;
    }

    constexpr bool read_u8(uint8_t& out) noexcept {
        if (!buf_.at(pos_, out)) {
            return false;
        }
        pos_ += 1;
        return true;
    }

    constexpr bool read_u16_be(uint16_t& out) noexcept {
        uint8_t b0 = 0;
        uint8_t b1 = 0;
        if (!read_u8(b0) || !read_u8(b1)) {
            return false;
        }
        out = static_cast<uint16_t>((static_cast<uint16_t>(b0) << 8) | b1);
        return true;
    }

    constexpr bool read_u24_be(uint32_t& out) noexcept {
        uint8_t b0 = 0;
        uint8_t b1 = 0;
        uint8_t b2 = 0;
        if (!read_u8(b0) || !read_u8(b1) || !read_u8(b2)) {
            return false;
        }
        out = (static_cast<uint32_t>(b0) << 16) | (static_cast<uint32_t>(b1) << 8) | b2;
        return true;
    }

    constexpr bool skip(size_t n) noexcept {
        if (n > remaining()) {
            return false;
        }
        pos_ += n;
        return true;
    }

private:
    Slice<const uint8_t> buf_;
    size_t pos_;
};

} // namespace caisson

#endif // CAISSON_GUARD_HPP
