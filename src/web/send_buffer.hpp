#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mtdd::web::detail {

// Each byte moved is paid for by at least one byte already sent.
inline void compact_sent(std::vector<std::uint8_t>& bytes, std::size_t& offset) {
    if (offset == 0 || offset < bytes.size() - offset) return;
    bytes.erase(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(offset));
    offset = 0;
    if (bytes.empty() && bytes.capacity() > 64U * 1024U) std::vector<std::uint8_t>{}.swap(bytes);
}

} // namespace mtdd::web::detail
