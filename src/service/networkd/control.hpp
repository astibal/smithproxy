#pragma once
#include "protocol.hpp"
#include "rules.hpp"
#include <functional>

namespace sx::networkd {

// Callbacks complete synchronously. In particular, apply must wait for kernel ACK.
struct control_actions {
    std::function<void()> reload;
    std::function<void(const tuple&, unsigned)> apply;
    std::function<void()> check{};
    std::function<void(bool)> pause{};
    std::function<void(operation)> diagnose{};
};

// Decode a fully received record and acknowledge only after its action returns.
wire_response handle_request(const wire_request& request, const control_actions& actions);

} // namespace sx::networkd
