#pragma once
#include <cstdint>

namespace vtcp {

// Addresses use network byte order, ports use host byte order. The borrowed
// stream carries client bytes only. Smithproxy owns its outbound TCP socket.
struct Session {
    uint32_t source_ip, target_ip;
    uint16_t source_port, target_port;
    unsigned interface_id; // local to this engine
    int left;
    uint64_t id;      // unique within this engine, independent of FD reuse
};

}
