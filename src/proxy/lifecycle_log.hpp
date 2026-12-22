#pragma once

#include <log/logan.hpp>

namespace sx::proxy {

inline const logan_lite& lifecycle_log() {

    static const logan_lite logger{"proxy.lifecycle"};
    return logger;
}

} // namespace sx::proxy
