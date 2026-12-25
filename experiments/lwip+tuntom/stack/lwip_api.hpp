#pragma once

extern "C" {
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
}

#ifdef VTCP_LWIP_PATH
#include <dlfcn.h>
#include <link.h>
#include <memory>
#include <stdexcept>
#include <string>
#endif

namespace vtcp {

// Each Core owns one binding. Only lwIP's C functions cross the namespace.
// Keep the handle alive until the last PCB and interface have been detached.
class LwipApi {
#ifdef VTCP_LWIP_PATH
    struct Close {
        void operator()(void* handle) const { dlclose(handle); }
    };

    static void* load() {

        void* module = dlmopen(LM_ID_NEWLM, VTCP_LWIP_PATH, RTLD_NOW | RTLD_LOCAL);
        if(!module) throw std::runtime_error(std::string("dlmopen: ") + dlerror());
        return module;
    }

    std::unique_ptr<void, Close> module_{load()};

    // Resolve the complete set once. Exceptions unwind the handle as well.
    template<class Function>
    Function resolve(const char* name) const {

        dlerror();
        auto* address = dlsym(module_.get(), name);
        if(auto* error = dlerror()) throw std::runtime_error(error);
        return reinterpret_cast<Function>(address);
    }

#define VTCP_BIND(name) const decltype(&::name) name = resolve<decltype(&::name)>(#name)
#else
#define VTCP_BIND(name) static constexpr auto name = &::name
#endif

public:
    VTCP_BIND(lwip_init);
    VTCP_BIND(sys_check_timeouts);
    VTCP_BIND(netif_add);
    VTCP_BIND(netif_remove);
    VTCP_BIND(netif_set_up);
    VTCP_BIND(netif_set_link_up);
    VTCP_BIND(ip4_input);
    VTCP_BIND(pbuf_alloc);
    VTCP_BIND(pbuf_copy_partial);
    VTCP_BIND(pbuf_free);
    VTCP_BIND(pbuf_take);

    VTCP_BIND(tcp_new);
    VTCP_BIND(tcp_bind);
    VTCP_BIND(tcp_bind_netif);
    VTCP_BIND(tcp_listen_with_backlog);
    VTCP_BIND(tcp_accept);
    VTCP_BIND(tcp_connect);
    VTCP_BIND(tcp_arg);
    VTCP_BIND(tcp_recv);
    VTCP_BIND(tcp_err);
    VTCP_BIND(tcp_recved);
    VTCP_BIND(tcp_write);
    VTCP_BIND(tcp_output);
    VTCP_BIND(tcp_shutdown);
    VTCP_BIND(tcp_close);
    VTCP_BIND(tcp_abort);
#undef VTCP_BIND
};

}
