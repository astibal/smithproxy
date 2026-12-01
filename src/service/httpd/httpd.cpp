#ifdef USE_LMHPP

#include <thread>
#include <service/core/smithproxy.hpp>
#include <service/httpd/httpd.hpp>
#include <service/httpd/handlers/handlers.hpp>
#include <service/httpd/handlers/dispatchers.hpp>

namespace sx::webserver {
    using json = nlohmann::json;


std::thread* create_httpd_thread(
    const unsigned short port,
    const int listener_fd,
    const bool gui_enabled) {
    return new std::thread([port, listener_fd, gui_enabled]() {

        lmh::WebServer server(port);
        server.options().bind_loopback = HttpSessions::loopback_only;
        server.options().bind_address = HttpSessions::bind_address;
        server.options().bind_interface = HttpSessions::bind_interface;
        server.options().listen_socket = listener_fd;

        // keep default fail-open, unless config says otherwise
        if(listener_fd < 0 && ! HttpSessions::allowed_ips.empty())
            server.options().allowed_ips = HttpSessions::allowed_ips;

        server.options().certificate = std::make_pair(
                SSLFactory::factory().config.def_po_key_str,
                SSLFactory::factory().config.def_po_cert_str);

        // Service clients such as Spider exchange their configured API key for
        // a bounded session independently of the optional GUI surface.
        dispatchers::controller_add_service_authorization(server);

        // Browser sessions, administrator enrollment and administrator CRUD
        // are registered only when the process permits GUI management.
        if(gui_enabled) {
            dispatchers::controller_add_authorization(server);
        }

        dispatchers::controller_add_status(server);
        dispatchers::controller_add_commons(server);
        dispatchers::controller_add_diag(server);
        dispatchers::controller_add_uni(server);
        dispatchers::controller_add_wh_register(server);
        dispatchers::controller_add_wh_unregister(server);
        dispatchers::controller_add_wh_v2(server);

        server.options().handler_should_terminate = []() -> bool {
                return SmithProxy::instance().terminate_flag;
            };
        server.start();
        if(listener_fd >= 0) ::close(listener_fd);
    });

}

}
#endif
