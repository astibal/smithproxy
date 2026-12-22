#include "smith_cli2_test.hpp"

#include <inspect/dns.hpp>
#include <inspect/dnsinspector.hpp>
#include <log/logger.hpp>
#include <policy/addrobj.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/cmd/cli_socket_io.hpp>
#include <service/http/async_request.hpp>
#include <utils/str.hpp>

#include <socle.hpp>
#include <privileged_socket.hpp>

#include <openssl/rand.h>

#include <algorithm>
#include <cerrno>
#include <memory>
#include <mutex>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace {

bool exec_mode(const libcli2::Context& context) { return context.mode == "0"; }

bool write_cli_response(int source_fd, std::string_view output) {
    const auto targets = Log::get()->remote_targets_snapshot();
    const auto found = std::find_if(targets->begin(), targets->end(),
        [source_fd](const auto& target) {
            return target->source_fd == source_fd;
        });
    if(found == targets->end()) {
        return false;
    }

    const auto& target = *found;
    const auto write = std::scoped_lock(target->write_mutex);
    return sx::cli::write_all(target->fd, output);
}

unsigned short random_id() {
    unsigned short result = 0;
    RAND_bytes(reinterpret_cast<unsigned char*>(&result), sizeof(result));
    return result;
}

std::shared_ptr<DNS_Response> send_dns_request(libcli2::Context& context, const std::string& hostname,
                                               DNS_Record_Type type, const AddressInfo& nameserver) {
    buffer request(1024);
    const int generated = DNSFactory::get().generate_dns_request(random_id(), request, hostname, type);
    context.print(context.decor().heading("DNS generated request:") + "\n" + hex_dump(request) + ", " +
                  context.decor().value(std::to_string(generated) + "B"));

    const int fd = socle::socket(nameserver.family,
                                 SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0 || ::connect(fd, reinterpret_cast<const sockaddr*>(nameserver.as_ss()), sizeof(sockaddr_storage)) != 0) {
        if (fd >= 0) ::close(fd);
        context.print(libcli2::Style::error, "cannot connect socket");
        return {};
    }
    if (::send(fd, request.data(), request.size(), 0) < 0) {
        ::close(fd);
        context.print(libcli2::Style::error, "cannot send DNS request");
        return {};
    }
    epoll poller;
    poller.init();
    poller.add(fd, EPOLLIN);
    if (poller.wait(4000) < 1) {
        ::close(fd);
        context.print(libcli2::Style::error, "timeout, or an error occurred.");
        return {};
    }
    buffer reply(1500);
    const auto length = ::recv(fd, reply.data(), reply.capacity(), 0);
    ::close(fd);
    if (length <= 0) {
        context.print(context.decor().error("recv() returned ") + context.decor().value(std::to_string(length)));
        return {};
    }
    reply.size(length);
    auto response = std::make_shared<DNS_Response>();
    const auto parsed = response->load(&reply);
    context.print(context.decor().success("received ") + context.decor().value(std::to_string(length)) +
                  " bytes\n" + hex_dump(reply));
    context.print(context.decor().heading("DNS response:") + "\n" + response->str());
    return parsed ? response : std::shared_ptr<DNS_Response>{};
}

libcli2::Command& hostname_command(libcli2::Cli& cli, std::string_view path, std::string_view help) {
    return cli.command(path).reset_definition().help(std::string(help)).available_if(exec_mode)
        .argument({"hostname", "DNS hostname", true, false});
}

}  // namespace

void register_smithproxy_cli2_test(libcli2::Cli& cli) {
    hostname_command(cli, "test dns genrequest", "Generate a DNS request")
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            buffer request(1024);
            const int generated = DNSFactory::get().generate_dns_request(random_id(), request,
                                                                          invocation.arguments.front(), A);
            context.print(context.decor().heading("DNS generated request:") + "\n" + hex_dump(request) + ", " +
                          context.decor().value(std::to_string(generated) + "B"));
            return 0;
        });

    hostname_command(cli, "test dns sendrequest", "Send a DNS request to the configured resolver")
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            const auto response = send_dns_request(context, invocation.arguments.front(), A,
                                                    DNS_Setup::choose_dns_server(0));
            if (response && DNS_Inspector::store(response))
                context.print(libcli2::Style::success, "Entry successfully stored in cache.");
            return response ? 0 : -1;
        });

    cli.command("test dns refreshallfqdns")
        .reset_definition()
        .help("Refresh all configured FQDN address objects")
        .available_if(exec_mode)
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            std::vector<std::string> names;
            {
                const auto lock = std::scoped_lock(CfgFactory::lock());
                for (const auto& [name, address] : CfgFactory::get()->db_address) {
                    if (const auto fqdn = std::dynamic_pointer_cast<FqdnAddress>(address)) names.push_back(fqdn->fqdn());
                }
            }
            const auto& nameserver = DNS_Setup::choose_dns_server(0);
            for (const auto& name : names) {
                for (const auto type : {A, AAAA}) {
                    const auto response = send_dns_request(context, name, type, nameserver);
                    if (response && DNS_Inspector::store(response))
                        context.print(libcli2::Style::success, "Entry successfully stored in cache.");
                }
            }
            return 0;
        });

    cli.command("test webhook")
        .reset_definition()
        .help("Send a simple JSON message to a webhook URL")
        .available_if(exec_mode)
        .argument({"url", "Webhook URL", true, false})
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            const auto settings = sx::http::AsyncRequest::settings_snapshot();
            if(!settings.enabled) {
                context.print(libcli2::Style::error, "webhooks are disabled");
                return -1;
            }
            if(SmithProxy::instance().terminate_flag) {
                context.print(libcli2::Style::error, "Smithproxy is stopping");
                return -1;
            }

            const int fd = context.io_handle;
            const bool queued = sx::http::AsyncRequest::emit_url(
                invocation.arguments.front(), R"({"key": "value"})", [fd](auto reply) {
                // AsyncRequest uses a negative response code for its internal
                // initialization hook. It is not a remote HTTP response.
                if(reply && reply->response.first <= 0) {
                    return;
                }
                const long code = reply ? reply->response.first : -1;
                const std::string message = reply ? reply->response.second : "request failed";
                const std::string output = "Response: " + std::to_string(code) + ":" + message + "\r\n";
                write_cli_response(fd, output);
            });
            if(!queued) {
                context.print(libcli2::Style::error,
                              "webhook request could not be queued");
                return -1;
            }
            return 0;
        });
}
