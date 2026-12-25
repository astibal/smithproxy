#include "engine.hpp"
#include "lwip_api.hpp"

#include <algorithm>
#include <cerrno>
#include <list>
#include <lwip/prot/ip.h>
#include <span>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace vtcp {
namespace {

// A single TCP half of the proxy. The engine owns both local descriptors.
// TCP callbacks run synchronously inside input() and step().
struct Leg {
    const LwipApi& api;
    tcp_pcb* pcb = nullptr;

    struct {
        int pump = -1;  // Engine side of the socketpair.
        int app = -1;   // Application side handed to the proxy.
    } fd;

    bool failed = false;
    bool ready = false;
    bool remote_fin = false;
    bool eof_sent = false;
    bool local_fin = false;
    Bytes rx, tx;
    size_t offset = 0;

    explicit Leg(const LwipApi& binding) : api(binding) {}
    Leg(const Leg&) = delete;
    Leg& operator=(const Leg&) = delete;

    // Reserve all stream scratch space before accepting any TCP bytes.
    bool open(int buffer) {

        int pair[2];

        if(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair))
            return false;

        fd.pump = pair[0];
        fd.app = pair[1];

        if(buffer && setsockopt(fd.pump, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)))
            return false;

        rx.reserve(TCP_WND);
        tx.reserve(TCP_MSS * 4);
        return true;
    }

    // Drop references before aborting or handing final close to lwIP.
    tcp_pcb* detach() {

        api.tcp_arg(pcb, nullptr);
        api.tcp_recv(pcb, nullptr);
        api.tcp_err(pcb, nullptr);
        return std::exchange(pcb, nullptr);
    }

    ~Leg() {

        if(pcb) api.tcp_abort(detach());
        if(fd.pump >= 0) close(fd.pump);
        if(fd.app >= 0) close(fd.app);
    }

    // lwIP has already freed the PCB when the error callback runs.
    static void error(void* arg, err_t) {

        auto& leg = *static_cast<Leg*>(arg);
        leg.pcb = nullptr;
        leg.failed = true;
    }

    // Admission is atomic for the whole chain. Credit is returned later,
    // only after the socket has accepted the corresponding bytes.
    static err_t receive(void* arg, tcp_pcb*, pbuf* data, err_t) {

        auto& leg = *static_cast<Leg*>(arg);

        if(!data) {
            leg.remote_fin = true;

            if(leg.local_fin) leg.detach();

            return ERR_OK;
        }

        // Reclaim credited space even if a partial send left a suffix.
        if(leg.offset && leg.rx.size() + data->tot_len > TCP_WND) {
            leg.rx.erase(leg.rx.begin(), leg.rx.begin() + leg.offset);
            leg.offset = 0;
        }

        const auto start = leg.rx.size();

        if(start + data->tot_len > TCP_WND) return ERR_MEM;

        leg.rx.resize(start + data->tot_len);
        leg.api.pbuf_copy_partial(data, leg.rx.data() + start, data->tot_len, 0);
        leg.api.pbuf_free(data);
        return ERR_OK;
    }

    // The leg stays at a stable address in the flow list.
    void attach(tcp_pcb* stream) {

        pcb = stream;
        api.tcp_arg(pcb, this);
        api.tcp_err(pcb, error);
        api.tcp_recv(pcb, receive);
        tcp_nagle_disable(pcb);
    }

    // A nonblocking retry must leave the pending suffix intact.
    void io_error() {

        const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
        const bool interrupted = errno == EINTR;
        failed = !(would_block || interrupted);
    }

    // Keep an unsent suffix across steps. A FIN cannot overtake the data.
    void deliver() {

        if(offset < rx.size()) {
            const auto sent = send(fd.pump, rx.data() + offset, rx.size() - offset, MSG_NOSIGNAL);

            if(sent < 0) return io_error();

            offset += sent;

            if(pcb) api.tcp_recved(pcb, sent);
            if(offset < rx.size()) return;

            rx.clear();
            offset = 0;
        }

        if(remote_fin && !eof_sent) {
            shutdown(fd.pump, SHUT_WR);
            eof_sent = true;
        }
    }

    // A local half-close leaves the TCP receive path available for replies.
    void finish() {

        if(remote_fin && !eof_sent) return;

        if(remote_fin) {
            auto* closing = detach();

            if(api.tcp_close(closing) != ERR_OK) {
                attach(closing);
                return;
            }
        } else if(api.tcp_shutdown(pcb, 0, 1) != ERR_OK) {
            return;
        }

        local_fin = true;
    }

    // Never reread bytes after tcp_write succeeds. A full segment queue
    // can still return ERR_MEM even with enough advertised send capacity.
    void transmit() {

        if(local_fin || failed) return;

        if(tx.empty()) {
            const size_t room = std::min<size_t>(tcp_sndbuf(pcb), TCP_MSS * 4);

            if(!room) return;

            tx.resize(room);
            const auto count = recv(fd.pump, tx.data(), room, 0);
            tx.resize(count > 0 ? count : 0);

            if(count < 0) return io_error();
            if(count == 0) return finish();
        }

        const auto result = api.tcp_write(pcb, tx.data(), tx.size(), TCP_WRITE_FLAG_COPY);

        if(result == ERR_MEM) return;

        if(result != ERR_OK) {
            failed = true;
            return;
        }

        tx.clear();
        api.tcp_output(pcb);
    }
};

// A normal route uses only the inherited client leg. Allocate the second
// leg on demand when the owner explicitly selects a second lwIP interface.
struct Flow : Leg {
    using Leg::Leg;
    Session session{};
    bool claimed = false;
    std::unique_ptr<Leg> outbound;

    bool broken() const { return failed || (outbound && outbound->failed); }

    // tcp_arg points at the outbound Leg until the connection is established.
    static err_t connected(void* arg, tcp_pcb*, err_t) {

        static_cast<Leg*>(arg)->ready = true;
        return ERR_OK;
    }

    // Preserve the inner tuple on a separate interface, even for equal ports.
    bool dial(netif& net, int buffer) {

        auto leg = std::make_unique<Leg>(api);

        if(!leg->open(buffer)) return false;

        auto* socket = api.tcp_new();

        if(!socket) return false;

        leg->attach(socket);
        api.tcp_bind_netif(socket, &net);
        ip_set_option(socket, SOF_REUSEADDR);

        if(api.tcp_bind(socket, &pcb->remote_ip, session.source_port) != ERR_OK) return false;
        if(api.tcp_connect(socket, &pcb->local_ip, session.target_port, connected) != ERR_OK) return false;

        outbound = std::move(leg);
        return true;
    }

    // Preserve the ingress identity alongside the original tuple.
    bool accept(tcp_pcb* incoming, uint64_t id, int buffer, unsigned interface_id) {

        if(!open(buffer)) return false;

        attach(incoming);
        session = {incoming->remote_ip.addr, incoming->local_ip.addr,
                   incoming->remote_port, incoming->local_port, interface_id, fd.app, id};
        return true;
    }
};

} // namespace

// The address of this object is stable for the lifetime of net.state.
struct Interface::State {
    LwipApi& api;
    Adapter& adapter;
    const unsigned number;
    const uint16_t mtu;
    netif net{};
    std::vector<Bytes> queue;

    State(LwipApi& api, Adapter& adapter, unsigned number, uint16_t mtu)
        : api(api), adapter(adapter), number(number), mtu(mtu) {}

    // Only the existing TCP/IPv4 path may allocate a pbuf.
    bool input_tcp4(std::span<const uint8_t> bytes);

    // lwIP selects the interface even when a timer initiated transmission.
    static err_t emit(netif* device, pbuf* chain, const ip4_addr_t*) {

        auto& link = *static_cast<State*>(device->state);
        return link.enqueue(chain);
    }

    // Copy complete packets before lwIP releases its pbuf chain.
    err_t enqueue(const pbuf* chain) {

        if(queue.size() >= 512) return ERR_MEM;

        try {
            Bytes bytes(chain->tot_len);
            api.pbuf_copy_partial(chain, bytes.data(), chain->tot_len, 0);
            queue.push_back(std::move(bytes));
            return ERR_OK;
        } catch(const std::bad_alloc&) {
            return ERR_MEM;
        }
    }

    // No link-layer framing or hardware address.
    static err_t configure(netif* net) {

        net->name[0] = 'v';
        net->name[1] = 't';
        net->mtu = static_cast<State*>(net->state)->mtu;
        net->output = emit;
        return ERR_OK;
    }

    // The local address identifies the virtual interface.
    void start() {

        ip4_addr_t ip{}, mask{}, gateway{};
        IP4_ADDR(&ip, 192, 0, 2, number);
        IP4_ADDR(&mask, 255, 255, 255, 255);

        if(!api.netif_add(&net, &ip, &mask, &gateway, this, configure, api.ip4_input))
            throw std::runtime_error("netif_add");

        api.netif_set_up(&net);
        api.netif_set_link_up(&net);
    }

    ~State() {

        if(net.state) api.netif_remove(&net);
    }
};

Interface::Interface(std::unique_ptr<State> state) : state_(std::move(state)) {}
Interface::~Interface() = default;
unsigned Interface::id() const { return state_->number; }

// One batch per call. Leave the suffix intact for the next writable event.
bool Interface::flush() {

    auto& queue = state_->queue;

    if(queue.empty()) return true;

    const auto offered = queue.size();
    const auto sent = state_->adapter.transmit(queue);
    const bool invalid = queue.size() != offered || sent > offered;

    if(invalid) throw std::logic_error("invalid transmit count");

    queue.erase(queue.begin(), queue.begin() + sent);
    return queue.empty();
}

// Only the client interface has a listener.
struct Engine::Core {
    LwipApi api;
    std::unique_ptr<Interface> originator, responder;
    uint16_t port = 0;
    tcp_pcb* listener = nullptr;
    std::list<Flow> flows;
    unsigned errors = 0;
    int pump_buffer = 0;
    uint64_t next_id = 1;

    // Flow IDs outlive descriptor reuse.
    auto find(uint64_t id) {

        return std::find_if(flows.begin(), flows.end(), [id](const Flow& flow) {
            return flow.session.id == id;
        });
    }

    // The final ACK may carry payload. Install callbacks before returning.
    static err_t accept(void* arg, tcp_pcb* incoming, err_t status) {

        auto& core = *static_cast<Core*>(arg);

        if(!incoming) return status;

        const auto before = core.flows.size();

        try {
            if(before < 64) {
                auto& flow = core.flows.emplace_back(core.api);

                if(flow.accept(incoming, core.next_id++, core.pump_buffer, core.originator->id()))
                    return ERR_OK;
            }
        } catch(const std::bad_alloc&) {
            // The common failure path below releases partially built pairs.
        }

        ++core.errors;
        const bool allocated = core.flows.size() > before;
        const bool adopted = allocated && core.flows.back().pcb;

        if(!adopted) core.api.tcp_abort(incoming);
        if(allocated) core.flows.pop_back();
        return ERR_ABRT;
    }

    // Validate the topology before allocating or registering a netif.
    std::unique_ptr<Interface>& attachment_slot(Side side) {

        switch(side) {
            case Side::originator:
                return originator;

            case Side::responder:
                if(!originator)
                    throw std::logic_error("responder requires an originator");

                return responder;

            default:
                throw std::invalid_argument("invalid interface side");
        }
    }

    // Bind only after the netif is up. A failed bind leaves the slot free.
    void listen(netif& net) {

        auto* server = api.tcp_new();

        if(!server) throw std::bad_alloc();

        api.tcp_bind_netif(server, &net);
        ip_set_option(server, SOF_REUSEADDR);

        const ip_addr_t any{};

        if(api.tcp_bind(server, &any, port) == ERR_OK)
            listener = api.tcp_listen_with_backlog(server, TCP_DEFAULT_LISTEN_BACKLOG);

        if(!listener) {
            api.tcp_abort(server);
            throw std::runtime_error("listen");
        }

        api.tcp_arg(listener, this);
        api.tcp_accept(listener, accept);
    }

    // Keep interfaces and output storage alive during abort callbacks.
    ~Core() {

        flows.clear();

        if(listener) api.tcp_close(listener);
    }
};

// lwIP owns global timer and TIME_WAIT lists for the lifetime of its module.
Engine::Engine(uint16_t port, int pump_buffer) : core_(std::make_unique<Core>()) {

    if(!port) throw std::logic_error("a fixed port is required");

#ifndef VTCP_LWIP_PATH
    static bool started = false;

    if(started) throw std::logic_error("only one static lwIP instance per process");
    started = true;
#endif

    core_->pump_buffer = pump_buffer;
    core_->port = port;
    core_->api.lwip_init();
}

// Attach the transport to its own lwIP netif. Only A accepts new sessions.
Interface& Engine::attach(Adapter& adapter, Side side) {

    auto& slot = core_->attachment_slot(side);

    if(slot) throw std::logic_error("interface already attached");
    if(adapter.type() != LinkType::ip) throw std::invalid_argument("expected an IP adapter");

    const auto mtu = adapter.mtu();

    if(mtu < 68 || mtu > 1500) throw std::invalid_argument("unsupported IPv4 MTU");

    auto& api = core_->api;
    const auto number = static_cast<unsigned>(side);
    auto state = std::make_unique<Interface::State>(api, adapter, number, mtu);
    state->start();
    std::unique_ptr<Interface> link(new Interface(std::move(state)));

    if(side == Side::originator) core_->listen(link->state_->net);

    slot = std::move(link);
    return *slot;
}

Engine::~Engine() = default;

// Read only the fixed header discriminators. IPv6 extension headers are
// reported as their first Next Header value, never parsed as transport data.
bool Interface::input(const uint8_t* data, std::size_t size) {

    if(!data || !size || size > state_->mtu) return false;

    const auto version = static_cast<IpVersion>(data[0] >> 4);
    uint8_t protocol;

    switch(version) {
        case IpVersion::v4:
            if(size < 20) return false;
            protocol = data[9];
            break;

        case IpVersion::v6:
            if(size < 40) return false;
            protocol = data[6];
            break;

        default:
            state_->adapter.unknown_network(data[0] >> 4, {data, size});
            return false;
    }

    switch(protocol) {
        case IP_PROTO_TCP:
            if(version == IpVersion::v6) return false; // TCP/IPv6 stub
            return state_->input_tcp4({data, size});

        case IP_PROTO_UDP:
            return false; // UDP stub for both IP versions

        default:
            state_->adapter.unknown_transport(version, protocol, {data, size});
            return false;
    }
}

// Restrict the transparent path to complete, unfragmented IPv4 TCP.
// lwIP handles IP and TCP checksum verification and TCP state transitions.
bool Interface::State::input_tcp4(std::span<const uint8_t> bytes) {

    if(bytes.size() < 40 || bytes[0] != 0x45) return false;

    const bool fragmented = (bytes[6] & 0x3f) || bytes[7];
    const unsigned length = bytes[2] * 256u + bytes[3];
    const bool unicast = bytes[16] && bytes[16] < 224 && bytes[16] != 127;

    const bool complete = length == bytes.size() && !fragmented;
    const bool supported = unicast && complete;

    if(!supported) return false;

    auto* packet = api.pbuf_alloc(PBUF_RAW, length, PBUF_RAM);

    if(!packet) return false;

    if(api.pbuf_take(packet, bytes.data(), length) != ERR_OK) {
        api.pbuf_free(packet);
        return false;
    }

    return api.ip4_input(packet, &net) == ERR_OK;
}

// The policy may choose the responder interface exactly once for a live claim.
bool Engine::start_responder(uint64_t id) {

    auto it = core_->find(id);

    if(it == core_->flows.end()) return false;

    const bool eligible = it->claimed && it->pcb && it->fd.app >= 0 && !it->outbound;

    if(!eligible || !core_->responder) return false;

    return it->dial(core_->responder->state_->net, core_->pump_buffer);
}

// The socketpair itself is writable even while the SYN is outstanding.
int Engine::take_responder(uint64_t id) {

    auto it = core_->find(id);

    if(it == core_->flows.end() || it->broken()) return -1;

    auto& leg = it->outbound;

    if(!leg || !leg->ready) return -1;

    return std::exchange(leg->fd.app, -1);
}

// Only newly established, live A legs are eligible for handoff.
std::optional<Session> Engine::accept() {

    for(auto& flow : core_->flows) {

        if(flow.claimed || flow.failed) continue;

        flow.claimed = true;
        return flow.session;
    }

    return std::nullopt;
}

// Cancel both legs if a route has already been selected.
bool Engine::cancel(uint64_t id) {

    auto it = core_->find(id);

    if(it == core_->flows.end()) return false;

    core_->flows.erase(it);
    return true;
}

// Once the proxy owns a duplicate, retaining the original would mask EOF
// when the proxy closes. A stale claim cannot release a recycled descriptor.
bool Engine::release_original(uint64_t id) {

    auto it = core_->find(id);

    if(it == core_->flows.end()) return false;

    const bool live = it->claimed && !it->broken() && it->fd.app >= 0;

    if(!live) return false;

    close(std::exchange(it->fd.app, -1));
    return true;
}

// Advance timers and the client socketpair on the lwIP owner thread.
void Engine::step() {

    core_->api.sys_check_timeouts();

    for(auto& flow : core_->flows) {
        if(flow.broken() || !flow.claimed) continue;

        flow.deliver();
        flow.transmit();

        if(flow.outbound && flow.outbound->ready && !flow.failed) {
            flow.outbound->deliver();
            flow.outbound->transmit();
        }
    }

    core_->flows.remove_if([this](const Flow& flow) {
        const bool broken = flow.broken();
        const bool client_done = flow.local_fin && flow.eof_sent;
        const bool server_done = !flow.outbound || (flow.outbound->local_fin && flow.outbound->eof_sent);

        if(broken) ++core_->errors;

        return broken || (client_done && server_done);
    });
}

std::size_t Engine::active() const { return core_->flows.size(); }
unsigned Engine::failures() const { return core_->errors; }

}
