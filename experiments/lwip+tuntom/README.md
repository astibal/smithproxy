# Tuntom ingress to a TCP server through Smithproxy

Start with `run_exchange()` in [example.cpp](example.cpp). In the default mode only the tunnel client
is scripted. The responder is an IPv4 TCP listener on an ephemeral loopback
port. Both ends run in the same process, without a TUN device or external traffic.

```text
client <-> Tuntom V5 <-> lwIP <-> socketpair <-> MitmProxy <-> TCPCom <-> TCP server
           in memory             AF_UNIX                      kernel     127.0.0.1
```

1. The tunnel uses fresh per-direction keys for the test. The receive path
   decodes DATA, checks the replay window and reassembles the IP packet.
2. lwIP completes the client handshake and hands the original tuple to
   `PacketFactory`. The pending proxy has no outbound socket. The demo owner
   explicitly maps the test destination to the listener before calling
   `baseHostCX::connect()`. This mapping is local to the example.
3. `TCPCom` checks connection completion before the master takes both hosts.
   The proxy owns the client stream duplicate and the kernel TCP socket.
   The engine releases the original stream descriptor so it cannot hide EOF.
4. The server accepts and reads `ping` over TCP, then sends `pong`. The client
   verifies the reply bytes and the original IP addresses, TCP ports, sequence
   numbers and checksums after the reverse tunnel traversal.

The admission test covers rejection before connect, descriptor exhaustion
and a real refusal from a bound, non-listening loopback port.

## Adapter boundary

The owner attaches one IP adapter per side. The adapter must outlive the
engine. All calls run on the engine thread. A responder adapter is only
needed for the symmetric route. The default route uses a kernel TCP socket.

```cpp
vtcp::Engine engine(port);
auto& link = engine.attach(adapter);
vtcp::PacketFactory factory(engine);

// In the owner's loop, after decoding the transport:
for (const auto& packet : batch)
    link.input(packet);

engine.step();  // also on idle timer ticks
while (auto pending = factory.accept())
    admit(std::move(pending));

if (!link.flush())
    schedule_retry();
```

Here `admit` and `schedule_retry` are owner actions. Run the flush even
without input and for each attached interface. A false result leaves the
unsent suffix on the interface. An adapter may move buffers from the accepted
prefix only. It must not re-enter VTCP, change the vector size or retain
references. A single queue holds at most 512 packets. The existing L3 path
accepts complete IPv4 TCP packets up to the configured MTU (68–1500 bytes).
Ethernet is reserved and rejected until L2 support is implemented.

The test-only `TuntomAdapter` in [tests/tunnel.hpp](tests/tunnel.hpp) wraps
both ends of an in-memory V5 link. Its scripted peer is not part of VTCP.
Run `./run-tests.sh tcp adapter` for partial batches and `./run-tests.sh mitm admission`
for multiple pending proxies on one interface.

## Run

Use a Smithproxy checkout with its submodules and normal build dependencies,
CMake 3.20+, a C++20 capable GCC, gcov, patch, Python 3, OpenSSL 3 CLI, and two local source trees.
The repository roots used for development are lwIP at
`a33328d0ee94ad4d4656dcf80cc60b83cba941e2` and Tuntom at
`62516bd05175270bcb1c729fe3cc3d92e5de9df7`.

```sh
export LWIP_SOURCE=/path/to/lwip
export TUNTOM_SOURCE=/path/to/tuntom
./experiments/lwip+tuntom/run-tests.sh mitm exchange
./experiments/lwip+tuntom/run-tests.sh mitm admission
./experiments/lwip+tuntom/run-tests.sh tcp loss
./experiments/lwip+tuntom/run-tests.sh all
```

The script selects an isolated CMake build via `CMAKE_PROJECT_smithproxy_INCLUDE`.
It reuses the service target's sources except for its main. The proxy uses the
parent build's dialect and the packet engine uses C++20. The experiment
patches build-local copies only. The supplied lwIP tree stays untouched.
No changes to the daemon, submodules, install rules or normal build are needed.

## Local lwIP patches

- [ip4.patch](stack/ip4.patch) accepts routed IPv4 TCP destinations on the
  dedicated experimental stack. This patch is required for transparent ingress.
- [pcb-index.patch](stack/pcb-index.patch) optionally indexes active TCP
  connections in IPv4, IPv6 and dual-stack lwIP builds. It leaves listener and TIME_WAIT lookups unchanged. Each bucket
  points to the first PCB in a contiguous run of the existing active list or
  is NULL. A single last-hit cache precedes the lookup. The index adds no
  fields to tcp_pcb. The default 128 buckets plus one pointer cost 1,032 bytes
  per stack on a 64-bit target.

Use a power of two for VTCP_PCB_BUCKETS. Zero builds the unmodified TCP
sources. One forces all active connections to collide. The index test opens
32 connections, resets them in different orders, checks each surviving
stream and reuses the same tuples.

```sh
VTCP_PCB_BUCKETS=0 ./run-tests.sh all
VTCP_PCB_BUCKETS=1 ./run-tests.sh tcp index
./run-tests.sh all
VTCP_ISOLATED=ON ./run-tests.sh all
```

The index uses a local tuple mixer. IPv4 retains its original 32-bit key.
IPv6 folds all four address words in order for each endpoint. The multiplier
is [XXH_PRIME32_1](https://github.com/Cyan4973/xxHash/blob/v0.8.2/xxhash.h#L2406).
The final mixing step uses the first three operations of
[MurmurHash3 fmix32](https://github.com/aappleby/smhasher/blob/master/src/MurmurHash3.cpp#L65-L67).
Only the full tuple and interface comparison can confirm a match.

Run `./tests/pcb/run.sh` from this directory with LWIP_SOURCE set to check
the index alone under ASan and UBSan. It feeds checksummed TCP ACKs to
pre-established PCBs for IPv4, IPv6 and both families together. It tests
one bucket and 128 buckets, removes PCBs and reuses their tuples. This
standalone test uses local IP destinations. The routed ingress patch and
the VTCP adapter still process IPv4 TCP only.

When updating lwIP, review every active PCB insertion, unlink, tuple change
and timer expiry. The index relies on stable tuples and contiguous runs,
so the original global move-to-front lookup must stay disabled while indexed.
Check both patches separately against the new revision and rerun the matrix
above. Keep these patches independent for upstream review.

## Two routes and timing

```sh
./experiments/lwip+tuntom/run-tests.sh mitm symmetric
./experiments/lwip+tuntom/run-tests.sh bench exchange
./experiments/lwip+tuntom/run-tests.sh bench symmetric
```

The functional suite includes both routes. In symmetric mode the owner starts
a second lwIP leg with its own socketpair and a scripted Tuntom peer instead
of the loopback server. Both legs share one lwIP instance.

Run `bench` without a selector for both routes. Each Release run disables
coverage, warms one established connection for 500 exchanges and times 10,000
sequential ping/pong exchanges (4 bytes each way), including frame processing
and validation. Output gives p50, p95, p99 and max RTT in microseconds.
Setup, handshakes and teardown are excluded. This measures the local harness.
A comparison against TUN would need a separate baseline with the same peers.

## TLS and upload

```sh
./experiments/lwip+tuntom/run-tests.sh bulk
./experiments/lwip+tuntom/run-tests.sh mitm tls
./experiments/lwip+tuntom/run-tests.sh mitm tls-symmetric
./experiments/lwip+tuntom/run-tests.sh tls-bench
```

All benchmarks accept an optional route selector (`exchange` or `symmetric`).
The bulk test uploads 16,384 numbered 1,400-byte blocks after 512 warmups.
It checks each block before sending the next one, with no application echo.
This is single-flow application goodput including the scripted peer and
validation overhead. It does not measure a saturated link.

TLS tests use a fresh temporary CA and a separate upstream certificate.
The client verifies endpoint.test, both SSLMitmCom instances must agree on
SNI, and the proxy checks trust and hostname on the upstream leg. Public CT
checks are disabled only for this private fixture. The test verifies both
cleartext messages inside MitmProxy before forwarding them. The real server
uses SSL_set_fd on its accepted TCP socket. Scripted peers use memory BIOs.
The TLS benchmark times the same 4+4 bytes after both handshakes, including
the nonblocking TLS pump. Its difference from plain RTT includes harness
overhead. This fixture assumes small, complete application writes.

## Boundaries

- The demo uses Tuntom ProtocolV5 with established test keys and complete DATA
  frames. No UDP transport, session negotiation, routing, switch or TUN.
- One lwIP NO_SYS engine on the owner thread, one routing domain, TCP port 8080,
  unfragmented IPv4 without options, MTU 1500, at most 64 accepted flows.
- Plain TCP or explicitly selected TLS inspection inside the encrypted tunnel.
  The master owns the proxy, but the example drives callbacks synchronously.
  It stops after the reply. The separate TCP tests exercise FIN, RST, loss,
  pressure, partial writes, early data and allocation limits.
- The demo grants one explicit connection. A real integration still needs a
  session owner, policy, polling, timers and an outbound routing decision.

## Asymmetric goodput

Run `./experiments/lwip+tuntom/run-tests.sh asymmetric` for both directions
with and without TLS inspection. Select one with `bulk`, `download`,
`tls-upload` or `tls-download`. Upload starts at the tunnel client.
Download starts at the loopback server. Each run uses one direction at a time.
CPU seconds (user and kernel) include both peers and Smithproxy in one process.

For an isolated control, prefix the command with `VTCP_RAW_CONTROL=1`.
Unset the variable for normal measurements. When present it skips the V5
codec, replay window and reassembly in the scripted tunnel fixture only.
The checksummed IP/TCP packets still pass through lwIP and the proxy.

## Continuous TCP with iperf3 (Linux only)

Build the Release fixture with `./run-tests.sh bulk exchange` from this
directory. The runner needs iproute2, iperf3, /dev/net/tun and permission
to create an isolated network namespace. Set IPERF3 to select a binary.

```sh
demo=../../build-lwip-bench/mitm_demo
./tests/iperf.sh "$demo" v5 up 5
./tests/iperf.sh "$demo" v5 down 5
```

The runner creates a private network namespace for each measurement.
The kernel client sends IPv4 TCP to 203.0.113.9:8080 through a temporary TUN.
The demo handles both control and data connections, driving up to 32 packets
per iteration. Each IP packet passes through a local V5 encode/decode pair.
PacketFactory hands off both flows to MitmProxy with a fixed TCP destination
of 127.0.0.1:5201. No TLS or external network. The TUN exists solely to
connect an unmodified iperf client to the buffer API.

Use `raw` instead of `v5` to skip V5 but retain TUN, lwIP and Smithproxy.
Use `direct` for plain loopback. Compare sum_received.bits_per_second from
stdout JSON. Stderr includes TUN read/write counts (including empty reads),
flow count and client resets. The counter interval starts at the first
control packet, ending after the server exits. Inspect any engine errors
against the data port and timestamps before interpreting results.

Use `mtu1500` for direct IPv4/UDP transport with a simulated 1,500-byte
outer MTU. The compact DATA header permits 1,447 bytes of inner payload.
Larger packets use the Tuntom fragment planner and an independent V5 frame
per fragment. The receiver checks the complete packet against the original.
The `splits` counter counts logical packets that required fragmentation.
Mode `v5` deliberately assumes a large enough outer MTU for a single frame.
Both modes operate in memory without a physical UDP socket.

## Per-engine lwIP isolation (Linux with glibc)

Use the same source trees and test script as above. Static linking stays the
default. Select the isolated build explicitly on each invocation.

```sh
VTCP_ISOLATED=ON ./experiments/lwip+tuntom/run-tests.sh all
VTCP_ISOLATED=ON ./experiments/lwip+tuntom/run-tests.sh tcp isolation
```

The CMake switch builds lwIP and its monotonic clock as a C shared object.
Each Engine owns a new loader namespace via dlmopen(LM_ID_NEWLM). The C++
wrapper resolves the functions once from an absolute build-tree path.
Keep the library and executable from the same build together. lwIP structs
and compile-time options form part of this private ABI. A missing library
or symbol fails construction without falling back to process-global state.

C++ objects, socketpairs, Smithproxy and OpenSSL stay in the host. The owner
thread enters lwIP synchronously. Each callback uses the binding belonging
to its own Core or Leg. During teardown the binding outlives all callbacks,
PCBs owned by the engine and network interfaces.

The isolation test starts four threads using identical TCP tuples and ISNs.
Each verifies its own stream. One peer resets while the remaining three
verify replies. Four rounds recreate the worker group in the same process.
This tests engine isolation, not concurrent Smithproxy scheduling or
unlimited reloads. Namespace and static TLS resources are finite. Long-term
memory usage under repeated unloading still needs separate measurement.
