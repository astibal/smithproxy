/* Exercise the patched lwIP directly, independently of VTCP's IPv4 adapter. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/inet_chksum.h"
#include "lwip/priv/tcp_priv.h"

static struct netif nic;
static struct tcp_pcb *flows[10];
static unsigned count;

/* Every connection has identical ports and sequence numbers. Only its
 * addresses distinguish it from the other established connections. */
static void add_flow(ip_addr_t remote, ip_addr_t local)
{
    struct tcp_pcb *pcb = tcp_new_ip_type(IP_GET_TYPE(&local));
    assert(pcb);

    pcb->state = ESTABLISHED;
    pcb->remote_ip = remote;
    pcb->local_ip = local;
    pcb->remote_port = 40000;
    pcb->local_port = 8080;
    pcb->rcv_nxt = 101;
    pcb->lastack = pcb->snd_nxt = 201;
    pcb->snd_wnd = 16384;

    tcp_bind_netif(pcb, &nic);
    TCP_REG_ACTIVE(pcb);
    flows[count++] = pcb;
}

/* Vary each 32-bit word independently on both sides of the tuple. */
static void populate(void)
{
    ip_addr_t src, dst;
    count = 0;

#if LWIP_IPV4
    IP_ADDR4(&src, 198, 51, 100, 7);
    IP_ADDR4(&dst, 192, 0, 2, 1);
    netif_set_ipaddr(&nic, ip_2_ip4(&dst));
    add_flow(src, dst);
#endif

#if LWIP_IPV6
    IP_ADDR6(&src, lwip_htonl(0x20010db8), 0, 0, lwip_htonl(7));
    IP_ADDR6(&dst, lwip_htonl(0x20010db8), 0, 0, lwip_htonl(1));

    for (unsigned i = 0; i <= 4; ++i) {
        ip_addr_t local = dst;
        ip_addr_t remote = src;

        if (i) {
            ip_2_ip6(&local)->addr[i - 1] ^= lwip_htonl(2);
            ip_2_ip6(&remote)->addr[i - 1] ^= lwip_htonl(2);
            add_flow(remote, dst);
        }

        netif_ip6_addr_set(&nic, i + 1, ip_2_ip6(&local));
        netif_ip6_addr_set_state(&nic, i + 1, IP6_ADDR_PREFERRED);
        add_flow(src, local);
    }
#endif
}

/* Wrap a TCP ACK in a minimal IP header with valid checksums. */
static void feed(struct tcp_pcb *pcb)
{
    const ip_addr_t *src = &pcb->remote_ip;
    const ip_addr_t *dst = &pcb->local_ip;
    unsigned char bytes[60] = {0};
    unsigned offset = 0;
    u16_t sum;

#if LWIP_IPV4
    if (IP_IS_V4(src)) {
        offset = 20;
        bytes[0] = 0x45;
        bytes[3] = 40;
        bytes[8] = 64;
        bytes[9] = IP_PROTO_TCP;
        memcpy(bytes + 12, ip_2_ip4(src), 4);
        memcpy(bytes + 16, ip_2_ip4(dst), 4);
        sum = inet_chksum(bytes, 20);
        memcpy(bytes + 10, &sum, 2);
    }
#endif
#if LWIP_IPV6
    if (IP_IS_V6(src)) {
        offset = 40;
        bytes[0] = 0x60;
        bytes[5] = 20;
        bytes[6] = IP_PROTO_TCP;
        bytes[7] = 64;
        memcpy(bytes + 8, ip_2_ip6(src)->addr, 16);
        memcpy(bytes + 24, ip_2_ip6(dst)->addr, 16);
    }
#endif

    unsigned char *tcp = bytes + offset;
    tcp[0] = 40000 >> 8;
    tcp[1] = 40000 & 255;
    tcp[2] = 8080 >> 8;
    tcp[3] = 8080 & 255;
    tcp[7] = 101;
    tcp[11] = 201;
    tcp[12] = 0x50;
    tcp[13] = TCP_ACK;
    tcp[14] = 64;

    struct pbuf view = {0};
    view.payload = tcp;
    view.len = view.tot_len = 20;
    sum = ip_chksum_pseudo(&view, IP_PROTO_TCP, 20, src, dst);
    memcpy(tcp + 16, &sum, 2);

    /* Each valid ACK refreshes exactly the expected connection's timer. */
    struct pbuf *packet = pbuf_alloc(PBUF_RAW, offset + 20, PBUF_RAM);
    assert(packet);
    assert(pbuf_take(packet, bytes, offset + 20) == ERR_OK);
    ++tcp_ticks;
    assert(ip_input(packet, &nic) == ERR_OK);
    assert(pcb->tmr == tcp_ticks);
}

static err_t setup(struct netif *net)
{
    net->mtu = 1500;
    return ERR_OK;
}

/* Reuse all tuples after removing both cached and uncached PCBs. */
int main(void)
{
    lwip_init();
    assert(netif_add_noaddr(&nic, NULL, setup, ip_input));
    netif_set_up(&nic);
    netif_set_link_up(&nic);

    for (unsigned round = 0; round < 2; ++round) {
        populate();

        while (count) {
            for (unsigned i = 0; i < count; ++i) {
                feed(flows[i]);
                feed(flows[i]);
            }

            unsigned victim = round ? 0 : count - 1;
            tcp_abandon(flows[victim], 0);
            --count;
            flows[victim] = flows[count];
        }

        assert(!tcp_active_pcbs);
    }

    netif_remove(&nic);
    puts("PASS");
    return 0;
}
