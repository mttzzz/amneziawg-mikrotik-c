/* Server fallback (AWG_FALLBACK): what counts as ours, and the flows that carry
 * the rest to a backend. The flows run on real loopback sockets, driven turn by
 * turn through fb_step() instead of the thread, so every outcome is exact. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "test.h"
#include "transform.h"
#include "blake2s.h"
#include "chacha20.h"
#include "proxy.h"
#include "fallback.h"
#include "log.h"

static void write32_le(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

/* ---- classification ---- */

/* A hub: wide H ranges, so a stranger's bytes land in them by chance, and every
 * S odd on purpose. */
static void hub_config(awg_config_t *cfg, int hp, int rt) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = AWG_MODE_SERVER;
    cfg->s1 = 113; cfg->s2 = 57; cfg->s3 = 33; cfg->s4 = 23;
    cfg->h1 = (hrange_t){1000000000u, 1500000000u};
    cfg->h2 = (hrange_t){1600000000u, 2100000000u};
    cfg->h3 = (hrange_t){2200000000u, 2700000000u};
    cfg->h4 = (hrange_t){2800000000u, 4000000000u};
    for (int i = 0; i < 32; i++) cfg->server_pub[i] = (uint8_t)(i * 3 + 5);
    if (hp) {
        for (int i = 0; i < 32; i++) cfg->hp_key[i] = (uint8_t)(i * 7 + 1);
        cfg->hp_on = 1;
    }
    cfg->rt = rt;
    config_compute(cfg);
}

/* What a client's proxy puts on the wire for one WireGuard message. */
static int client_wire(const awg_config_t *cfg, uint8_t *out_buf, uint32_t type, int size,
                       uint32_t recv_at4, uint32_t recv_at8) {
    uint8_t buf[AWG_PACKET_HEADROOM + AWG_PACKET_BUF_SIZE];
    uint8_t *data = buf + AWG_PACKET_HEADROOM;
    memset(buf, 0, sizeof(buf));
    for (int i = 0; i < size; i++) data[i] = (uint8_t)(i * 31 + 7);
    write32_le(data, type);
    write32_le(data + 4, recv_at4);
    if (size >= 12) write32_le(data + 8, recv_at8);
    int out_len, junk;
    uint8_t *out = transform_outbound_with_mac1(buf, AWG_PACKET_HEADROOM, size, cfg,
                                                cfg->mac1key_server, 0xC0FFEE, &out_len, &junk);
    memcpy(out_buf, out, (size_t)out_len);
    return out_len;
}

static void test_probe_accepts_a_valid_initiation(void) {
    for (int hp = 0; hp < 2; hp++) {
        for (int rt = 0; rt < 2; rt++) {
            awg_config_t cfg;
            hub_config(&cfg, hp, rt);
            awg_window_note(&cfg, 1200);
            uint8_t pkt[AWG_PACKET_BUF_SIZE];
            int n = client_wire(&cfg, pkt, WG_HANDSHAKE_INIT, WG_INIT_SIZE, 0x1234, 0);
            awg_probe_t pb;
            awg_probe_inbound(&cfg, &cfg.profiles[0], pkt, n, NULL, &pb);
            ASSERT_EQ(pb.init, 1);
        }
    }
}

/* The MAC1 is what makes it a valid initiation: with wide ranges the size and
 * the type pass by chance, and a client's datagrams are never given away. */
static void test_probe_rejects_what_only_looks_like_one(void) {
    for (int hp = 0; hp < 2; hp++) {
        awg_config_t cfg;
        hub_config(&cfg, hp, 1);
        awg_window_note(&cfg, 1200);
        uint8_t pkt[AWG_PACKET_BUF_SIZE];
        int n = client_wire(&cfg, pkt, WG_HANDSHAKE_INIT, WG_INIT_SIZE, 0x1234, 0);
        awg_probe_t pb;
        pkt[cfg.s1 + 120] ^= 0x01;   /* a bit of MAC1 */
        awg_probe_inbound(&cfg, &cfg.profiles[0], pkt, n, NULL, &pb);
        ASSERT_EQ(pb.init, 0);

        /* Random datagrams of every length that could be an initiation. */
        uint32_t seed = 0x9E3779B9u;
        int looked = 0;
        for (int i = 0; i < 4000; i++) {
            int len = cfg.init_total + (int)((seed = seed * 1664525u + 1013904223u) >> 24) % 600;
            for (int k = 0; k < len; k++) pkt[k] = (uint8_t)((seed = seed * 1664525u + 1013904223u) >> 24);
            awg_probe_inbound(&cfg, &cfg.profiles[0], pkt, len, NULL, &pb);
            ASSERT_EQ(pb.init, 0);
            looked += pb.nridx > 0;
        }
        ASSERT(looked > 0);   /* the ranges do catch them as transport: only the index can tell */
    }
}

static void test_probe_reads_the_receiver_index(void) {
    for (int hp = 0; hp < 2; hp++) {
        awg_config_t cfg;
        hub_config(&cfg, hp, 1);
        awg_window_note(&cfg, 1200);
        uint8_t pkt[AWG_PACKET_BUF_SIZE];
        awg_probe_t pb;

        int n = client_wire(&cfg, pkt, WG_TRANSPORT_DATA, 96, 0xAABBCCDDu, 0);
        awg_probe_inbound(&cfg, &cfg.profiles[0], pkt, n, NULL, &pb);
        ASSERT(pb.nridx >= 1);
        ASSERT_EQ(pb.ridx[0], 0xAABBCCDDu);

        /* A response carries it after the sender index, a cookie reply right there. */
        n = client_wire(&cfg, pkt, WG_HANDSHAKE_RESPONSE, WG_RESP_SIZE, 0x1111, 0x55667788u);
        awg_probe_inbound(&cfg, &cfg.profiles[0], pkt, n, NULL, &pb);
        int found = 0;
        for (int i = 0; i < pb.nridx; i++) found |= pb.ridx[i] == 0x55667788u;
        ASSERT(found);

        n = client_wire(&cfg, pkt, WG_COOKIE_REPLY, WG_COOKIE_SIZE, 0x99AABBCCu, 0);
        awg_probe_inbound(&cfg, &cfg.profiles[0], pkt, n, NULL, &pb);
        found = 0;
        for (int i = 0; i < pb.nridx; i++) found |= pb.ridx[i] == 0x99AABBCCu;
        ASSERT(found);
    }
}

static void test_probe_leaves_the_datagram_alone(void) {
    awg_config_t cfg;
    hub_config(&cfg, 1, 1);
    awg_window_note(&cfg, 1200);
    uint8_t pkt[AWG_PACKET_BUF_SIZE], copy[AWG_PACKET_BUF_SIZE];
    int n = client_wire(&cfg, pkt, WG_HANDSHAKE_INIT, WG_INIT_SIZE, 0x1234, 0);
    memcpy(copy, pkt, (size_t)n);
    awg_probe_t pb;
    awg_probe_inbound(&cfg, &cfg.profiles[0], pkt, n, NULL, &pb);
    ASSERT_MEM_EQ(pkt, copy, n);
}

static void test_quic_initial_detection(void) {
    uint8_t initial[1200] = { 0xC3, 0x00, 0x00, 0x00, 0x01, 0x08 };
    ASSERT(fb_quic_initial(initial, sizeof(initial)));
    uint8_t handshake[64] = { 0xE3, 0x00, 0x00, 0x00, 0x01 };   /* long header, type Handshake */
    ASSERT(!fb_quic_initial(handshake, sizeof(handshake)));
    uint8_t v2[64] = { 0xC3, 0x6b, 0x33, 0x43, 0xcf };
    ASSERT(!fb_quic_initial(v2, sizeof(v2)));
    uint8_t shortHdr[64] = { 0x43, 0x00, 0x00, 0x00, 0x01 };
    ASSERT(!fb_quic_initial(shortHdr, sizeof(shortHdr)));
    ASSERT(!fb_quic_initial(initial, 4));
}

/* ---- the table of clients ---- */

typedef struct {
    proxy_t *p;
    awg_config_t cfg;
    int listen_fd, backend_fd;
    cliaddr_t listen_addr;
    char target[32];
} rig_t;

static cliaddr_t addr_of(int fd) {
    cliaddr_t a;
    memset(&a, 0, sizeof(a));
    socklen_t l = sizeof(a.v4);
    getsockname(fd, &a.sa, &l);
    return a;
}

static cliaddr_t fake_addr(uint16_t port) {
    cliaddr_t a;
    memset(&a, 0, sizeof(a));
    a.v4.sin_family = AF_INET;
    a.v4.sin_port = htons(port);
    a.v4.sin_addr.s_addr = htonl(0x0A000001u);
    return a;
}

static int udp_bound(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) return -1;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

static int rig_start(rig_t *r, int max, int idle) {
    memset(r, 0, sizeof(*r));
    g_log_level = LOG_NONE;
    r->p = (proxy_t *)calloc(1, sizeof(proxy_t));
    r->backend_fd = udp_bound();
    r->listen_fd = udp_bound();
    if (!r->p || r->backend_fd < 0 || r->listen_fd < 0) return -1;
    cliaddr_t be = addr_of(r->backend_fd);
    snprintf(r->target, sizeof(r->target), "127.0.0.1:%u", (unsigned)ntohs(be.v4.sin_port));
    r->listen_addr = addr_of(r->listen_fd);
    r->cfg.mode = AWG_MODE_SERVER;
    r->cfg.fallback = r->target;
    r->cfg.fallback_max = max;
    r->cfg.fallback_idle = idle;
    r->p->cfg = &r->cfg;
    r->p->listen_fd = r->listen_fd;
    r->p->listen_family = AF_INET;
    r->p->listen_addr = r->listen_addr;
    r->p->cli_len = sizeof(struct sockaddr_in);
    return fb_init(r->p);
}

static void rig_stop(rig_t *r) {
    fb_free(r->p);
    close(r->listen_fd);
    close(r->backend_fd);
    free(r->p);
}

/* One datagram from src, through the ring and one turn of the thread. */
static void relay(rig_t *r, const cliaddr_t *src, const char *msg) {
    fb_relay(r->p, src, (const uint8_t *)msg, (int)strlen(msg));
    fb_kick(r->p);
    fb_step(r->p, 200);
}

static void test_known_follows_the_session(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 60), 0);
    cliaddr_t a = fake_addr(4000), b = fake_addr(4001);
    ASSERT(!fb_known(r.p, &a));
    session_entry_t *e = session_put_prof(r.p, 77, &a, 0);
    fb_known_note(r.p, &a, e);
    ASSERT(fb_known(r.p, &a));
    ASSERT(!fb_known(r.p, &b));

    /* The client moved: the session carries the new address, the old one is not a client. */
    e->addr = b;
    ASSERT(!fb_known(r.p, &a));
    ASSERT(!fb_known(r.p, &b));      /* until the move is noted */
    fb_known_note(r.p, &b, e);
    ASSERT(fb_known(r.p, &b));

    /* The session went away. */
    atomic_store(&e->valid, 0);
    ASSERT(!fb_known(r.p, &b));
    rig_stop(&r);
}

static void test_many_clients_stay_known(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 60), 0);
    for (int i = 0; i < 300; i++) {
        cliaddr_t a = fake_addr((uint16_t)(5000 + i));
        fb_known_note(r.p, &a, session_put_prof(r.p, (uint32_t)(1000 + i * 7), &a, 0));
    }
    for (int i = 0; i < 300; i++) {
        cliaddr_t a = fake_addr((uint16_t)(5000 + i));
        ASSERT(fb_known(r.p, &a));
    }
    rig_stop(&r);
}

/* ---- the flows ---- */

static void test_strangers_get_the_backend_and_its_answers(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 60), 0);
    int s = udp_bound();
    cliaddr_t src = addr_of(s);
    relay(&r, &src, "client hello");

    char buf[2048];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ssize_t n = recvfrom(r.backend_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
    ASSERT_EQ(n, 12);
    ASSERT_MEM_EQ(buf, "client hello", 12);

    /* Whatever the backend says to that flow reaches the stranger from the listening port. */
    const char *reply = "server hello";
    sendto(r.backend_fd, reply, strlen(reply), 0, (struct sockaddr *)&from, fl);
    fb_step(r.p, 200);
    struct sockaddr_in via;
    socklen_t vl = sizeof(via);
    n = recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&via, &vl);
    ASSERT_EQ(n, 12);
    ASSERT_MEM_EQ(buf, "server hello", 12);
    ASSERT_EQ(via.sin_port, r.listen_addr.v4.sin_port);

    /* A second datagram of the same source reuses the flow: same backend-side port. */
    relay(&r, &src, "more");
    struct sockaddr_in from2;
    fl = sizeof(from2);
    n = recvfrom(r.backend_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from2, &fl);
    ASSERT_EQ(n, 4);
    ASSERT_EQ(from2.sin_port, from.sin_port);

    fb_stats_t st;
    fb_stats(r.p, &st);
    ASSERT_EQ(st.opened, 1u);
    ASSERT_EQ(st.open, 1u);
    ASSERT_EQ(st.to_dgrams, 2u);
    ASSERT_EQ(st.from_dgrams, 1u);
    ASSERT_EQ(st.from_bytes, 12u);
    close(s);
    rig_stop(&r);
}

static void test_flows_stay_within_the_limit(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 4, 60), 0);
    for (int i = 0; i < 10; i++) {
        cliaddr_t a = fake_addr((uint16_t)(6000 + i));
        relay(&r, &a, "x");
    }
    fb_stats_t st;
    fb_stats(r.p, &st);
    ASSERT_EQ(st.opened, 10u);
    ASSERT_EQ(st.evicted, 6u);
    ASSERT_EQ(st.open, 4u);

    /* The newest are still there, the oldest were pushed out. */
    cliaddr_t newest = fake_addr(6009), oldest = fake_addr(6000);
    relay(&r, &newest, "x");
    fb_stats(r.p, &st);
    ASSERT_EQ(st.opened, 10u);
    relay(&r, &oldest, "x");
    fb_stats(r.p, &st);
    ASSERT_EQ(st.opened, 11u);
    ASSERT_EQ(st.open, 4u);
    rig_stop(&r);
}

/* A flow that was used is the one that stays: the least recently active goes. */
static void test_eviction_takes_the_least_recent(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 3, 60), 0);
    cliaddr_t a = fake_addr(7000), b = fake_addr(7001), c = fake_addr(7002), d = fake_addr(7003);
    relay(&r, &a, "x");
    relay(&r, &b, "x");
    relay(&r, &c, "x");
    relay(&r, &a, "x");           /* a is warm again, b is the oldest */
    relay(&r, &d, "x");           /* pushes b out */
    fb_stats_t st;
    fb_stats(r.p, &st);
    ASSERT_EQ(st.opened, 4u);
    relay(&r, &a, "x");
    relay(&r, &c, "x");
    relay(&r, &d, "x");
    fb_stats(r.p, &st);
    ASSERT_EQ(st.opened, 4u);     /* a, c, d kept their flows */
    relay(&r, &b, "x");
    fb_stats(r.p, &st);
    ASSERT_EQ(st.opened, 5u);     /* b did not */
    rig_stop(&r);
}

static void test_quiet_flows_close(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 1), 0);
    cliaddr_t a = fake_addr(7100);
    relay(&r, &a, "x");
    fb_stats_t st;
    fb_stats(r.p, &st);
    ASSERT_EQ(st.open, 1u);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    fb_step(r.p, 3000);           /* returns when the flow is due to close */
    clock_gettime(CLOCK_MONOTONIC, &t1);
    fb_stats(r.p, &st);
    ASSERT_EQ(st.open, 0u);
    ASSERT_EQ(st.expired, 1u);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    ASSERT(ms >= 600 && ms <= 1500);
    rig_stop(&r);
}

/* Traffic in either direction keeps the flow: answers are traffic too. */
static void test_answers_keep_a_flow_open(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 1), 0);
    int s = udp_bound();
    cliaddr_t src = addr_of(s);
    relay(&r, &src, "ping");
    char buf[64];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ASSERT(recvfrom(r.backend_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl) == 4);
    for (int i = 0; i < 4; i++) {
        usleep(400000);
        sendto(r.backend_fd, "pong", 4, 0, (struct sockaddr *)&from, fl);
        fb_step(r.p, 100);
    }
    fb_stats_t st;
    fb_stats(r.p, &st);
    ASSERT_EQ(st.open, 1u);       /* 1.6 s of answers, a 1 s limit */
    ASSERT_EQ(st.expired, 0u);
    close(s);
    rig_stop(&r);
}

/* The source turns into a client: nothing more of it goes to the backend, but
 * the answers to what went before still arrive for a moment. */
static void test_a_new_client_still_hears_the_answers_to_its_decoys(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 60), 0);
    int s = udp_bound();
    cliaddr_t src = addr_of(s);
    relay(&r, &src, "decoy");
    char buf[64];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ASSERT(recvfrom(r.backend_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl) == 5);

    session_entry_t *e = session_put_prof(r.p, 4242, &src, 0);
    fb_known_note(r.p, &src, e);
    fb_kick(r.p);
    fb_step(r.p, 100);
    ASSERT(fb_known(r.p, &src));

    sendto(r.backend_fd, "answer to the decoy", 19, 0, (struct sockaddr *)&from, fl);
    fb_step(r.p, 200);
    ssize_t n = recv(s, buf, sizeof(buf), 0);
    ASSERT_EQ(n, 19);

    fb_stats_t st;
    fb_stats(r.p, &st);
    ASSERT_EQ(st.open, 1u);       /* still draining */
    fb_step(r.p, 2000);           /* ...until its second is up */
    fb_stats(r.p, &st);
    ASSERT_EQ(st.open, 0u);
    ASSERT_EQ(st.handed, 1u);
    ASSERT_EQ(st.expired, 0u);
    close(s);
    rig_stop(&r);
}

/* A full ring costs the newest strangers, never the client turning up. */
static void test_a_flood_cannot_fill_the_ring_for_a_client(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 60), 0);
    cliaddr_t a = fake_addr(8000);
    for (int i = 0; i < 2000; i++) fb_relay(r.p, &a, (const uint8_t *)"flood", 5);
    cliaddr_t c = fake_addr(8001);
    fb_known_note(r.p, &c, session_put_prof(r.p, 9, &c, 0));
    fb_kick(r.p);
    fb_stats_t st;
    fb_stats(r.p, &st);
    ASSERT(st.dropped >= 2000 - 512);
    fb_step(r.p, 200);
    fb_stats(r.p, &st);
    ASSERT_EQ(st.opened, 1u);
    rig_stop(&r);
}

static void test_the_backend_may_not_be_this_proxy(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 60), 0);
    fb_free(r.p);
    snprintf(r.target, sizeof(r.target), "127.0.0.1:%u", (unsigned)ntohs(r.listen_addr.v4.sin_port));
    r.p->listen_addr.v4.sin_addr.s_addr = INADDR_ANY;
    ASSERT_EQ(fb_init(r.p), -1);
    ASSERT(r.p->fb == NULL);

    /* The same port on another host is the point of a fallback, not a loop. */
    snprintf(r.target, sizeof(r.target), "192.0.2.7:%u", (unsigned)ntohs(r.listen_addr.v4.sin_port));
    ASSERT_EQ(fb_init(r.p), 0);
    fb_free(r.p);
    close(r.listen_fd);
    close(r.backend_fd);
    free(r.p);
}

/* A v6 listening socket: sources are v6 (a v4 client would arrive v4-mapped), the backend is v4. */
static void test_ipv6_sources(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 60), 0);
    int s = socket(AF_INET6, SOCK_DGRAM, 0), l6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 a6;
    memset(&a6, 0, sizeof(a6));
    a6.sin6_family = AF_INET6;
    a6.sin6_addr = in6addr_loopback;
    if (s < 0 || l6 < 0 || bind(s, (struct sockaddr *)&a6, sizeof(a6)) < 0 ||
        bind(l6, (struct sockaddr *)&a6, sizeof(a6)) < 0) {   /* no IPv6 loopback here */
        if (s >= 0) close(s);
        if (l6 >= 0) close(l6);
        rig_stop(&r);
        return;
    }
    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    cliaddr_t src, lis;
    memset(&src, 0, sizeof(src));
    memset(&lis, 0, sizeof(lis));
    socklen_t sl = sizeof(src.v6), ll = sizeof(lis.v6);
    getsockname(s, &src.sa, &sl);
    getsockname(l6, &lis.sa, &ll);
    r.p->listen_fd = l6;
    r.p->listen_family = AF_INET6;
    r.p->listen_addr = lis;
    r.p->cli_len = sizeof(struct sockaddr_in6);

    relay(&r, &src, "v6 hello");
    char buf[64];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ASSERT_EQ(recvfrom(r.backend_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl), 8);
    sendto(r.backend_fd, "v6 answer", 9, 0, (struct sockaddr *)&from, fl);
    fb_step(r.p, 200);
    struct sockaddr_in6 via;
    socklen_t vl = sizeof(via);
    ASSERT_EQ(recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&via, &vl), 9);
    ASSERT_EQ(via.sin6_port, lis.v6.sin6_port);

    ASSERT(!fb_known(r.p, &src));
    session_entry_t *e = session_put_prof(r.p, 31, &src, 0);
    fb_known_note(r.p, &src, e);
    ASSERT(fb_known(r.p, &src));
    close(s);
    close(l6);
    r.p->listen_fd = r.listen_fd;
    rig_stop(&r);
}

static void test_server_init_indexes_are_remembered(void) {
    rig_t r;
    ASSERT_EQ(rig_start(&r, 8, 60), 0);
    ASSERT(!fb_server_init_pending(r.p, 0x1234567u));
    fb_note_server_init(r.p, 0x1234567u);
    ASSERT(fb_server_init_pending(r.p, 0x1234567u));
    ASSERT(!fb_server_init_pending(r.p, 0x1234568u));
    ASSERT(!fb_server_init_pending(r.p, 0));
    rig_stop(&r);
}

int main(void) {
    printf("=== fallback tests ===\n");
    RUN_TEST(probe_accepts_a_valid_initiation);
    RUN_TEST(probe_rejects_what_only_looks_like_one);
    RUN_TEST(probe_reads_the_receiver_index);
    RUN_TEST(probe_leaves_the_datagram_alone);
    RUN_TEST(quic_initial_detection);
    RUN_TEST(known_follows_the_session);
    RUN_TEST(many_clients_stay_known);
    RUN_TEST(strangers_get_the_backend_and_its_answers);
    RUN_TEST(flows_stay_within_the_limit);
    RUN_TEST(eviction_takes_the_least_recent);
    RUN_TEST(quiet_flows_close);
    RUN_TEST(answers_keep_a_flow_open);
    RUN_TEST(a_new_client_still_hears_the_answers_to_its_decoys);
    RUN_TEST(a_flood_cannot_fill_the_ring_for_a_client);
    RUN_TEST(the_backend_may_not_be_this_proxy);
    RUN_TEST(ipv6_sources);
    RUN_TEST(server_init_indexes_are_remembered);
    TEST_MAIN_END();
}
