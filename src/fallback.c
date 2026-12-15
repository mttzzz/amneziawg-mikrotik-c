#include "fallback.h"
#include "log.h"
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/socket.h>

/* Datagrams in flight from the c2s thread to this one. A power of two. When it
 * is full the newest foreign datagram is dropped, which for a stranger is what a
 * busy network does anyway; the tunnel never waits on it. */
#define FB_RING_SLOTS     512
#define FB_RING_MASK      (FB_RING_SLOTS - 1)
/* Slots only a client turning up may take: its flow must hand over even when a
 * flood has filled the rest. */
#define FB_RING_RESERVE   16
#define FB_BATCH          32     /* datagrams per sendmmsg/recvmmsg */
#define FB_RX_BUF         2048
#define FB_READ_ROUNDS    4      /* batches taken from one flow per turn, so no flow starves the rest */
#define FB_KNOWN_BITS     12
#define FB_KNOWN_SIZE     (1u << FB_KNOWN_BITS)
#define FB_KNOWN_WAYS     8
#define FB_SRV_INIT_N     16
/* A source that turned into a client has already sent whatever came before its
 * handshake, and the service may still be answering it: a QUIC server takes a
 * few milliseconds, more on a loaded router. Its flow stays open that long for
 * the answers and takes nothing more. */
#define FB_HANDOVER_MS    1000
#define FB_LOG_GAP_MS     1000   /* new-flow lines: about one a second, the rest counted */
#define FB_SUMMARY_MS     300000u
#define FB_RESOLVE_GAP_MS 5000   /* a name that did not resolve is tried again after this */
#define FB_FD_RESERVE     64     /* descriptors the rest of the proxy needs */
#define FB_FLOW_RCVBUF    (1 << 20)   /* what a backend's answers may queue while this thread is elsewhere */
#define FB_EV_WAKE        0xFFFFFFFFu

enum { FB_MSG_DATA = 1, FB_MSG_CLIENT = 2 };
enum { FB_FREE = 0, FB_ACTIVE, FB_DRAINING };
enum { FB_CLOSE_EVICT, FB_CLOSE_IDLE, FB_CLOSE_HANDOVER, FB_CLOSE_SHUTDOWN };

typedef struct {
    uint8_t kind;
    uint16_t len;
    cliaddr_t src;
    uint8_t data[BUF_SIZE];
} fb_msg_t;

/* Source address -> the session slot that made it a client, +1. Validated
 * against the session itself on every lookup, so a session that went away
 * simply stops matching and nothing has to be removed. */
typedef struct {
    uint32_t hash;
    uint16_t slot1;
} fb_known_t;

typedef struct {
    cliaddr_t src;
    int fd;
    uint8_t state;
    uint32_t hash;
    uint32_t hnext;            /* same-bucket chain, flow index + 1 */
    uint32_t prev, next;       /* active: LRU, most recent first; draining: oldest first; free: next */
    uint64_t last_ms;          /* last datagram either way */
    uint64_t drain_until;
    uint64_t to_bytes, from_bytes;
    uint32_t to_dgrams, from_dgrams;
} fb_flow_t;

typedef struct {
    uint64_t at;
    uint32_t suppressed;
} fb_rl_t;

struct awg_fb {
    proxy_t *p;

    struct sockaddr_storage be;
    socklen_t be_len;
    char be_host[256];
    uint16_t be_port;
    int be_ok;
    uint64_t be_try_ms;

    int max;
    uint64_t idle_ms;

    int epfd, efd;

    /* c2s -> this thread. head is written by c2s alone, tail by this thread. */
    fb_msg_t *ring;
    _Atomic uint32_t head, tail;
    uint32_t kick;                     /* c2s: something was pushed since the last kick */
    _Atomic uint32_t ring_full;        /* c2s: datagrams that found the ring full */
    fb_known_t known[FB_KNOWN_SIZE];   /* c2s only */
    _Atomic uint32_t srv_init[FB_SRV_INIT_N];   /* s2c writes, c2s reads */

    /* Everything below is this thread's alone. */
    fb_flow_t *flows;
    uint32_t *buckets;
    uint32_t nbuckets;
    uint32_t nflows;
    uint32_t free_head;
    uint32_t lru_head, lru_tail;
    uint32_t dr_head, dr_tail;

    fb_stats_t st, mark;
    uint64_t mark_at, summary_at;
    fb_rl_t rl_new, rl_client, rl_err;

    struct mmsghdr bm[FB_BATCH];
    struct iovec biov[FB_BATCH];
    struct mmsghdr rm[FB_BATCH];
    struct iovec riov[FB_BATCH];
    uint8_t rbuf[FB_BATCH][FB_RX_BUF];
};

typedef struct awg_fb awg_fb_t;

static uint64_t fb_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint32_t fb_hash(const cliaddr_t *a) {
    uint32_t w[4], h;
    uint16_t port;
    if (a->sa.sa_family == AF_INET6) {
        memcpy(w, &a->v6.sin6_addr, sizeof(w));
        port = a->v6.sin6_port;
    } else {
        w[0] = (uint32_t)a->v4.sin_addr.s_addr;
        w[1] = w[2] = w[3] = 0;
        port = a->v4.sin_port;
    }
    h = w[0] * 0x9E3779B1u;
    h = (h ^ (h >> 15)) + w[1]; h *= 0x85EBCA6Bu;
    h = (h ^ (h >> 13)) + w[2]; h *= 0xC2B2AE35u;
    h = (h ^ (h >> 16)) + w[3]; h *= 0x27D4EB2Fu;
    h = (h ^ (h >> 15)) + port; h *= 0x9E3779B1u;
    return h ^ (h >> 16);
}

/* "1.2.3.4:5" or "[::1]:5". */
static const char *fb_addr_str(const cliaddr_t *a, char *buf, size_t len) {
    char ab[INET6_ADDRSTRLEN];
    int v6 = a->sa.sa_family == AF_INET6;
    if (!inet_ntop(a->sa.sa_family, v6 ? (const void *)&a->v6.sin6_addr : (const void *)&a->v4.sin_addr,
                   ab, sizeof(ab)))
        strcpy(ab, "?");
    snprintf(buf, len, v6 ? "[%s]:%u" : "%s:%u", ab, (unsigned)ntohs(cliaddr_port(a)));
    return buf;
}

int fb_quic_initial(const uint8_t *b, int n) {
    return n >= 7 && (b[0] & 0xF0) == 0xC0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 1;
}

/* One line a second at most; what it held back is counted and told with the
 * next line, or on its own once the second is up (fb_tick). */
static int fb_rl_ok(fb_rl_t *r, uint64_t now, uint32_t *held) {
    if (r->at && now - r->at < FB_LOG_GAP_MS) {
        r->suppressed++;
        return 0;
    }
    *held = r->suppressed;
    r->suppressed = 0;
    r->at = now | 1;
    return 1;
}

/* ---- sources that are clients (c2s thread) ---- */

int fb_known(const proxy_t *p, const cliaddr_t *a) {
    const awg_fb_t *fb = p->fb;
    uint32_t h = fb_hash(a);
    for (uint32_t w = 0; w < FB_KNOWN_WAYS; w++) {
        const fb_known_t *k = &fb->known[(h + w) & (FB_KNOWN_SIZE - 1)];
        if (!k->slot1 || k->hash != h) continue;
        const session_entry_t *s = &p->sessions[k->slot1 - 1];
        if (atomic_load_explicit(&s->valid, memory_order_acquire) && cliaddr_eq(&s->addr, a))
            return 1;
    }
    return 0;
}

static void fb_push_client(awg_fb_t *fb, const cliaddr_t *src) {
    uint32_t head = atomic_load_explicit(&fb->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&fb->tail, memory_order_acquire);
    /* Full to the last slot: the flow, if there is one, lingers until it goes quiet. */
    if (head - tail >= FB_RING_SLOTS) return;
    fb_msg_t *m = &fb->ring[head & FB_RING_MASK];
    m->kind = FB_MSG_CLIENT;
    m->len = 0;
    m->src = *src;
    atomic_store_explicit(&fb->head, head + 1, memory_order_release);
    fb->kick = 1;
}

void fb_known_note(proxy_t *p, const cliaddr_t *a, const session_entry_t *e) {
    awg_fb_t *fb = p->fb;
    uint32_t h = fb_hash(a);
    int was = fb_known(p, a);
    fb_known_t *put = NULL;
    for (uint32_t w = 0; w < FB_KNOWN_WAYS && !put; w++) {
        fb_known_t *k = &fb->known[(h + w) & (FB_KNOWN_SIZE - 1)];
        if (!k->slot1 || k->hash == h) {
            put = k;
        } else {
            /* Another address, if its session still holds it. */
            const session_entry_t *s = &p->sessions[k->slot1 - 1];
            if (!atomic_load_explicit(&s->valid, memory_order_acquire) || fb_hash(&s->addr) != k->hash)
                put = k;
        }
    }
    if (!put) put = &fb->known[h & (FB_KNOWN_SIZE - 1)];
    put->hash = h;
    put->slot1 = (uint16_t)((e - p->sessions) + 1);
    if (!was) fb_push_client(fb, a);
}

void fb_relay(proxy_t *p, const cliaddr_t *src, const uint8_t *pkt, int n) {
    awg_fb_t *fb = p->fb;
    uint32_t head = atomic_load_explicit(&fb->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&fb->tail, memory_order_acquire);
    if (head - tail >= FB_RING_SLOTS - FB_RING_RESERVE) {
        atomic_fetch_add_explicit(&fb->ring_full, 1, memory_order_relaxed);
        return;
    }
    fb_msg_t *m = &fb->ring[head & FB_RING_MASK];
    m->kind = FB_MSG_DATA;
    m->len = (uint16_t)n;
    m->src = *src;
    memcpy(m->data, pkt, (size_t)n);
    atomic_store_explicit(&fb->head, head + 1, memory_order_release);
    fb->kick = 1;
}

void fb_kick(proxy_t *p) {
    awg_fb_t *fb = p->fb;
    if (!fb->kick) return;
    fb->kick = 0;
    uint64_t one = 1;
    if (write(fb->efd, &one, sizeof(one)) < 0) { /* the thread polls its timeouts anyway */ }
}

void fb_note_server_init(proxy_t *p, uint32_t index) {
    atomic_store_explicit(&p->fb->srv_init[index % FB_SRV_INIT_N], index, memory_order_relaxed);
}

int fb_server_init_pending(const proxy_t *p, uint32_t index) {
    return index && atomic_load_explicit(&p->fb->srv_init[index % FB_SRV_INIT_N],
                                         memory_order_relaxed) == index;
}

/* ---- the backend ---- */

static int fb_resolve(awg_fb_t *fb, uint64_t now) {
    if (fb->be_try_ms && now - fb->be_try_ms < FB_RESOLVE_GAP_MS) return 0;
    fb->be_try_ms = now | 1;
    char ps[12];
    snprintf(ps, sizeof(ps), "%u", fb->be_port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    int rc = getaddrinfo(fb->be_host, ps, &hints, &res);
    if (rc != 0 || !res) {
        log_error3("fallback: cannot resolve ", fb->be_host, ", datagrams from strangers are dropped");
        return 0;
    }
    memset(&fb->be, 0, sizeof(fb->be));
    memcpy(&fb->be, res->ai_addr, res->ai_addrlen);
    fb->be_len = res->ai_addrlen;
    freeaddrinfo(res);
    fb->be_ok = 1;
    return 1;
}

/* An address of this host? Only a local one can be bound. */
static int fb_is_local(const struct sockaddr_storage *a, socklen_t len) {
    int fd = socket(a->ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    struct sockaddr_storage b = *a;
    if (b.ss_family == AF_INET6) ((struct sockaddr_in6 *)&b)->sin6_port = 0;
    else ((struct sockaddr_in *)&b)->sin_port = 0;
    int local = bind(fd, (struct sockaddr *)&b, len) == 0;
    close(fd);
    return local;
}

/* Would a datagram sent to the backend arrive at this very proxy? Every
 * stranger would then be relayed to itself again, a new flow each time. */
static int fb_loops_to_listen(const awg_fb_t *fb) {
    const proxy_t *p = fb->p;
    if (ntohs(cliaddr_port(&p->listen_addr)) != fb->be_port) return 0;
    const struct sockaddr_in *b4 = (const struct sockaddr_in *)&fb->be;
    const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)&fb->be;
    if (p->listen_family == AF_INET6) {
        if (IN6_IS_ADDR_UNSPECIFIED(&p->listen_addr.v6.sin6_addr))   /* both families come in */
            return fb_is_local(&fb->be, fb->be_len);
        return fb->be.ss_family == AF_INET6 &&
               memcmp(&b6->sin6_addr, &p->listen_addr.v6.sin6_addr, sizeof(struct in6_addr)) == 0;
    }
    if (p->listen_addr.v4.sin_addr.s_addr == INADDR_ANY)
        return fb->be.ss_family == AF_INET && fb_is_local(&fb->be, fb->be_len);
    return fb->be.ss_family == AF_INET && b4->sin_addr.s_addr == p->listen_addr.v4.sin_addr.s_addr;
}

int fb_init(proxy_t *p) {
    awg_config_t *cfg = p->cfg;
    awg_fb_t *fb = (awg_fb_t *)calloc(1, sizeof(*fb));
    if (!fb) return -1;
    fb->p = p;
    fb->epfd = fb->efd = -1;
    fb->max = cfg->fallback_max > 0 ? cfg->fallback_max : FB_DEFAULT_MAX;
    fb->idle_ms = (uint64_t)(cfg->fallback_idle > 0 ? cfg->fallback_idle : FB_DEFAULT_IDLE) * 1000u;

    if (parse_host_port(cfg->fallback, fb->be_host, sizeof(fb->be_host), &fb->be_port) < 0 ||
        !fb->be_host[0] || !fb->be_port) {
        log_error("AWG_FALLBACK: expected host:port");
        goto fail;
    }
    if (fb_resolve(fb, fb_now()) && fb_loops_to_listen(fb)) {
        log_error("AWG_FALLBACK points at this proxy's own listening address: "
                  "everything relayed would come straight back");
        goto fail;
    }

    /* A flow is a socket: make sure the descriptors are there. */
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rlim_t need = (rlim_t)fb->max + FB_FD_RESERVE;
        if (rl.rlim_cur < need) {
            struct rlimit up = rl;
            up.rlim_cur = need < rl.rlim_max ? need : rl.rlim_max;
            if (setrlimit(RLIMIT_NOFILE, &up) == 0) rl = up;
        }
        if (rl.rlim_cur < need) {
            int fit = rl.rlim_cur > FB_FD_RESERVE + 1 ? (int)(rl.rlim_cur - FB_FD_RESERVE) : 1;
            char a[12], b[12];
            const char *parts[] = { "fallback: only ", u32_to_str(a, (unsigned)rl.rlim_cur),
                " descriptors allowed, AWG_FALLBACK_MAX lowered to ", u32_to_str(b, (unsigned)fit) };
            log_infon(parts, 4);
            fb->max = fit;
        }
    }

    fb->nbuckets = 16;
    while (fb->nbuckets < (uint32_t)fb->max * 2) fb->nbuckets <<= 1;
    fb->flows = (fb_flow_t *)calloc((size_t)fb->max, sizeof(fb_flow_t));
    fb->buckets = (uint32_t *)calloc(fb->nbuckets, sizeof(uint32_t));
    fb->ring = (fb_msg_t *)calloc(FB_RING_SLOTS, sizeof(fb_msg_t));
    if (!fb->flows || !fb->buckets || !fb->ring) goto fail;
    for (int i = 0; i < fb->max; i++) {
        fb->flows[i].fd = -1;
        fb->flows[i].next = i + 1 < fb->max ? (uint32_t)i + 2 : 0;
    }
    fb->free_head = 1;

    fb->epfd = epoll_create1(EPOLL_CLOEXEC);
    fb->efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fb->epfd < 0 || fb->efd < 0) {
        log_error("fallback: epoll or eventfd failed");
        goto fail;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u32 = FB_EV_WAKE;
    epoll_ctl(fb->epfd, EPOLL_CTL_ADD, fb->efd, &ev);

    for (int i = 0; i < FB_BATCH; i++) {
        fb->biov[i].iov_base = NULL;
        fb->bm[i].msg_hdr.msg_iov = &fb->biov[i];
        fb->bm[i].msg_hdr.msg_iovlen = 1;
        fb->riov[i].iov_base = fb->rbuf[i];
        fb->rm[i].msg_hdr.msg_iov = &fb->riov[i];
        fb->rm[i].msg_hdr.msg_iovlen = 1;
    }
    fb->mark_at = fb_now();
    fb->summary_at = fb->mark_at + FB_SUMMARY_MS;
    p->fb = fb;

    if (fb->be_ok) {
        char buf[INET6_ADDRSTRLEN + 8];
        cliaddr_t be;
        memset(&be, 0, sizeof(be));
        memcpy(&be, &fb->be, fb->be_len < sizeof(be) ? fb->be_len : sizeof(be));
        char mx[12], id[12];
        const char *parts[] = { "fallback: strangers go to ", fb_addr_str(&be, buf, sizeof(buf)),
            ", up to ", u32_to_str(mx, (unsigned)fb->max), " flows, closed after ",
            u32_to_str(id, (unsigned)(fb->idle_ms / 1000)), " s of silence" };
        log_infon(parts, 7);
    } else {
        log_info2("fallback: strangers go to ", cfg->fallback);
    }
    return 0;

fail:
    if (fb->epfd >= 0) close(fb->epfd);
    if (fb->efd >= 0) close(fb->efd);
    free(fb->flows);
    free(fb->buckets);
    free(fb->ring);
    free(fb);
    return -1;
}

/* ---- flows (this thread) ---- */

static void list_unlink(awg_fb_t *fb, fb_flow_t *f, uint32_t *head, uint32_t *tail) {
    if (f->prev) fb->flows[f->prev - 1].next = f->next; else *head = f->next;
    if (f->next) fb->flows[f->next - 1].prev = f->prev; else *tail = f->prev;
    f->prev = f->next = 0;
}

static void lru_push_front(awg_fb_t *fb, fb_flow_t *f) {
    uint32_t me = (uint32_t)(f - fb->flows) + 1;
    f->prev = 0;
    f->next = fb->lru_head;
    if (fb->lru_head) fb->flows[fb->lru_head - 1].prev = me; else fb->lru_tail = me;
    fb->lru_head = me;
}

static void dr_push_back(awg_fb_t *fb, fb_flow_t *f) {
    uint32_t me = (uint32_t)(f - fb->flows) + 1;
    f->next = 0;
    f->prev = fb->dr_tail;
    if (fb->dr_tail) fb->flows[fb->dr_tail - 1].next = me; else fb->dr_head = me;
    fb->dr_tail = me;
}

static fb_flow_t *flow_find(awg_fb_t *fb, const cliaddr_t *src, uint32_t h) {
    for (uint32_t i = fb->buckets[h & (fb->nbuckets - 1)]; i; i = fb->flows[i - 1].hnext) {
        fb_flow_t *f = &fb->flows[i - 1];
        if (f->hash == h && cliaddr_eq(&f->src, src)) return f;
    }
    return NULL;
}

static void hash_remove(awg_fb_t *fb, fb_flow_t *f) {
    uint32_t me = (uint32_t)(f - fb->flows) + 1;
    uint32_t *at = &fb->buckets[f->hash & (fb->nbuckets - 1)];
    while (*at && *at != me) at = &fb->flows[*at - 1].hnext;
    if (*at) *at = f->hnext;
    f->hnext = 0;
}

static void flow_touch(awg_fb_t *fb, fb_flow_t *f, uint64_t now) {
    f->last_ms = now;
    if (f->state == FB_ACTIVE && fb->lru_head != (uint32_t)(f - fb->flows) + 1) {
        list_unlink(fb, f, &fb->lru_head, &fb->lru_tail);
        lru_push_front(fb, f);
    }
}

static void flow_close(awg_fb_t *fb, fb_flow_t *f, int why, uint64_t now) {
    if (f->state == FB_ACTIVE) {
        hash_remove(fb, f);
        list_unlink(fb, f, &fb->lru_head, &fb->lru_tail);
    } else if (f->state == FB_DRAINING) {
        list_unlink(fb, f, &fb->dr_head, &fb->dr_tail);
    }
    if (why == FB_CLOSE_HANDOVER) {
        uint32_t held;
        if (g_log_level >= LOG_INFO && fb_rl_ok(&fb->rl_client, now, &held)) {
            char ab[INET6_ADDRSTRLEN + 8], line[200];
            snprintf(line, sizeof(line),
                     "fallback: %s became a client; the backend answered its %u datagrams (%llu B) "
                     "with %u datagrams, %llu B",
                     fb_addr_str(&f->src, ab, sizeof(ab)), (unsigned)f->to_dgrams,
                     (unsigned long long)f->to_bytes, (unsigned)f->from_dgrams,
                     (unsigned long long)f->from_bytes);
            log_info(line);
        }
        fb->st.handed++;
    } else if (why == FB_CLOSE_EVICT) {
        fb->st.evicted++;
    } else if (why == FB_CLOSE_IDLE) {
        fb->st.expired++;
    }
    close(f->fd);
    f->fd = -1;
    f->state = FB_FREE;
    f->next = fb->free_head;
    fb->free_head = (uint32_t)(f - fb->flows) + 1;
    fb->nflows--;
}

/* The slot a newer source takes: the flow quiet for longest, or, when every
 * one is still handing over, the one handing over longest. */
static void flow_evict(awg_fb_t *fb, uint64_t now) {
    uint32_t victim = fb->lru_tail ? fb->lru_tail : fb->dr_head;
    if (victim) flow_close(fb, &fb->flows[victim - 1], FB_CLOSE_EVICT, now);
}

static fb_flow_t *flow_open(awg_fb_t *fb, const cliaddr_t *src, uint32_t h,
                            const uint8_t *first, int n, uint64_t now) {
    uint32_t held;
    if (!fb->be_ok && !fb_resolve(fb, now)) return NULL;
    if (fb->nflows >= (uint32_t)fb->max) flow_evict(fb, now);

    int fd = socket(fb->be.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0 && (errno == EMFILE || errno == ENFILE) && (fb->lru_tail || fb->dr_head)) {
        flow_evict(fb, now);
        fd = socket(fb->be.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    }
    if (fd >= 0) {
        int rb = FB_FLOW_RCVBUF;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rb, sizeof(rb)) < 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
    }
    if (fd >= 0 && connect(fd, (struct sockaddr *)&fb->be, fb->be_len) < 0) {
        int e = errno;
        close(fd);
        fd = -1;
        errno = e;
    }
    if (fd < 0) {
        if (g_log_level >= LOG_ERROR && fb_rl_ok(&fb->rl_err, now, &held))
            log_error2("fallback: cannot open a flow to the backend: ", strerror(errno));
        return NULL;
    }

    uint32_t idx = fb->free_head;
    fb_flow_t *f = &fb->flows[idx - 1];
    fb->free_head = f->next;
    memset(f, 0, sizeof(*f));
    f->src = *src;
    f->fd = fd;
    f->state = FB_ACTIVE;
    f->hash = h;
    f->last_ms = now;
    f->hnext = fb->buckets[h & (fb->nbuckets - 1)];
    fb->buckets[h & (fb->nbuckets - 1)] = idx;
    lru_push_front(fb, f);
    fb->nflows++;
    fb->st.opened++;

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u32 = idx - 1;
    epoll_ctl(fb->epfd, EPOLL_CTL_ADD, fd, &ev);

    if (g_log_level >= LOG_INFO && fb_rl_ok(&fb->rl_new, now, &held)) {
        char ab[INET6_ADDRSTRLEN + 8], line[200];
        int k = snprintf(line, sizeof(line), "fallback: new flow from %s, %d B first datagram, %s",
                         fb_addr_str(src, ab, sizeof(ab)), n,
                         fb_quic_initial(first, n) ? "QUIC v1 Initial" : "not a QUIC Initial");
        if (held && k > 0 && (size_t)k < sizeof(line))
            snprintf(line + k, sizeof(line) - (size_t)k, " (+%u more since the last line)", (unsigned)held);
        log_info(line);
    }
    return f;
}

/* The source is a client now: no more datagrams of its own go to the backend,
 * but the answers to what already went still come back for a moment. */
static void flow_handover(awg_fb_t *fb, const cliaddr_t *src, uint64_t now) {
    fb_flow_t *f = flow_find(fb, src, fb_hash(src));
    if (!f) return;
    hash_remove(fb, f);
    list_unlink(fb, f, &fb->lru_head, &fb->lru_tail);
    f->state = FB_DRAINING;
    f->drain_until = now + FB_HANDOVER_MS;
    dr_push_back(fb, f);
}

/* ---- source -> backend ---- */

static void fb_flush(awg_fb_t *fb, fb_flow_t *f, int nb) {
    if (!nb || !f) return;
    int sent = sendmmsg(f->fd, fb->bm, (unsigned)nb, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (sent < 0) sent = 0;
    for (int i = 0; i < sent; i++) {
        f->to_bytes += fb->biov[i].iov_len;
        fb->st.to_bytes += fb->biov[i].iov_len;
    }
    f->to_dgrams += (uint32_t)sent;
    fb->st.to_dgrams += (uint64_t)sent;
    fb->st.dropped += (uint64_t)(nb - sent);
}

static void fb_drain_ring(awg_fb_t *fb, uint64_t now) {
    uint32_t i = atomic_load_explicit(&fb->tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&fb->head, memory_order_acquire);
    int nb = 0;
    fb_flow_t *cur = NULL;
    /* The batch points into ring slots, which stay ours until tail moves. */
    for (; i != head; i++) {
        fb_msg_t *m = &fb->ring[i & FB_RING_MASK];
        if (m->kind == FB_MSG_CLIENT) {
            fb_flush(fb, cur, nb);
            nb = 0;
            cur = NULL;
            flow_handover(fb, &m->src, now);
            continue;
        }
        uint32_t h = fb_hash(&m->src);
        fb_flow_t *f = flow_find(fb, &m->src, h);
        if (!f) {
            fb_flush(fb, cur, nb);
            nb = 0;
            cur = NULL;
            f = flow_open(fb, &m->src, h, m->data, m->len, now);
            if (!f) {
                fb->st.dropped++;
                continue;
            }
        } else if (f != cur) {
            fb_flush(fb, cur, nb);
            nb = 0;
        }
        cur = f;
        flow_touch(fb, f, now);
        fb->biov[nb].iov_base = m->data;
        fb->biov[nb].iov_len = m->len;
        if (++nb == FB_BATCH) {
            fb_flush(fb, cur, nb);
            nb = 0;
        }
    }
    fb_flush(fb, cur, nb);
    atomic_store_explicit(&fb->tail, i, memory_order_release);
}

/* ---- backend -> source ---- */

static void fb_flow_read(awg_fb_t *fb, uint32_t idx, uint64_t now) {
    if (idx >= (uint32_t)fb->max) return;
    fb_flow_t *f = &fb->flows[idx];
    if (f->state == FB_FREE) return;
    const int listen_fd = fb->p->listen_fd;
    for (int round = 0; round < FB_READ_ROUNDS; round++) {
        for (int i = 0; i < FB_BATCH; i++) {
            fb->riov[i].iov_len = FB_RX_BUF;
            fb->rm[i].msg_hdr.msg_name = NULL;
            fb->rm[i].msg_hdr.msg_namelen = 0;
        }
        int n = recvmmsg(f->fd, fb->rm, FB_BATCH, MSG_DONTWAIT, NULL);
        if (n <= 0) break;   /* EAGAIN, or the backend's ICMP refusal, which this read cleared */
        for (int i = 0; i < n; i++) {
            fb->riov[i].iov_len = fb->rm[i].msg_len;
            fb->rm[i].msg_hdr.msg_name = &f->src;
            fb->rm[i].msg_hdr.msg_namelen = cliaddr_len(&f->src);
        }
        int sent = sendmmsg(listen_fd, fb->rm, (unsigned)n, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0) sent = 0;
        /* The flow counts what the backend said, the totals what reached the listening socket. */
        for (int i = 0; i < n; i++) f->from_bytes += fb->rm[i].msg_len;
        f->from_dgrams += (uint32_t)n;
        for (int i = 0; i < sent; i++) fb->st.from_bytes += fb->rm[i].msg_len;
        fb->st.from_dgrams += (uint64_t)sent;
        fb->st.dropped += (uint64_t)(n - sent);
        flow_touch(fb, f, now);
        if (n < FB_BATCH) break;
    }
}

/* ---- clock ---- */

static void fb_summary(awg_fb_t *fb, uint64_t now) {
    fb_stats_t cur;
    fb_stats(fb->p, &cur);
    const fb_stats_t *m = &fb->mark;
    if (cur.opened == m->opened && cur.to_dgrams == m->to_dgrams &&
        cur.from_dgrams == m->from_dgrams && cur.dropped == m->dropped && cur.handed == m->handed) {
        fb->mark = cur;
        fb->mark_at = now;
        return;
    }
    /* Two lines: RouterOS cuts a container's log line at 179 characters, name included. */
    if (g_log_level >= LOG_INFO) {
        char line[200];
        snprintf(line, sizeof(line),
                 "fallback: last %llu s: %llu flows opened (%u open, %llu evicted, %llu closed quiet)",
                 (unsigned long long)((now - fb->mark_at + 500) / 1000),
                 (unsigned long long)(cur.opened - m->opened), (unsigned)cur.open,
                 (unsigned long long)(cur.evicted - m->evicted),
                 (unsigned long long)(cur.expired - m->expired));
        log_info(line);
        int k = snprintf(line, sizeof(line),
                         "fallback: to backend %llu datagrams %llu B, from backend %llu datagrams %llu B",
                         (unsigned long long)(cur.to_dgrams - m->to_dgrams),
                         (unsigned long long)(cur.to_bytes - m->to_bytes),
                         (unsigned long long)(cur.from_dgrams - m->from_dgrams),
                         (unsigned long long)(cur.from_bytes - m->from_bytes));
        if (cur.dropped != m->dropped && k > 0 && (size_t)k < sizeof(line))
            snprintf(line + k, sizeof(line) - (size_t)k, ", dropped %llu",
                     (unsigned long long)(cur.dropped - m->dropped));
        log_info(line);
    }
    fb->mark = cur;
    fb->mark_at = now;
}

static void fb_tick(awg_fb_t *fb, uint64_t now) {
    while (fb->dr_head && fb->flows[fb->dr_head - 1].drain_until <= now)
        flow_close(fb, &fb->flows[fb->dr_head - 1], FB_CLOSE_HANDOVER, now);
    while (fb->lru_tail && now - fb->flows[fb->lru_tail - 1].last_ms >= fb->idle_ms)
        flow_close(fb, &fb->flows[fb->lru_tail - 1], FB_CLOSE_IDLE, now);

    if (fb->rl_new.suppressed && now - fb->rl_new.at >= FB_LOG_GAP_MS) {
        char line[96];
        snprintf(line, sizeof(line), "fallback: %u more new flows since the last line",
                 (unsigned)fb->rl_new.suppressed);
        log_info(line);
        fb->rl_new.suppressed = 0;
        fb->rl_new.at = now | 1;
    }
    if (fb->rl_client.suppressed && now - fb->rl_client.at >= FB_LOG_GAP_MS) {
        char line[96];
        snprintf(line, sizeof(line), "fallback: %u more sources became clients since the last line",
                 (unsigned)fb->rl_client.suppressed);
        log_info(line);
        fb->rl_client.suppressed = 0;
        fb->rl_client.at = now | 1;
    }
    if (now >= fb->summary_at) {
        fb_summary(fb, now);
        fb->summary_at = now + FB_SUMMARY_MS;
    }
}

/* Milliseconds until something is due. */
static int fb_timeout(const awg_fb_t *fb, uint64_t now) {
    uint64_t at = fb->summary_at;
    if (fb->dr_head && fb->flows[fb->dr_head - 1].drain_until < at)
        at = fb->flows[fb->dr_head - 1].drain_until;
    if (fb->lru_tail && fb->flows[fb->lru_tail - 1].last_ms + fb->idle_ms < at)
        at = fb->flows[fb->lru_tail - 1].last_ms + fb->idle_ms;
    if (fb->rl_new.suppressed && fb->rl_new.at + FB_LOG_GAP_MS < at) at = fb->rl_new.at + FB_LOG_GAP_MS;
    if (fb->rl_client.suppressed && fb->rl_client.at + FB_LOG_GAP_MS < at)
        at = fb->rl_client.at + FB_LOG_GAP_MS;
    /* +1: the wait is cut to whole milliseconds, and waking a hair early would find nothing due. */
    return at <= now ? 0 : (int)(at - now >= 60000 ? 60000 : at - now + 1);
}

void fb_stats(proxy_t *p, fb_stats_t *out) {
    awg_fb_t *fb = p->fb;
    *out = fb->st;
    out->open = fb->nflows;
    out->dropped += atomic_load_explicit(&fb->ring_full, memory_order_relaxed);
}

void fb_step(proxy_t *p, int timeout_ms) {
    awg_fb_t *fb = p->fb;
    struct epoll_event evs[32];
    int t = fb_timeout(fb, fb_now());
    if (timeout_ms >= 0 && timeout_ms < t) t = timeout_ms;
    int nev = epoll_wait(fb->epfd, evs, 32, t);
    uint64_t now = fb_now();
    for (int i = 0; i < nev; i++) {
        if (evs[i].data.u32 == FB_EV_WAKE) {
            uint64_t v;
            if (read(fb->efd, &v, sizeof(v)) < 0) { /* nothing to clear */ }
        }
    }
    /* The ring first: a datagram that opens a flow may already have its answer. */
    fb_drain_ring(fb, now);
    for (int i = 0; i < nev; i++)
        if (evs[i].data.u32 != FB_EV_WAKE) fb_flow_read(fb, evs[i].data.u32, now);
    fb_tick(fb, now);
}

void *fb_thread(void *arg) {
    proxy_t *p = (proxy_t *)arg;
    while (!atomic_load_explicit(&p->stopped, memory_order_relaxed))
        fb_step(p, -1);
    return NULL;
}

void fb_wake(proxy_t *p) {
    uint64_t one = 1;
    if (p->fb && write(p->fb->efd, &one, sizeof(one)) < 0) { /* it polls its timeouts anyway */ }
}

void fb_free(proxy_t *p) {
    awg_fb_t *fb = p->fb;
    if (!fb) return;
    uint64_t now = fb_now();
    fb_summary(fb, now);
    for (int i = 0; i < fb->max; i++)
        if (fb->flows[i].state != FB_FREE) flow_close(fb, &fb->flows[i], FB_CLOSE_SHUTDOWN, now);
    close(fb->epfd);
    close(fb->efd);
    free(fb->flows);
    free(fb->buckets);
    free(fb->ring);
    free(fb);
    p->fb = NULL;
}
