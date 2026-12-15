#ifndef AWG_FALLBACK_H
#define AWG_FALLBACK_H

/* Server mode: what is not AmneziaWG goes to a real service.
 *
 * With AWG_FALLBACK=host:port the listening port also answers whoever is not
 * a client. A source with a live session is ours and everything it sends is
 * handled as before. Any other source is ours only while it speaks AmneziaWG:
 * a handshake initiation (its MAC1 must verify), or a packet that names a
 * session we hold by its receiver index (a client that moved speaks before it
 * handshakes). The rest is relayed to the backend over one UDP socket per
 * source, and what the backend answers goes back to that source from the
 * listening socket, so the service on the other end sees an ordinary client
 * and the client sees the port it wrote to.
 *
 * The c2s thread only classifies and copies. The flows, their sockets and the
 * clock that closes them belong to a thread of their own (fb_thread), fed
 * through a ring: the tunnel never waits for a socket call, a flood of
 * strangers costs it one copy per datagram, and nothing here needs a lock. */

#include "proxy.h"

#define FB_DEFAULT_MAX    256
#define FB_MAX_LIMIT      65535      /* a flow is a socket */
#define FB_DEFAULT_IDLE   60
#define FB_IDLE_LIMIT     86400

/* Counters since start. */
typedef struct {
    uint32_t open;                        /* flows now, those handing over included */
    uint64_t opened, evicted, expired;    /* flows made; pushed out by a newer one; gone quiet */
    uint64_t handed;                      /* flows whose source turned into a client */
    uint64_t to_dgrams, to_bytes;         /* source -> backend */
    uint64_t from_dgrams, from_bytes;     /* backend -> source */
    uint64_t dropped;                     /* ring full, no backend, send failed */
} fb_stats_t;

/* proxy_init: resolve AWG_FALLBACK, size the tables. 0 on success; -1, after
 * saying why, when this target can never work. */
int fb_init(proxy_t *p);

/* proxy_run: the thread that carries the flows; needs listen_fd. */
void *fb_thread(void *arg);
/* One turn of its loop: wait up to timeout_ms (-1 = until something is due),
 * move what the ring holds to the backend, what the backend sent back to the
 * sources, close what is due. fb_thread is this in a loop; tests call it. */
void fb_step(proxy_t *p, int timeout_ms);
/* After p->stopped is set: let fb_thread see it. */
void fb_wake(proxy_t *p);
/* After the thread is joined: last summary, close everything. */
void fb_free(proxy_t *p);
void fb_stats(proxy_t *p, fb_stats_t *out);

/* ---- c2s thread ---- */

/* Does a live session sit at this address? */
int fb_known(const proxy_t *p, const cliaddr_t *a);
/* A session was recorded at a (a handshake, or a client that moved): from now
 * on a is a client and its flow, if any, hands over. */
void fb_known_note(proxy_t *p, const cliaddr_t *a, const session_entry_t *e);
/* Copy a datagram from a stranger to the thread. Dropped when the ring is full. */
void fb_relay(proxy_t *p, const cliaddr_t *src, const uint8_t *pkt, int n);
/* End of a batch: wake the thread if the ring got something. */
void fb_kick(proxy_t *p);
/* Is index the sender index of a handshake our WireGuard started? */
int fb_server_init_pending(const proxy_t *p, uint32_t index);

/* ---- s2c thread ---- */

/* A handshake initiation of our WireGuard goes to a client: its sender index is
 * the receiver index of the response, or the cookie reply, that comes back. */
void fb_note_server_init(proxy_t *p, uint32_t index);

/* QUIC v1 long header with packet type Initial (RFC 9000, 17.2). */
int fb_quic_initial(const uint8_t *pkt, int n);

#endif
