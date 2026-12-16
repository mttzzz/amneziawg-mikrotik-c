/* The remote's silence, tick by tick (silence_tick).
 *
 * A hub with AWG_FALLBACK sends whatever it cannot place to a website, and the
 * website answers. A client the hub turned away (its profile or key is not the
 * hub's) keeps sending decoys and handshake initiations, and keeps hearing from
 * the site: those datagrams must not count as the remote answering, or the
 * client never reconnects, never hops to the next port and never tries the next
 * profile of its chain. Every tick below is what the main loop saw in 5 s. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "test.h"
#include "proxy.h"
#include "transform.h"
#include "blake2s.h"

#define TIMEOUT_TICKS 36     /* AWG_TIMEOUT 180 s */

static silence_cfg_t cfg_of(int hop, int chain) {
    silence_cfg_t c = { .checks_needed = TIMEOUT_TICKS, .hop_checks = hop ? 3 : 0, .fb_checks = chain ? 4 : 0 };
    return c;
}

/* Runs ticks of the same observations; returns the tick (1-based) at which one
 * of the flags in `want` first came, 0 if none did within n ticks. */
static int first_tick(silence_t *s, const silence_in_t *in, const silence_cfg_t *c, int n, unsigned want) {
    for (int t = 1; t <= n; t++)
        if (silence_tick(s, in, c) & want) return t;
    return 0;
}

/* Silence is not a fault: an idle tunnel, or one that only carries traffic,
 * never costs the run what it learned. */
static void test_an_established_tunnel_is_left_alone(void) {
    silence_cfg_t c = cfg_of(1, 1);
    silence_t s;
    memset(&s, 0, sizeof(s));
    silence_in_t busy = { .active = 1, .rx = 1 };        /* transport both ways, no handshake */
    ASSERT_EQ(first_tick(&s, &busy, &c, 500, ~0u), 0);
    silence_in_t idle = { 0 };                            /* nothing at all */
    ASSERT_EQ(first_tick(&s, &idle, &c, 500, ~0u), 0);
    silence_in_t sending = { .active = 1 };               /* the client sends, no handshake: keepalives draw no reply */
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(first_tick(&s, &sending, &c, 500, SIL_RECONNECT | SIL_HOP), 0);
}

/* The review's case: the hub serves another profile, so it turns the client's
 * initiations away; the site answers the decoys, and with wide H ranges some of
 * those answers parse as transport. The remote "answers" every tick and
 * answers nothing: the next profile must come after fb_checks ticks all the same. */
static void test_a_site_cannot_keep_a_rejected_profile_alive(void) {
    silence_cfg_t c = cfg_of(0, 1);
    silence_t s;
    memset(&s, 0, sizeof(s));
    silence_in_t site = { .active = 1, .init = 1, .rx = 1, .resp = 0 };
    ASSERT_EQ(first_tick(&s, &site, &c, 50, SIL_SWITCH_PROFILE), 4);

    /* The same ticks without the site's chatter: the same verdict at the same time. */
    memset(&s, 0, sizeof(s));
    silence_in_t quiet = { .active = 1, .init = 1 };
    ASSERT_EQ(first_tick(&s, &quiet, &c, 50, SIL_SWITCH_PROFILE), 4);
}

/* ...and the whole timeout: the reconnect for a remote that never answers the
 * handshake comes when it came before, whatever the site sends meanwhile. */
static void test_site_chatter_does_not_postpone_the_reconnect(void) {
    silence_cfg_t c = cfg_of(0, 0);
    silence_t s;
    memset(&s, 0, sizeof(s));
    silence_in_t site = { .active = 1, .init = 1, .rx = 1 };
    unsigned flags = 0;
    int at = 0;
    for (int t = 1; t <= 100 && !at; t++)
        if ((flags = silence_tick(&s, &site, &c)) & SIL_RECONNECT) at = t;
    ASSERT_EQ(at, TIMEOUT_TICKS);
    ASSERT(flags & SIL_HE_RESET);   /* the family settled on may be the dead one */

    memset(&s, 0, sizeof(s));
    silence_in_t none = { .active = 1, .init = 1 };
    ASSERT_EQ(first_tick(&s, &none, &c, 100, SIL_RECONNECT), TIMEOUT_TICKS);
}

/* A port that does not answer gives way after three ticks, with the site's
 * chatter or without. */
static void test_a_closed_port_gives_way_whatever_the_site_says(void) {
    silence_cfg_t c = cfg_of(1, 0);
    silence_in_t site = { .active = 1, .init = 1, .rx = 1 };
    silence_in_t none = { .active = 1, .init = 1 };
    const silence_in_t *seen[2] = { &site, &none };
    for (int k = 0; k < 2; k++) {
        silence_t s;
        memset(&s, 0, sizeof(s));
        int hops = 0, reset_at = 0;
        for (int t = 1; t <= TIMEOUT_TICKS; t++) {
            unsigned a = silence_tick(&s, seen[k], &c);
            if (a & SIL_HOP) {
                hops++;
                ASSERT_EQ(t % 3, 0);          /* every third tick */
                if (a & SIL_HE_RESET) reset_at = t;
            }
            ASSERT(!(a & SIL_RECONNECT));      /* the hop clock is the faster one */
        }
        ASSERT_EQ(hops, 12);
        ASSERT_EQ(reset_at, TIMEOUT_TICKS);    /* he_reset once per AWG_TIMEOUT worth of hops */
    }
}

/* A handshake response is the answer: nothing fires while the remote keeps
 * answering, however often the client asks. */
static void test_a_response_answers_the_initiation(void) {
    silence_cfg_t c = cfg_of(1, 1);
    silence_t s;
    memset(&s, 0, sizeof(s));
    silence_in_t asked_and_answered = { .active = 1, .init = 1, .rx = 1, .resp = 1 };
    ASSERT_EQ(first_tick(&s, &asked_and_answered, &c, 300, ~0u), 0);

    /* A response a tick late: the initiation is unanswered for one tick, no more. */
    memset(&s, 0, sizeof(s));
    silence_in_t ask = { .active = 1, .init = 1, .rx = 1 };
    silence_in_t answer = { .active = 1, .rx = 1, .resp = 1 };
    silence_in_t traffic = { .active = 1, .rx = 1 };
    for (int round = 0; round < 50; round++) {
        ASSERT_EQ(silence_tick(&s, &ask, &c), 0u);
        ASSERT_EQ(silence_tick(&s, &answer, &c), 0u);
        for (int i = 0; i < 20; i++) ASSERT_EQ(silence_tick(&s, &traffic, &c), 0u);
    }

    /* Transport after the response is proof of life again, with no handshake to wait for. */
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(silence_tick(&s, &ask, &c), 0u);
    ASSERT_EQ(silence_tick(&s, &answer, &c), 0u);
    ASSERT_EQ(first_tick(&s, &traffic, &c, 500, ~0u), 0);
}

/* An answer found late still counts: the counters start over. */
static void test_an_answer_clears_what_was_counted(void) {
    silence_cfg_t c = cfg_of(1, 1);
    silence_t s;
    memset(&s, 0, sizeof(s));
    silence_in_t ask = { .active = 1, .init = 1 };
    silence_in_t answer = { .active = 1, .rx = 1, .resp = 1 };
    for (int round = 0; round < 20; round++) {
        /* two unanswered ticks (a hop and a profile switch need three and four) */
        ASSERT_EQ(silence_tick(&s, &ask, &c), 0u);
        ASSERT_EQ(silence_tick(&s, &ask, &c), 0u);
        ASSERT_EQ(silence_tick(&s, &answer, &c), 0u);
    }
}

/* After the next profile has been tried, it gets its full time. */
static void test_a_profile_switch_starts_a_new_count(void) {
    silence_cfg_t c = cfg_of(0, 1);
    silence_t s;
    memset(&s, 0, sizeof(s));
    silence_in_t ask = { .active = 1, .init = 1 };
    ASSERT_EQ(first_tick(&s, &ask, &c, 20, SIL_SWITCH_PROFILE), 4);
    ASSERT_EQ(first_tick(&s, &ask, &c, 20, SIL_SWITCH_PROFILE), 4);
    ASSERT_EQ(first_tick(&s, &ask, &c, 20, SIL_SWITCH_PROFILE), 4);
}

/* Not sending, not trying: nothing to probe. */
static void test_a_silent_client_does_not_switch_profiles(void) {
    silence_cfg_t c = cfg_of(0, 1);
    silence_t s;
    memset(&s, 0, sizeof(s));
    silence_in_t nothing = { 0 };
    ASSERT_EQ(first_tick(&s, &nothing, &c, 200, ~0u), 0);
}

/* Reverse and server mode have no client initiation to wait on: silence there
 * never triggers anything, as before. */
static void test_reverse_and_server_mode_keep_their_behaviour(void) {
    silence_cfg_t c = cfg_of(1, 0);
    silence_t s;
    memset(&s, 0, sizeof(s));
    silence_in_t nothing = { 0 };
    ASSERT_EQ(first_tick(&s, &nothing, &c, 300, ~0u), 0);
    silence_in_t heard = { .active = 1, .rx = 1 };
    ASSERT_EQ(first_tick(&s, &heard, &c, 300, ~0u), 0);
}


/* ---- which response is the answer ---- */

static void resp_with(uint8_t *resp, uint32_t sender, uint32_t receiver) {
    memset(resp, 0xC3, WG_RESP_SIZE);
    memcpy(resp, &(uint32_t){ WG_HANDSHAKE_RESPONSE }, 4);
    memcpy(resp + 4, &sender, 4);
    memcpy(resp + 8, &receiver, 4);
}

/* The server answers the initiation it got, and says whose it is: the
 * response's receiver index is the sender index of that initiation, which the
 * client's proxy read in the clear when it went out. MAC1 may be unprovable (a
 * hub that does not rewrite it for this client: its key is not in
 * AWG_CLIENT_PUBS, or it holds someone else's AWG_CLIENT_PUB and H2 is not 2):
 * the response is the answer all the same. */
static void test_a_response_that_names_one_of_the_recent_initiations_answers(void) {
    proxy_t *p = (proxy_t *)calloc(1, sizeof(proxy_t));
    uint8_t resp[WG_RESP_SIZE];
    init_idx_note(p, 0x11110001u);
    init_idx_note(p, 0x22220002u);                         /* WireGuard retried: the first one may still be answered */
    resp_with(resp, 0x77, 0x11110001u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 1);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 0);   /* answered once: the index is spent */
    resp_with(resp, 0x77, 0x22220002u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 1);
    resp_with(resp, 0x77, 0x33330003u);                    /* nobody asked */
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 0);
    ASSERT_EQ(response_answers_init(p, 1, resp, WG_RESP_SIZE), 1);   /* MAC1 verified is the other proof */
    resp_with(resp, 0x77, 0);                              /* no index is not an index */
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 0);
    resp_with(resp, 0x77, 0x11110001u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE - 1), 0);   /* not a response */
    ASSERT_EQ(response_answers_init(p, 1, resp, WG_RESP_SIZE + 1), 0);
    free(p);
}

/* WireGuard picks a new index for every initiation: the last few are kept. */
static void test_the_last_initiations_are_remembered(void) {
    proxy_t *p = (proxy_t *)calloc(1, sizeof(proxy_t));
    uint8_t resp[WG_RESP_SIZE];
    for (uint32_t i = 1; i <= 7; i++) init_idx_note(p, 0x1000u + i);
    for (uint32_t i = 1; i <= 7; i++) {
        resp_with(resp, 1, 0x1000u + i);
        ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), i > 7 - AWG_INIT_IDX_N);
    }
    free(p);
}

/* What a website says to a client that was turned away may parse as a handshake
 * response; none of it names an initiation. */
static void test_what_a_site_says_names_no_initiation(void) {
    proxy_t *p = (proxy_t *)calloc(1, sizeof(proxy_t));
    init_idx_note(p, 0xDEADBEEFu);
    uint8_t resp[WG_RESP_SIZE];
    uint32_t seed = 0x1234567u;
    int hits = 0;
    for (int i = 0; i < 200000; i++) {
        for (int k = 0; k < WG_RESP_SIZE; k++) resp[k] = (uint8_t)((seed = seed * 1664525u + 1013904223u) >> 24);
        hits += response_answers_init(p, 0, resp, WG_RESP_SIZE);
    }
    ASSERT_EQ(hits, 0);
    free(p);
}

/* The client's own profile as the lab runs it: wide H ranges, header protection,
 * trailers, and a key the hub cannot make MAC1 verify with. */
static void wide_client(awg_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = AWG_MODE_NORMAL;
    cfg->jc = 3; cfg->jmin = 50; cfg->jmax = 300;
    cfg->s1 = 113; cfg->s2 = 57; cfg->s3 = 33; cfg->s4 = 23;
    cfg->h1 = (hrange_t){1000000000u, 1500000000u};
    cfg->h2 = (hrange_t){1600000000u, 2100000000u};
    cfg->h3 = (hrange_t){2200000000u, 2700000000u};
    cfg->h4 = (hrange_t){2800000000u, 4000000000u};
    for (int i = 0; i < 32; i++) cfg->hp_key[i] = (uint8_t)(i * 7 + 1);
    cfg->hp_on = 1;
    cfg->rt = 1;
    for (int i = 0; i < 32; i++) cfg->client_pub[i] = (uint8_t)(i * 3 + 5);
    config_compute(cfg);
}

/* A response as a hub puts it on the wire when it holds someone else's key for
 * this client: the MAC1 does not verify, the receiver index is as WireGuard wrote it. */
static int hub_response(awg_config_t *cfg, uint8_t *wire, uint32_t receiver, uint64_t seed) {
    uint8_t buf[2048], other[32], other_key[32];   /* room for the longest tail the window allows */
    memset(buf, 0, sizeof(buf));
    uint8_t *d = buf + 256;
    memset(d, 0x5C, WG_RESP_SIZE);
    memcpy(d, &(uint32_t){ WG_HANDSHAKE_RESPONSE }, 4);
    memcpy(d + 8, &receiver, 4);
    for (int i = 0; i < 32; i++) other[i] = (uint8_t)(i * 11 + 1);
    compute_mac1_key(other, other_key);
    awg_window_note(cfg, 1200);
    int out_len, junk;
    uint8_t *w = transform_outbound_profile(buf, 256, WG_RESP_SIZE, cfg, config_active_profile(cfg), other_key,
                                            seed, &out_len, &junk);
    memcpy(wire, w, (size_t)out_len);
    return out_len;
}

/* The response of a hub that cannot make MAC1 verify names the client's
 * initiation, and that is read off the wire, before the datagram is taken for the
 * cookie reply or transport data that wide H ranges make of a third of them. */
static void test_a_response_is_known_on_the_wire_by_the_initiation_it_names(void) {
    static awg_config_t cfg;
    wide_client(&cfg);
    proxy_t *p = (proxy_t *)calloc(1, sizeof(proxy_t));
    p->cfg = &cfg;
    const awg_profile_t *pr = config_active_profile(&cfg);
    init_idx_note(p, 0xA1B2C3D4u);
    uint8_t wire[2048];
    int named = 0, other = 0, proved = 0, as_response = 0;
    for (uint64_t i = 1; i <= 3000; i++) {
        awg_hp_ks_t ks = { .valid = 0 };
        int n = hub_response(&cfg, wire, 0xA1B2C3D4u, i * 0x9E3779B97F4A7C15ull);
        proved += awg_response_proved(&cfg, pr, wire, n, &ks);
        named += response_names_init(p, pr, wire, n, &ks);
        uint8_t copy[2048];
        memcpy(copy, wire, (size_t)n);
        int out_len;
        uint8_t *res = transform_inbound_profile(copy, n, &cfg, pr, &ks, 1, &out_len);
        uint32_t type;
        if (res) {
            memcpy(&type, res, 4);
            as_response += type == WG_HANDSHAKE_RESPONSE && out_len == WG_RESP_SIZE;
        }
        n = hub_response(&cfg, wire, 0x01020304u, i * 0x9E3779B97F4A7C15ull);   /* names nothing of ours */
        awg_hp_ks_t ks2 = { .valid = 0 };
        other += response_names_init(p, pr, wire, n, &ks2);
    }
    ASSERT_EQ(proved, 0);                                  /* the hub's MAC1 cannot be verified */
    ASSERT_EQ(named, 3000);
    ASSERT_EQ(as_response, 3000);                          /* none of them lost to a lookalike */
    ASSERT_EQ(other, 0);
    free(p);
}

/* ---- an index that answered is spent (C1) ---- */

static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

/* A client profile with header protection off and trailers on, where the 4 bytes
 * the "response" reading takes for its type (at s2) are the tail of the padding
 * of what it looks at, and the 4 it takes for the receiver index (s2 + 8) are the
 * receiver index of that packet: S2 = S4 - 4 for transport, S2 = S3 - 4 for a
 * cookie reply. The receiver index of both is the client's own sender index, the
 * one its initiation carried. */
static void c1_client(awg_config_t *cfg, int s3, int s4) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = AWG_MODE_NORMAL;
    cfg->jc = 3; cfg->jmin = 50; cfg->jmax = 300;
    cfg->s1 = 20; cfg->s2 = 24; cfg->s3 = s3; cfg->s4 = s4;
    cfg->h1 = (hrange_t){1000000000u, 1500000000u};
    cfg->h2 = (hrange_t){1600000000u, 2100000000u};
    cfg->h3 = (hrange_t){2200000000u, 2700000000u};
    cfg->h4 = (hrange_t){2800000000u, 4000000000u};
    cfg->rt = 1;
    for (int i = 0; i < 32; i++) cfg->client_pub[i] = (uint8_t)(i * 3 + 5);
    config_compute(cfg);
}

/* A transport packet to the client as the hub puts it on the wire: the S4
 * padding, then type, receiver index, counter, ciphertext. */
static int transport_to_client(const awg_config_t *cfg, uint8_t *wire, uint32_t receiver, uint32_t pad_tail) {
    const int n = cfg->s4 + 200;
    memset(wire, 0x5A, (size_t)n);
    put32(wire + cfg->s4 - 4, pad_tail);
    put32(wire + cfg->s4, 3000000000u);                    /* in H4 */
    put32(wire + cfg->s4 + 4, receiver);
    return n;
}

/* A cookie reply (type, receiver index, nonce, cookie) behind its S3 padding, with
 * a trailer that makes it longer than a response. */
static int cookie_to_client(const awg_config_t *cfg, uint8_t *wire, uint32_t receiver, uint32_t pad_tail) {
    const int n = cfg->s3 + WG_COOKIE_SIZE + 40;
    memset(wire, 0x6B, (size_t)n);
    put32(wire + cfg->s3 - 4, pad_tail);
    put32(wire + cfg->s3, 2400000000u);                    /* in H3 */
    put32(wire + cfg->s3 + 4, receiver);
    return n;
}

/* The accepted response, as process_s2c_pkt_normal takes it: told by the index it
 * names, handed to WireGuard as plain, and its index spent. */
static int accept_response(proxy_t *p, awg_config_t *cfg, const uint8_t *wire, int n, int mac1_proved) {
    uint8_t copy[2048];
    awg_hp_ks_t ks = { .valid = 0 };
    const awg_profile_t *pr = config_active_profile(cfg);
    const int named = response_names_init(p, pr, wire, n, &ks);
    memcpy(copy, wire, (size_t)n);
    int out_len = 0;
    uint8_t *res = transform_inbound_profile(copy, n, cfg, pr, &ks, mac1_proved || named, &out_len);
    uint32_t type = 0;
    if (res) memcpy(&type, res, 4);
    if (!res || type != WG_HANDSHAKE_RESPONSE || out_len != WG_RESP_SIZE) return 0;
    return response_answers_init(p, mac1_proved, res, out_len);
}

/* The review's case: until its response came, the index of the client's
 * initiation names the packets of the session it makes, because the bytes of a
 * response and of a transport packet overlap in this layout, and the share of
 * the downstream whose padding looks like a type (|H2| / 2^32) would be taken
 * for responses.
 * The response spends the index; nothing of the session names it afterwards. */
static void test_the_packets_of_a_session_are_not_responses_once_its_response_came(void) {
    for (int proved = 0; proved < 2; proved++) {
        static awg_config_t cfg;
        c1_client(&cfg, 18, 28);                           /* S2 = 24 = S4 - 4 */
        proxy_t *p = (proxy_t *)calloc(1, sizeof(proxy_t));
        p->cfg = &cfg;
        const awg_profile_t *pr = config_active_profile(&cfg);
        const uint32_t X = 0x51515151u;
        init_idx_note(p, X);
        uint8_t t[2048], r[2048];
        int tn = transport_to_client(&cfg, t, X, 1700000000u);   /* the padding's tail is a type in H2 */
        awg_hp_ks_t ks = { .valid = 0 };
        ASSERT_EQ(response_names_init(p, pr, t, tn, &ks), 1);    /* the layout does take it for one while X is open */

        int rn = hub_response(&cfg, r, X, 7);
        ASSERT_EQ(accept_response(p, &cfg, r, rn, proved), 1);
        for (uint32_t pad = 1600000000u; pad < 2100000000u; pad += 25000000u) {   /* every tail in H2 */
            tn = transport_to_client(&cfg, t, X, pad);
            ks.valid = 0;
            ASSERT_EQ(response_names_init(p, pr, t, tn, &ks), 0);
        }
        ks.valid = 0;
        ASSERT_EQ(response_names_init(p, pr, r, rn, &ks), 0);    /* nor does a second copy of the response */

        /* The next initiation opens its own index. */
        const uint32_t Y = 0x52525252u;
        init_idx_note(p, Y);
        tn = transport_to_client(&cfg, t, Y, 1700000000u);
        ks.valid = 0;
        ASSERT_EQ(response_names_init(p, pr, t, tn, &ks), 1);
        tn = transport_to_client(&cfg, t, X, 1700000000u);       /* and X, spent, is still spent */
        ks.valid = 0;
        ASSERT_EQ(response_names_init(p, pr, t, tn, &ks), 0);
        free(p);
    }
}

/* The same with a cookie reply of the session (S2 = S3 - 4). */
static void test_a_cookie_reply_is_not_a_response_once_the_response_came(void) {
    static awg_config_t cfg;
    c1_client(&cfg, 28, 40);                               /* S2 = 24 = S3 - 4 */
    proxy_t *p = (proxy_t *)calloc(1, sizeof(proxy_t));
    p->cfg = &cfg;
    const awg_profile_t *pr = config_active_profile(&cfg);
    const uint32_t X = 0x61616161u;
    init_idx_note(p, X);
    uint8_t c[2048], r[2048];
    int cn = cookie_to_client(&cfg, c, X, 1700000000u);
    awg_hp_ks_t ks = { .valid = 0 };
    ASSERT_EQ(response_names_init(p, pr, c, cn, &ks), 1);
    int rn = hub_response(&cfg, r, X, 9);
    ASSERT_EQ(accept_response(p, &cfg, r, rn, 0), 1);
    ks.valid = 0;
    ASSERT_EQ(response_names_init(p, pr, c, cn, &ks), 0);
    free(p);
}

/* Spending is atomic and only of the index that answered: another initiation's
 * index, and one written into the slot meanwhile, stay. */
static void test_an_answer_spends_its_own_index_only(void) {
    proxy_t *p = (proxy_t *)calloc(1, sizeof(proxy_t));
    uint8_t resp[WG_RESP_SIZE];
    init_idx_note(p, 0xAAAA0001u);
    init_idx_note(p, 0xAAAA0002u);
    init_idx_note(p, 0xAAAA0003u);
    resp_with(resp, 1, 0xAAAA0002u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 1);
    resp_with(resp, 1, 0xAAAA0001u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 1);
    resp_with(resp, 1, 0xAAAA0003u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 1);
    init_idx_note(p, 0xAAAA0004u);                         /* the slots of the answered ones are free again */
    init_idx_note(p, 0xAAAA0005u);
    resp_with(resp, 1, 0xAAAA0004u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 1);
    resp_with(resp, 1, 0xAAAA0005u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 1);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 0);

    /* The same index seen twice (a retransmitted copy of the initiation) is spent from both slots at once. */
    init_idx_note(p, 0xBBBB0001u);
    init_idx_note(p, 0xBBBB0001u);
    resp_with(resp, 1, 0xBBBB0001u);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 1);
    ASSERT_EQ(response_answers_init(p, 0, resp, WG_RESP_SIZE), 0);
    free(p);
}

int main(void) {
    printf("=== silence watchdog tests ===\n");
    RUN_TEST(an_established_tunnel_is_left_alone);
    RUN_TEST(a_site_cannot_keep_a_rejected_profile_alive);
    RUN_TEST(site_chatter_does_not_postpone_the_reconnect);
    RUN_TEST(a_closed_port_gives_way_whatever_the_site_says);
    RUN_TEST(a_response_answers_the_initiation);
    RUN_TEST(an_answer_clears_what_was_counted);
    RUN_TEST(a_profile_switch_starts_a_new_count);
    RUN_TEST(a_silent_client_does_not_switch_profiles);
    RUN_TEST(reverse_and_server_mode_keep_their_behaviour);
    RUN_TEST(a_response_that_names_one_of_the_recent_initiations_answers);
    RUN_TEST(the_last_initiations_are_remembered);
    RUN_TEST(what_a_site_says_names_no_initiation);
    RUN_TEST(a_response_is_known_on_the_wire_by_the_initiation_it_names);
    RUN_TEST(the_packets_of_a_session_are_not_responses_once_its_response_came);
    RUN_TEST(a_cookie_reply_is_not_a_response_once_the_response_came);
    RUN_TEST(an_answer_spends_its_own_index_only);
    TEST_MAIN_END();
}
