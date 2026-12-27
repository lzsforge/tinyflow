/*
 * TinyFlow - 轻量级双向网络性能测试工具
 *
 * 单文件 C 程序, 单线程 epoll 事件循环 + 非阻塞 Socket + 固定大小内存缓冲区.
 * 所有测试数据在内存中生成/发送/接收/丢弃, 不写磁盘.
 *
 * SPDX-License-Identifier: MIT
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/random.h>
#include <sys/signalfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TF_VERSION   "1.1.0"
#define DEF_PORT     9527
#define TXBUF_SZ     (128 * 1024)   /* 发送缓冲区 (全局共享, 只读) */
#define RXBUF_SZ     (128 * 1024)   /* 接收丢弃区 (MSG_TRUNC 下内核不拷贝) */
#define MAX_PAR      16             /* 每个方向最大并发流 */
#define MAX_STREAMS  32             /* 每会话最大数据连接 */
#define MAX_SESS     16
#define MAX_CONNS    600             /* >= MAX_SESS * (1 + MAX_STREAMS) + MAX_PENDING */
#define MAX_PENDING  32             /* 未认证连接上限, 防止占满连接槽 */
#define MAX_ALLOW    32
#define BAN_SLOTS    64
#define BAN_FAILS    5              /* 60 秒内失败次数 */
#define BAN_SECS     600
#define HS_TIMEOUT   5000           /* 握手超时 ms */
#define JOIN_TIMEOUT 10000
#define STOP_TIMEOUT 5000
#define MIN_IO       1024

#define NS 1000000000ULL
#define MS 1000000ULL

/* ---------- 协议 ---------- */
#define PROTO_VER    1
#define HELLO_LEN    24   /* "TFH1" ver[1] pad[3] snonce[16] */
#define PREFACE      "TFC1"   /* 可选的客户端前导 4 字节, 见 cli_socks() */
#define AUTH_LEN     100  /* 见 build_auth() */
#define REPLY_LEN    56
#define MSG_START    1
#define MSG_STOP     2
#define MSG_RESULT   3
#define RESULT_LEN   21

enum { T_CTRL = 1, T_DATA = 2 };
enum { M_UP = 1, M_DOWN, M_DUPLEX, M_BIDIR };
enum { RS_OK = 0, RS_PROTO, RS_AUTH, RS_BUSY, RS_PARAM, RS_NOSESS, RS_DENIED };
enum { SR_NONE = 0, SR_TIME, SR_BYTES, SR_USER, SR_SRV_TIME, SR_SRV_BYTES,
       SR_SRV_SHUT, SR_IDLE, SR_ERROR };

static const char *mode_name[] = { "?", "up", "down", "duplex", "bidir" };
static const char *mode_desc[] = { "?", "单向上传", "单向下载", "TCP 全双工", "双向同时传输" };
static const char *status_desc[] = { "成功", "协议错误", "认证失败", "服务端繁忙",
                                     "参数被拒绝", "会话不存在", "访问被拒绝" };
static const char *stop_desc[] = { "-", "达到测试时长", "达到流量上限", "用户中断",
                                   "达到服务端时长限制", "达到服务端流量限制",
                                   "服务端关闭", "连接空闲超时", "连接异常" };

/* ---------- SHA-256 / HMAC ---------- */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } sha256_t;

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_blk(sha256_t *s, const uint8_t *p)
{
    uint32_t w[64], v[8], t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
    for (; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    memcpy(v, s->h, sizeof v);
    for (i = 0; i < 64; i++) {
        t1 = v[7] + (ROR(v[4], 6) ^ ROR(v[4], 11) ^ ROR(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K256[i] + w[i];
        t2 = (ROR(v[0], 2) ^ ROR(v[0], 13) ^ ROR(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 7 * sizeof(uint32_t));
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) s->h[i] += v[i];
}

static void sha256_init(sha256_t *s)
{
    static const uint32_t iv[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    memcpy(s->h, iv, sizeof iv);
    s->len = 0; s->n = 0;
}

static void sha256_update(sha256_t *s, const void *data, size_t len)
{
    const uint8_t *p = data;
    s->len += len;
    while (len) {
        size_t k = 64 - s->n;
        if (k > len) k = len;
        memcpy(s->buf + s->n, p, k);
        s->n += k; p += k; len -= k;
        if (s->n == 64) { sha256_blk(s, s->buf); s->n = 0; }
    }
}

static void sha256_final(sha256_t *s, uint8_t out[32])
{
    uint64_t bits = s->len * 8;
    uint8_t pad = 0x80, z = 0, lb[8];
    int i;
    sha256_update(s, &pad, 1);
    while (s->n != 56) sha256_update(s, &z, 1);
    for (i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_update(s, lb, 8);
    for (i = 0; i < 8; i++) {
        out[4*i] = (uint8_t)(s->h[i] >> 24); out[4*i+1] = (uint8_t)(s->h[i] >> 16);
        out[4*i+2] = (uint8_t)(s->h[i] >> 8); out[4*i+3] = (uint8_t)s->h[i];
    }
}

/* HMAC-SHA256(key, m1 || m2 || m3) */
static void hmac_sha256(const uint8_t *key, size_t kl, const void *m1, size_t l1,
                        const void *m2, size_t l2, const void *m3, size_t l3, uint8_t out[32])
{
    uint8_t k[64], pad[64], ih[32];
    sha256_t s;
    int i;
    memset(k, 0, sizeof k);
    if (kl > 64) { sha256_init(&s); sha256_update(&s, key, kl); sha256_final(&s, k); }
    else memcpy(k, key, kl);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha256_init(&s); sha256_update(&s, pad, 64);
    sha256_update(&s, m1, l1);
    if (m2) sha256_update(&s, m2, l2);
    if (m3) sha256_update(&s, m3, l3);
    sha256_final(&s, ih);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    sha256_init(&s); sha256_update(&s, pad, 64); sha256_update(&s, ih, 32);
    sha256_final(&s, out);
    memset(k, 0, sizeof k); memset(pad, 0, sizeof pad);
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    while (n--) d |= *a++ ^ *b++;
    return d == 0;
}

/* ---------- 基础工具 ---------- */
static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)(v >> 32)); put32(p + 4, (uint32_t)v); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t get64(const uint8_t *p) { return (uint64_t)get32(p) << 32 | get32(p + 4); }

static void rand_bytes(void *buf, size_t n)
{
    uint8_t *p = buf;
    while (n) {
        ssize_t r = getrandom(p, n > 256 ? 256 : n, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (fd < 0 || read(fd, p, n) != (ssize_t)n) { perror("random"); exit(1); }
            close(fd);
            return;
        }
        p += r; n -= (size_t)r;
    }
}

static uint64_t g_now;   /* CLOCK_MONOTONIC, ns */
static void now_update(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    g_now = (uint64_t)ts.tv_sec * NS + (uint64_t)ts.tv_nsec;
}

static const char *fmt_bytes(char *b, size_t n, double v)
{
    static const char *u[] = { "B", "KB", "MB", "GB", "TB" };
    int i = 0;
    while (v >= 1024 && i < 4) { v /= 1024; i++; }
    snprintf(b, n, i ? "%.2f %s" : "%.0f %s", v, u[i]);
    return b;
}

static const char *fmt_rate(char *b, size_t n, double bytes_per_s)
{
    static const char *u[] = { "bps", "Kbps", "Mbps", "Gbps", "Tbps" };
    double v = bytes_per_s * 8;
    int i = 0;
    while (v >= 1000 && i < 4) { v /= 1000; i++; }
    snprintf(b, n, "%.2f %s", v, u[i]);
    return b;
}

/* ---------- 配置 ---------- */
struct cidr { uint8_t a[16]; int plen; };

static struct {
    int server;
    const char *host;
    int port;
    uint8_t key[256];
    size_t keylen;
    int family;
    const char *bind;
    const char *iface;
    double interval;
    int quiet;
    uint64_t idle_ns;
    int window;
    /* client */
    int mode, par;
    uint64_t dur_ms, max_bytes, up_rate, down_rate, total_rate;
    uint64_t conn_to_ns;
    /* server */
    int max_sess, once;
    uint64_t srv_max_time_ms, srv_max_rate, srv_max_bytes;
    struct cidr allow[MAX_ALLOW];
    int nallow;
    /* SOCKS5 代理 (仅客户端) */
    int proxy, proxy_rdns;
    char proxy_host[256], proxy_user[256], proxy_pass[256];
    int proxy_port;
    size_t proxy_ulen, proxy_plen;
} C;

/* ---------- 连接 / 会话 ---------- */
enum { CK_FREE = 0, CK_LISTEN, CK_SIG, CK_PENDING, CK_CTRL, CK_DATA };
enum { ST_CONNECTING = 1, ST_SOCKS_GREET, ST_SOCKS_AUTH, ST_SOCKS_CONN, ST_HELLO, ST_REPLY, ST_AUTHWAIT, ST_READY };
enum { SS_FREE = 0, SS_HS, SS_JOIN, SS_RUN, SS_STOPREQ, SS_STOPPING, SS_DONE };

struct tb { double rate, tokens, cap, chunk, minio; uint64_t last; };

struct sess;
struct conn {
    int fd;
    uint8_t kind, st, dead;
    uint8_t can_tx, can_rx, thr_tx, thr_rx, eof_rx, shut_tx, got_pre;
    uint32_t evmask;
    int idx;
    struct sess *s;
    uint64_t deadline, wake;
    uint8_t snonce[16], cnonce[16];
    uint8_t buf[272];   /* 握手报文; SOCKS5 应答最长 4+1+255+2 字节 */
    uint32_t blen;
    struct sockaddr_storage peer;
};

struct sess {
    int st;
    uint32_t id;
    int mode, nstreams, joined, rx_open, stop_reason, have_result, failed;
    struct conn *ctrl;
    struct conn *data[MAX_STREAMS];
    uint64_t dur_ms, max_bytes;
    uint64_t req_up, req_down, req_total;
    struct tb tbtx, tbrx, tbtot;
    uint64_t t_start, t_stop, t_act, deadline, next_rep, rep_t, rep_tx, rep_rx;
    uint64_t tx, rx, peer_rx, peer_tx;
    uint32_t peer_ms, srv_cap_ms;
    uint64_t srv_cap_rate;
    uint8_t addr[16];
    char peerstr[280];
};

static struct conn g_conns[MAX_CONNS];
static struct sess g_sess[MAX_SESS];
static int g_ep = -1, g_npending, g_need_reap, g_running = 1, g_exit = 0;
static int g_tty, g_live, g_shutting;
static uint64_t g_next, g_shut_deadline;
static uint8_t g_txbuf[TXBUF_SZ];
static uint8_t g_rxbuf[RXBUF_SZ];
static struct sockaddr_storage g_raddr, g_baddr, g_caddr;  /* 目标 / 本地出口 / 实际 connect 的地址 */
static socklen_t g_rlen, g_blen, g_clen;
static char g_tdomain[256];   /* socks5h: 交给代理解析的目标域名 */
static struct sess *S;   /* 客户端会话 */

static void timer_at(uint64_t t) { if (t && (g_next == 0 || t < g_next)) g_next = t; }

static void live_clear(void)
{
    if (g_live) { fputs("\r\033[K", stdout); g_live = 0; }
}

static void logmsg(const char *fmt, ...)
{
    char ts[32];
    time_t t = time(NULL);
    struct tm tm;
    va_list ap;
    live_clear();
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm);
    printf("[%s] ", ts);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

static void errmsg(const char *fmt, ...)
{
    va_list ap;
    live_clear();
    fflush(stdout);
    fputs("tinyflow: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* 统一为 16 字节 (IPv4 映射到 ::ffff:a.b.c.d) */
static void addr16(const struct sockaddr_storage *ss, uint8_t out[16])
{
    memset(out, 0, 16);
    if (ss->ss_family == AF_INET) {
        out[10] = out[11] = 0xff;
        memcpy(out + 12, &((const struct sockaddr_in *)ss)->sin_addr, 4);
    } else {
        memcpy(out, &((const struct sockaddr_in6 *)ss)->sin6_addr, 16);
    }
}

static const char *addr_str(const struct sockaddr_storage *ss, char *b, size_t n, int with_port)
{
    char ip[INET6_ADDRSTRLEN];
    uint8_t a[16];
    int port;
    addr16(ss, a);
    if (!memcmp(a, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12)) {
        inet_ntop(AF_INET, a + 12, ip, sizeof ip);
        port = ss->ss_family == AF_INET ? ntohs(((const struct sockaddr_in *)ss)->sin_port)
                                         : ntohs(((const struct sockaddr_in6 *)ss)->sin6_port);
        if (with_port) snprintf(b, n, "%s:%d", ip, port); else snprintf(b, n, "%s", ip);
    } else {
        inet_ntop(AF_INET6, a, ip, sizeof ip);
        port = ntohs(((const struct sockaddr_in6 *)ss)->sin6_port);
        if (with_port) snprintf(b, n, "[%s]:%d", ip, port); else snprintf(b, n, "%s", ip);
    }
    return b;
}

static uint64_t minnz(uint64_t a, uint64_t b) { return !a ? b : !b ? a : (a < b ? a : b); }

/*
 * 在总带宽 R 下确定上/下行各自的速率 (客户端和服务端用同一算法, 结果一致):
 *  - 单向: 该方向不超过 R
 *  - 双向: 都未指定则各一半; 只指定一个则另一方向分得剩余;
 *          两者之和超过 R 则按比例缩放.
 * 总令牌桶仍作为硬上限生效; 预先拆分是为了避免两个方向争抢同一个桶.
 */
static void rate_split(int both, uint64_t R, uint64_t *u, uint64_t *d)
{
    if (!R) return;
    if (!both) { *u = minnz(*u, R); *d = minnz(*d, R); return; }
    if (!*u && !*d) *u = *d = R / 2;
    else if (!*u) *u = *d < R ? R - *d : R / 2;
    else if (!*d) *d = *u < R ? R - *u : R / 2;
    if (*u + *d > R) {
        double k = (double)R / (double)(*u + *d);
        *u = (uint64_t)(*u * k);
        *d = (uint64_t)(*d * k);
    }
}

/* ---------- 令牌桶 ---------- */
static void tb_init(struct tb *b, uint64_t rate)
{
    memset(b, 0, sizeof *b);
    if (!rate) return;
    b->rate = (double)rate;
    b->chunk = b->rate / 100;                 /* 约 10 ms 的令牌 */
    if (b->chunk < 4096) b->chunk = 4096;
    if (b->chunk > 1048576) b->chunk = 1048576;
    if (b->chunk > b->rate / 4) b->chunk = b->rate / 4 < 1 ? 1 : b->rate / 4;   /* 极低速率时缩小粒度 */
    b->minio = b->chunk < MIN_IO ? b->chunk : MIN_IO;
    b->cap = b->rate / 10;                    /* 最多 100 ms 突发 */
    if (b->cap < 2 * b->chunk) b->cap = 2 * b->chunk;
    b->tokens = b->chunk;
    b->last = g_now;
}

static void tb_refill(struct tb *b)
{
    if (!b->rate || g_now <= b->last) return;
    b->tokens += (double)(g_now - b->last) * b->rate / 1e9;
    if (b->tokens > b->cap) b->tokens = b->cap;
    b->last = g_now;
}

/* 返回当前可用字节, 0 表示需要等待 *wait 纳秒 */
static size_t sess_avail(struct sess *s, int tx, size_t want, uint64_t *wait)
{
    struct tb *bs[2] = { tx ? &s->tbtx : &s->tbrx, &s->tbtot };
    double a = (double)want;
    uint64_t w = 0;
    int i;
    for (i = 0; i < 2; i++) {
        struct tb *b = bs[i];
        if (!b->rate) continue;
        tb_refill(b);
        if (b->tokens < b->minio) {
            uint64_t ww = (uint64_t)((b->chunk - b->tokens) * 1e9 / b->rate) + 1;
            if (ww > w) w = ww;
            a = 0;
        } else if (b->tokens < a) {
            a = b->tokens;
        }
    }
    *wait = w;
    return (size_t)a;
}

static void sess_consume(struct sess *s, int tx, size_t n)
{
    struct tb *b = tx ? &s->tbtx : &s->tbrx;
    if (b->rate) b->tokens -= (double)n;
    if (s->tbtot.rate) s->tbtot.tokens -= (double)n;
}

/* ---------- 连接管理 ---------- */
static struct conn *conn_new(int fd, int kind)
{
    int i;
    for (i = 0; i < MAX_CONNS; i++) {
        struct conn *c = &g_conns[i];
        if (c->kind == CK_FREE && !c->dead) {
            memset(c, 0, sizeof *c);
            c->fd = fd;
            c->kind = (uint8_t)kind;
            c->idx = -1;
            return c;
        }
    }
    return NULL;
}

static void conn_upd(struct conn *c)
{
    struct sess *s = c->s;
    uint32_t m = 0;
    if (c->fd < 0) return;
    if (c->kind == CK_LISTEN || c->kind == CK_SIG) m = EPOLLIN;
    else if (c->st == ST_CONNECTING) m = EPOLLOUT;
    else if (c->st != ST_READY || c->kind == CK_CTRL) m = EPOLLIN;
    else if (s && s->st >= SS_RUN && s->st <= SS_STOPPING) {
        if (c->can_rx && !c->eof_rx && !c->thr_rx) m |= EPOLLIN;
        if (c->can_tx && !c->shut_tx && !c->thr_tx && s->st == SS_RUN) m |= EPOLLOUT;
    }
    if (m != c->evmask) {
        struct epoll_event ev;
        ev.events = m;
        ev.data.ptr = c;
        epoll_ctl(g_ep, EPOLL_CTL_MOD, c->fd, &ev);
        c->evmask = m;
    }
}

static int conn_add(struct conn *c)
{
    struct epoll_event ev;
    ev.events = 0;
    ev.data.ptr = c;
    c->evmask = 0;
    if (epoll_ctl(g_ep, EPOLL_CTL_ADD, c->fd, &ev) < 0) return -1;
    conn_upd(c);
    return 0;
}

static void conn_close(struct conn *c)
{
    if (c->fd < 0) return;
    close(c->fd);   /* close 自动从 epoll 移除 */
    c->fd = -1;
    if (c->kind == CK_PENDING) g_npending--;
    if (c->s) {
        if (c->s->ctrl == c) c->s->ctrl = NULL;
        if (c->idx >= 0 && c->idx < MAX_STREAMS && c->s->data[c->idx] == c) c->s->data[c->idx] = NULL;
    }
    c->dead = 1;
    c->kind = CK_FREE;
    g_need_reap = 1;
}

static void reap(void)
{
    int i;
    for (i = 0; i < MAX_CONNS; i++) g_conns[i].dead = 0;
    g_need_reap = 0;
}

static int sock_send_all(struct conn *c, const void *p, size_t n)
{
    ssize_t r = send(c->fd, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
    return r == (ssize_t)n ? 0 : -1;   /* 控制报文很小, 新连接的发送缓冲区必然放得下 */
}

/* 返回 1: 已读满 need 字节; 0: 需要等待; -1: EOF(errno=0) 或错误 */
static int read_exact(struct conn *c, uint32_t need)
{
    while (c->blen < need) {
        ssize_t r = recv(c->fd, c->buf + c->blen, need - c->blen, MSG_DONTWAIT);
        if (r > 0) { c->blen += (uint32_t)r; continue; }
        if (r == 0) { errno = 0; return -1; }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        return -1;
    }
    return 1;
}

static void sock_opts(int fd, int data)
{
    int one = 1;
    if (!data) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (data && C.window > 0) {
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &C.window, sizeof C.window);
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &C.window, sizeof C.window);
    }
}

/* ---------- 协议报文 ---------- */
static void build_hello(uint8_t *b, const uint8_t snonce[16])
{
    memcpy(b, "TFH1", 4);
    b[4] = PROTO_VER; b[5] = b[6] = b[7] = 0;
    memcpy(b + 8, snonce, 16);
}

/*
 * AUTH (100 字节):
 *  0 "TFA1" | 4 type | 5 mode | 6 nstreams | 7 idx | 8 session u32 | 12 duration_ms u32
 * 16 reserved u32 | 20 max_bytes u64 | 28 up_rate | 36 down_rate | 44 total_rate
 * 52 cnonce[16] | 68 hmac[32] = HMAC(key, bytes[0..68) || snonce)
 */
static void build_auth(uint8_t *b, struct conn *c, int type)
{
    memset(b, 0, AUTH_LEN);
    memcpy(b, "TFA1", 4);
    b[4] = (uint8_t)type;
    b[5] = (uint8_t)C.mode;
    b[6] = (uint8_t)S->nstreams;
    b[7] = (uint8_t)(c->idx < 0 ? 0 : c->idx);
    put32(b + 8, S->id);
    put32(b + 12, (uint32_t)C.dur_ms);
    put64(b + 20, C.max_bytes);
    put64(b + 28, C.up_rate);
    put64(b + 36, C.down_rate);
    put64(b + 44, C.total_rate);
    rand_bytes(c->cnonce, 16);
    memcpy(b + 52, c->cnonce, 16);
    hmac_sha256(C.key, C.keylen, b, 68, c->snonce, 16, NULL, 0, b + 68);
}

/*
 * REPLY (56 字节):
 *  0 "TFR1" | 4 status | 8 session u32 | 12 srv_max_time_ms u32 | 16 srv_max_rate u64
 * 24 hmac[32] = HMAC(key, bytes[0..24) || cnonce || snonce)   (失败时 hmac 全 0)
 */
static void send_reply(struct conn *c, int status, uint32_t sid, uint32_t cap_ms, uint64_t cap_rate)
{
    uint8_t b[REPLY_LEN];
    memset(b, 0, sizeof b);
    memcpy(b, "TFR1", 4);
    b[4] = (uint8_t)status;
    put32(b + 8, sid);
    put32(b + 12, cap_ms);
    put64(b + 16, cap_rate);
    if (status == RS_OK) hmac_sha256(C.key, C.keylen, b, 24, c->cnonce, 16, c->snonce, 16, b + 24);
    sock_send_all(c, b, sizeof b);
}

static void send_ctrl(struct conn *c, int type, int reason)
{
    uint8_t b[2] = { (uint8_t)type, (uint8_t)reason };
    if (c && c->fd >= 0) sock_send_all(c, b, type == MSG_START ? 1 : 2);
}

static int ctrl_msg_len(uint8_t t)
{
    return t == MSG_START ? 1 : t == MSG_STOP ? 2 : t == MSG_RESULT ? RESULT_LEN : 0;
}

static void dirs_for(int mode, int nstreams, int idx, int server, uint8_t *tx, uint8_t *rx)
{
    int up = 0, down = 0;
    switch (mode) {
    case M_UP: up = 1; break;
    case M_DOWN: down = 1; break;
    case M_DUPLEX: up = down = 1; break;
    case M_BIDIR: if (idx < nstreams / 2) up = 1; else down = 1; break;
    }
    *tx = (uint8_t)(server ? down : up);
    *rx = (uint8_t)(server ? up : down);
}

/* ---------- 数据收发 (双端共用) ---------- */
static void on_data_error(struct conn *c, int err);
static void on_rx_done(struct sess *s);
static void on_bytes_limit(struct sess *s);

static void throttle(struct conn *c, int tx, uint64_t w)
{
    if (tx) c->thr_tx = 1; else c->thr_rx = 1;
    if (!c->wake || g_now + w < c->wake) c->wake = g_now + w;
    timer_at(c->wake);
    conn_upd(c);
}

static void rx_eof(struct conn *c)
{
    struct sess *s = c->s;
    if (c->can_rx && !c->eof_rx) { c->eof_rx = 1; s->rx_open--; }
    if (!c->can_tx || c->shut_tx) conn_close(c);
    else conn_upd(c);
    on_rx_done(s);
}

static void do_rx(struct conn *c)
{
    struct sess *s = c->s;
    int i;
    for (i = 0; i < 4 && c->fd >= 0; i++) {
        uint64_t w;
        size_t n = sess_avail(s, 0, RXBUF_SZ, &w);
        ssize_t r;
        if (!n) { throttle(c, 0, w); return; }
        /* MSG_TRUNC: TCP 下内核直接丢弃数据, 不复制到用户态 */
        r = recv(c->fd, g_rxbuf, n, MSG_DONTWAIT | MSG_TRUNC);
        if (r > 0) {
            sess_consume(s, 0, (size_t)r);
            s->rx += (uint64_t)r;
            s->t_act = g_now;
            if (s->max_bytes && s->tx + s->rx >= s->max_bytes) { on_bytes_limit(s); return; }
            if ((size_t)r < n) return;
            continue;
        }
        if (r == 0) { rx_eof(c); return; }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
        on_data_error(c, errno);
        return;
    }
}

static void do_tx(struct conn *c)
{
    struct sess *s = c->s;
    int i;
    for (i = 0; i < 4 && c->fd >= 0 && s->st == SS_RUN; i++) {
        uint64_t w;
        size_t n = TXBUF_SZ;
        ssize_t r;
        if (s->max_bytes) {
            uint64_t used = s->tx + s->rx;
            if (used >= s->max_bytes) { on_bytes_limit(s); return; }
            if (s->max_bytes - used < n) n = (size_t)(s->max_bytes - used);
        }
        n = sess_avail(s, 1, n, &w);
        if (!n) { throttle(c, 1, w); return; }
        r = send(c->fd, g_txbuf, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (r > 0) {
            sess_consume(s, 1, (size_t)r);
            s->tx += (uint64_t)r;
            s->t_act = g_now;
            if ((size_t)r < n) return;
            continue;
        }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        on_data_error(c, r < 0 ? errno : EPIPE);
        return;
    }
}

/* EPOLLHUP/EPOLLERR: 先把残留数据读完, 再判断是正常结束还是异常 */
static void data_hup(struct conn *c)
{
    int err = 0;
    socklen_t l = sizeof err;
    getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &l);
    if (c->can_rx && !c->eof_rx && !err) {
        for (;;) {
            ssize_t r = recv(c->fd, g_rxbuf, RXBUF_SZ, MSG_DONTWAIT | MSG_TRUNC);
            if (r > 0) { c->s->rx += (uint64_t)r; continue; }
            if (r < 0 && errno != EINTR && errno != EAGAIN) err = errno;
            break;
        }
    }
    if (err) { on_data_error(c, err); return; }
    if (c->can_rx && !c->eof_rx) { c->eof_rx = 1; c->s->rx_open--; }
    c->shut_tx = 1;
    conn_close(c);
    on_rx_done(c->s);
}

static void sess_stop_tx(struct sess *s)
{
    int i;
    for (i = 0; i < MAX_STREAMS; i++) {
        struct conn *c = s->data[i];
        if (!c || c->fd < 0 || !c->can_tx || c->shut_tx) continue;
        shutdown(c->fd, SHUT_WR);
        c->shut_tx = 1;
        if (!c->can_rx || c->eof_rx) conn_close(c);
        else conn_upd(c);
    }
}

static void sess_set_run(struct sess *s)
{
    int i;
    s->st = SS_RUN;
    s->t_start = s->t_act = s->rep_t = g_now;
    s->rep_tx = s->rep_rx = 0;
    if (C.interval > 0) { s->next_rep = g_now + (uint64_t)(C.interval * 1e9); timer_at(s->next_rep); }
    for (i = 0; i < MAX_STREAMS; i++) if (s->data[i]) conn_upd(s->data[i]);
    timer_at(g_now + C.idle_ns);
}

static void sess_report(struct sess *s)
{
    char a[32], b[32], c1[32], d[32];
    double dt = (double)(g_now - s->rep_t) / 1e9;
    double el = (double)(g_now - s->t_start) / 1e9;
    uint64_t up, down, upt, downt;
    if (dt <= 0) return;
    if (C.server) { up = s->rx - s->rep_rx; down = s->tx - s->rep_tx; upt = s->rx; downt = s->tx; }
    else { up = s->tx - s->rep_tx; down = s->rx - s->rep_rx; upt = s->tx; downt = s->rx; }
    s->rep_tx = s->tx; s->rep_rx = s->rx; s->rep_t = g_now;
    fmt_rate(a, sizeof a, up / dt); fmt_rate(b, sizeof b, down / dt);
    fmt_bytes(c1, sizeof c1, (double)upt); fmt_bytes(d, sizeof d, (double)downt);
    if (C.server) {
        printf("[会话 %08x %s] %7.1fs 上行 %12s 下行 %12s | 累计 上 %10s 下 %10s\n",
               s->id, s->peerstr, el, a, b, c1, d);
    } else {
        char line[512];
        struct winsize ws;
        int w = 0, i;
        snprintf(line, sizeof line, "[%6.1fs] %s %s | 上行 %s 下行 %s | 累计 上 %s 下 %s",
                 el, s->st == SS_RUN ? "运行中" : "停止中", s->peerstr, a, b, c1, d);
        /* 估算显示宽度: 中文按 2 列计; 终端太窄会折行, 此时改为逐行输出 */
        for (i = 0; line[i]; i++) {
            unsigned char ch = (unsigned char)line[i];
            if (ch < 0x80) w++;
            else if (ch >= 0xe0) w += 2;
        }
        live_clear();
        fputs(line, stdout);
        if (g_tty && ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > w) g_live = 1;
        else putchar('\n');
    }
    fflush(stdout);
}

/* ======================================================================
 *                                服务端
 * ====================================================================== */
struct ban { uint8_t a[16]; int fails; uint64_t first, until; };
static struct ban g_ban[BAN_SLOTS];

static void ban_key(const uint8_t a[16], uint8_t k[16])
{
    memcpy(k, a, 16);
    if (memcmp(a, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12)) memset(k + 8, 0, 8); /* IPv6 按 /64 统计 */
}

static struct ban *ban_find(const uint8_t a[16], int create)
{
    uint8_t k[16];
    struct ban *old = &g_ban[0];
    int i;
    ban_key(a, k);
    for (i = 0; i < BAN_SLOTS; i++) {
        if (g_ban[i].fails && !memcmp(g_ban[i].a, k, 16)) return &g_ban[i];
        if (g_ban[i].first < old->first) old = &g_ban[i];
    }
    if (!create) return NULL;
    for (i = 0; i < BAN_SLOTS; i++) if (!g_ban[i].fails) { old = &g_ban[i]; break; }
    memset(old, 0, sizeof *old);
    memcpy(old->a, k, 16);
    return old;
}

static int ban_check(const uint8_t a[16])
{
    struct ban *b = ban_find(a, 0);
    return b && b->until > g_now;
}

static void ban_fail(const uint8_t a[16], const char *ip)
{
    struct ban *b = ban_find(a, 1);
    if (!b->fails || g_now - b->first > 60 * NS) { b->fails = 0; b->first = g_now; b->until = 0; }
    if (++b->fails >= BAN_FAILS) {
        b->until = g_now + (uint64_t)BAN_SECS * NS;
        logmsg("安全: %s 认证失败次数过多, 封禁 %d 秒", ip, BAN_SECS);
    }
}

static int allow_check(const uint8_t a[16])
{
    int i, j;
    if (!C.nallow) return 1;
    for (i = 0; i < C.nallow; i++) {
        const struct cidr *r = &C.allow[i];
        int ok = 1, bits = r->plen;
        for (j = 0; j < 16 && bits > 0; j++, bits -= 8) {
            uint8_t m = bits >= 8 ? 0xff : (uint8_t)(0xff << (8 - bits));
            if ((a[j] & m) != (r->a[j] & m)) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    return 0;
}

static int nsessions(void)
{
    int i, n = 0;
    for (i = 0; i < MAX_SESS; i++) if (g_sess[i].st != SS_FREE) n++;
    return n;
}

static void srv_sess_free(struct sess *s, const char *why)
{
    char a[32], b[32], r1[32], r2[32];
    double el;
    int i;
    if (s->st == SS_FREE) return;
    if (s->t_start) {
        el = (double)((s->t_stop ? s->t_stop : g_now) - s->t_start) / 1e9;
        if (el <= 0) el = 1e-9;
        logmsg("会话 %08x 结束 (%s): 时长 %.2fs 上行接收 %s (%s) 下行发送 %s (%s)",
               s->id, why, el, fmt_bytes(a, sizeof a, (double)s->rx), fmt_rate(r1, sizeof r1, s->rx / el),
               fmt_bytes(b, sizeof b, (double)s->tx), fmt_rate(r2, sizeof r2, s->tx / el));
    } else {
        logmsg("会话 %08x 结束 (%s)", s->id, why);
    }
    for (i = 0; i < MAX_STREAMS; i++) if (s->data[i]) conn_close(s->data[i]);
    if (s->ctrl) conn_close(s->ctrl);
    memset(s, 0, sizeof *s);
    if (C.once && !g_shutting) { g_shutting = 1; g_shut_deadline = g_now; }
    if (g_shutting) timer_at(g_now);   /* 退出流程中: 尽快检查是否可以退出 */
}

static void srv_send_result(struct sess *s)
{
    uint8_t b[RESULT_LEN];
    uint64_t el = (s->t_stop ? s->t_stop : g_now) - s->t_start;
    b[0] = MSG_RESULT;
    put64(b + 1, s->rx);
    put64(b + 9, s->tx);
    put32(b + 17, (uint32_t)(el / MS));
    if (s->ctrl) sock_send_all(s->ctrl, b, sizeof b);
    srv_sess_free(s, stop_desc[s->stop_reason]);
}

/* 服务端主动要求停止 (时长/流量上限, 服务端退出) */
static void srv_request_stop(struct sess *s, int reason)
{
    if (s->st != SS_RUN) return;
    s->st = SS_STOPREQ;
    s->stop_reason = reason;
    s->t_stop = g_now;
    send_ctrl(s->ctrl, MSG_STOP, reason);
    sess_stop_tx(s);
    s->deadline = g_now + STOP_TIMEOUT * MS;
    timer_at(s->deadline);
}

/* 客户端发来 STOP */
static void srv_stopping(struct sess *s, int reason)
{
    if (s->st != SS_RUN && s->st != SS_STOPREQ) return;
    if (s->st == SS_RUN) { s->stop_reason = reason; s->t_stop = g_now; }
    s->st = SS_STOPPING;
    sess_stop_tx(s);
    s->deadline = g_now + STOP_TIMEOUT * MS;
    timer_at(s->deadline);
    if (s->rx_open <= 0) srv_send_result(s);
}

static void srv_accept(int lfd)
{
    for (;;) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        uint8_t a[16], hello[HELLO_LEN];
        char ip[64];
        struct conn *c;
        int fd = accept4(lfd, (struct sockaddr *)&ss, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EMFILE || errno == ENFILE) errmsg("accept: %s", strerror(errno));
            return;
        }
        addr16(&ss, a);
        if (g_shutting || !allow_check(a) || ban_check(a)) {
            if (!g_shutting && !ban_check(a)) logmsg("拒绝: %s 不在访问控制白名单中", addr_str(&ss, ip, sizeof ip, 0));
            close(fd);
            continue;
        }
        if (g_npending >= MAX_PENDING || !(c = conn_new(fd, CK_PENDING))) { close(fd); continue; }
        g_npending++;
        c->peer = ss;
        c->st = ST_AUTHWAIT;
        c->deadline = g_now + HS_TIMEOUT * MS;
        timer_at(c->deadline);
        rand_bytes(c->snonce, 16);
        build_hello(hello, c->snonce);
        if (conn_add(c) < 0 || sock_send_all(c, hello, sizeof hello) < 0) conn_close(c);
    }
}

static struct sess *srv_find_sess(uint32_t id)
{
    int i;
    for (i = 0; i < MAX_SESS; i++) if (g_sess[i].st != SS_FREE && g_sess[i].id == id) return &g_sess[i];
    return NULL;
}


static void srv_auth(struct conn *c)
{
    uint8_t *b = c->buf, mac[32], a[16];
    char ip[64];
    int type = b[4], mode = b[5], ns = b[6], idx = b[7];
    struct sess *s;

    addr16(&c->peer, a);
    addr_str(&c->peer, ip, sizeof ip, 0);
    if (memcmp(b, "TFA1", 4)) {
        send_reply(c, RS_PROTO, 0, 0, 0); conn_close(c);
        ban_fail(a, ip);
        return;
    }
    hmac_sha256(C.key, C.keylen, b, 68, c->snonce, 16, NULL, 0, mac);
    if (!ct_equal(mac, b + 68, 32)) {
        logmsg("认证失败: %s", ip);
        ban_fail(a, ip);
        send_reply(c, RS_AUTH, 0, 0, 0);
        conn_close(c);
        return;
    }
    memcpy(c->cnonce, b + 52, 16);
    c->deadline = 0;
    c->blen = 0;

    if (type == T_CTRL) {
        int i;
        if (mode < M_UP || mode > M_BIDIR || ns < 1 || ns > MAX_STREAMS ||
            (mode == M_BIDIR && (ns & 1)) || (mode != M_BIDIR && ns > MAX_PAR)) {
            send_reply(c, RS_PARAM, 0, 0, 0); conn_close(c); return;
        }
        if (nsessions() >= C.max_sess || g_shutting) {
            logmsg("拒绝: %s 会话数已达上限 (%d)", ip, C.max_sess);
            send_reply(c, RS_BUSY, 0, 0, 0); conn_close(c); return;
        }
        for (i = 0; i < MAX_SESS && g_sess[i].st != SS_FREE; i++) ;
        s = &g_sess[i];
        memset(s, 0, sizeof *s);
        do rand_bytes(&s->id, 4); while (!s->id || srv_find_sess(s->id));
        s->st = SS_JOIN;
        s->mode = mode;
        s->nstreams = ns;
        s->dur_ms = get32(b + 12);
        s->max_bytes = C.srv_max_bytes;   /* 客户端自己的流量上限由客户端执行 */
        s->req_up = get64(b + 28);
        s->req_down = get64(b + 36);
        s->req_total = get64(b + 44);
        s->ctrl = c;
        memcpy(s->addr, a, 16);
        snprintf(s->peerstr, sizeof s->peerstr, "%s", ip);
        s->deadline = g_now + JOIN_TIMEOUT * MS;
        timer_at(s->deadline);
        c->s = s;
        c->kind = CK_CTRL;
        c->st = ST_READY;
        g_npending--;
        sock_opts(c->fd, 0);
        send_reply(c, RS_OK, s->id, (uint32_t)C.srv_max_time_ms, C.srv_max_rate);
        conn_upd(c);
        {
            char tb[32] = "不限";
            if (s->dur_ms) snprintf(tb, sizeof tb, "%.1f 秒", s->dur_ms / 1000.0);
            logmsg("新会话 %08x 来自 %s: 模式 %s(%s) 数据连接 %d 时长 %s", s->id, ip, mode_name[mode], mode_desc[mode], ns, tb);
        }
        return;
    }
    if (type == T_DATA) {
        s = srv_find_sess(get32(b + 8));
        if (!s || s->st != SS_JOIN || memcmp(s->addr, a, 16) || idx >= s->nstreams || s->data[idx]) {
            send_reply(c, s ? RS_PARAM : RS_NOSESS, 0, 0, 0); conn_close(c); return;
        }
        c->s = s;
        c->idx = idx;
        c->kind = CK_DATA;
        c->st = ST_READY;
        g_npending--;
        sock_opts(c->fd, 1);
        dirs_for(s->mode, s->nstreams, idx, 1, &c->can_tx, &c->can_rx);
        if (c->can_rx) s->rx_open++;
        s->data[idx] = c;
        send_reply(c, RS_OK, s->id, 0, 0);
        conn_upd(c);
        if (++s->joined == s->nstreams) {
            uint64_t dur = s->dur_ms ? s->dur_ms + 3000 : 0;   /* 客户端自行计时, 服务端留 3 秒余量兜底 */
            if (C.srv_max_time_ms && (!dur || dur > C.srv_max_time_ms)) dur = C.srv_max_time_ms;
            uint64_t u = s->req_up, d = s->req_down;
            rate_split(s->mode >= M_DUPLEX, C.srv_max_rate, &u, &d);
            tb_init(&s->tbtx, d);
            tb_init(&s->tbrx, u);
            tb_init(&s->tbtot, minnz(s->req_total, C.srv_max_rate));
            send_ctrl(s->ctrl, MSG_START, 0);
            sess_set_run(s);
            s->deadline = dur ? g_now + dur * MS : 0;
            timer_at(s->deadline);
        }
        return;
    }
    send_reply(c, RS_PROTO, 0, 0, 0);
    conn_close(c);
}

static void srv_ctrl_read(struct conn *c)
{
    struct sess *s = c->s;
    for (;;) {
        uint32_t need = c->blen ? (uint32_t)ctrl_msg_len(c->buf[0]) : 1;
        int r;
        if (!need) { srv_sess_free(s, "控制报文错误"); return; }
        r = read_exact(c, need);
        if (r == 0) return;
        if (r < 0) {
            if (s->st == SS_STOPPING || s->st == SS_STOPREQ) srv_sess_free(s, stop_desc[s->stop_reason]);
            else srv_sess_free(s, errno ? strerror(errno) : "客户端断开");
            return;
        }
        if (c->blen < (uint32_t)ctrl_msg_len(c->buf[0])) continue;
        if (c->buf[0] == MSG_STOP) {
            int reason = c->buf[1] <= SR_ERROR ? c->buf[1] : SR_ERROR;
            c->blen = 0;
            if (s->st == SS_JOIN) { srv_sess_free(s, "客户端取消"); return; }
            srv_stopping(s, reason);
            if (s->st == SS_FREE || c->fd < 0) return;
        } else {
            srv_sess_free(s, "控制报文错误");
            return;
        }
    }
}

static int srv_listen(void)
{
    struct addrinfo hints, *res = NULL, *ai;
    char port[16];
    const char *host = C.bind;
    int fd = -1, one = 1, zero = 0, e;
    struct conn *c;

    snprintf(port, sizeof port, "%d", C.port);
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST;
    hints.ai_family = C.family;
    if (!host && C.family != AF_INET) { host = "::"; hints.ai_family = AF_INET6; }
    if ((e = getaddrinfo(host, port, &hints, &res)) != 0) {
        if (!C.bind && C.family == AF_UNSPEC) {
            hints.ai_family = AF_INET; host = "0.0.0.0";
            e = getaddrinfo(host, port, &hints, &res);
        }
        if (e) { errmsg("监听地址无效 %s: %s", host, gai_strerror(e)); return -1; }
    }
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (ai->ai_family == AF_INET6)
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, C.family == AF_INET6 ? &one : &zero, sizeof one);
        if (C.iface && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, C.iface, (socklen_t)strlen(C.iface) + 1) < 0) {
            errmsg("绑定网卡 %s 失败: %s", C.iface, strerror(errno)); close(fd); freeaddrinfo(res); return -1;
        }
        sock_opts(fd, 1);   /* 监听 socket 的缓冲区设置会继承给 accept 的连接 */
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 64) == 0) break;
        e = errno;
        close(fd); fd = -1;
        if (ai->ai_family == AF_INET6 && !C.bind && C.family == AF_UNSPEC) {
            /* 系统禁用 IPv6 时回退到 IPv4 */
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof sin);
            sin.sin_family = AF_INET; sin.sin_port = htons((uint16_t)C.port);
            fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (fd >= 0) {
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                sock_opts(fd, 1);
                if (bind(fd, (struct sockaddr *)&sin, sizeof sin) == 0 && listen(fd, 64) == 0) { host = "0.0.0.0"; break; }
                e = errno; close(fd); fd = -1;
            }
        }
        errno = e;
    }
    freeaddrinfo(res);
    if (fd < 0) { errmsg("监听端口 %d 失败: %s", C.port, strerror(errno)); return -1; }
    c = conn_new(fd, CK_LISTEN);
    conn_add(c);
    logmsg("TinyFlow %s 服务端已启动, 监听 %s%s%s:%d, 最大会话 %d%s",
           TF_VERSION, strchr(host, ':') ? "[" : "", host, strchr(host, ':') ? "]" : "", C.port, C.max_sess,
           C.nallow ? ", 已启用白名单" : "");
    return 0;
}

static void srv_timers(void)
{
    int i;
    for (i = 0; i < MAX_SESS; i++) {
        struct sess *s = &g_sess[i];
        if (s->st == SS_FREE) continue;
        if (s->st == SS_RUN && s->t_act + C.idle_ns <= g_now) { srv_sess_free(s, stop_desc[SR_IDLE]); continue; }
        if (s->deadline && s->deadline <= g_now) {
            s->deadline = 0;
            if (s->st == SS_JOIN) { srv_sess_free(s, "数据连接建立超时"); continue; }
            if (s->st == SS_RUN) srv_request_stop(s, SR_SRV_TIME);
            else if (s->st == SS_STOPREQ || s->st == SS_STOPPING) { srv_send_result(s); continue; }
        }
        if (s->st == SS_RUN) {
            if (s->next_rep && s->next_rep <= g_now) {
                if (!C.quiet) sess_report(s);
                s->next_rep += (uint64_t)(C.interval * 1e9);
                if (s->next_rep <= g_now) s->next_rep = g_now + (uint64_t)(C.interval * 1e9);
            }
            timer_at(s->next_rep);
            timer_at(s->t_act + C.idle_ns);
        }
        timer_at(s->deadline);
    }
    if (g_shutting) {
        if (!nsessions() || g_shut_deadline <= g_now) g_running = 0;
        else timer_at(g_shut_deadline);
    }
}

static void srv_shutdown(void)
{
    int i;
    if (g_shutting) { g_running = 0; return; }
    g_shutting = 1;
    logmsg("收到退出信号, 正在结束所有会话 (再按一次 Ctrl+C 强制退出)");
    for (i = 0; i < MAX_SESS; i++) {
        struct sess *s = &g_sess[i];
        if (s->st == SS_RUN) srv_request_stop(s, SR_SRV_SHUT);
        else if (s->st == SS_JOIN) srv_sess_free(s, stop_desc[SR_SRV_SHUT]);
    }
    g_shut_deadline = g_now + 3 * NS;
    timer_at(g_now);
}

/* ======================================================================
 *                                客户端
 * ====================================================================== */
static void cli_finish(int code);

static void cli_fail(int code, const char *fmt, ...)
{
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    errmsg("%s", msg);
    if (S->st >= SS_RUN) { S->stop_reason = SR_ERROR; if (!S->t_stop) S->t_stop = g_now; S->failed = 1; cli_finish(code); }
    else { g_exit = code; g_running = 0; }
}

static void cli_stop(int reason)
{
    if (S->st != SS_RUN) {
        if (S->st < SS_RUN) { errmsg("测试在开始前被取消"); g_exit = reason == SR_USER ? 130 : 2; g_running = 0; }
        else if (reason == SR_USER) cli_finish(0);   /* 停止阶段再次 Ctrl+C: 立即结束 */
        return;
    }
    S->st = SS_STOPPING;
    S->stop_reason = reason;
    S->t_stop = g_now;
    sess_stop_tx(S);
    send_ctrl(S->ctrl, MSG_STOP, reason);
    S->deadline = g_now + STOP_TIMEOUT * MS;
    timer_at(S->deadline);
}

static void cli_check_done(void)
{
    if (S->st == SS_STOPPING && S->have_result && S->rx_open <= 0) cli_finish(0);
}

static int cli_open(int idx)
{
    struct conn *c;
    int fd = socket(g_caddr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) { cli_fail(2, "socket: %s", strerror(errno)); return -1; }
    if (C.iface && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, C.iface, (socklen_t)strlen(C.iface) + 1) < 0) {
        close(fd); cli_fail(2, "绑定网卡 %s 失败: %s (需要 root 或 CAP_NET_RAW)", C.iface, strerror(errno)); return -1;
    }
    if (g_blen && bind(fd, (struct sockaddr *)&g_baddr, g_blen) < 0) {
        close(fd); cli_fail(2, "绑定本地地址 %s 失败: %s", C.bind, strerror(errno)); return -1;
    }
    sock_opts(fd, idx >= 0);
    c = conn_new(fd, idx < 0 ? CK_CTRL : CK_DATA);
    if (!c) { close(fd); cli_fail(2, "连接槽不足"); return -1; }
    c->s = S;
    c->idx = idx;
    c->st = ST_CONNECTING;
    c->deadline = g_now + C.conn_to_ns;
    timer_at(c->deadline);
    if (idx < 0) S->ctrl = c; else S->data[idx] = c;
    if (connect(fd, (struct sockaddr *)&g_caddr, g_clen) < 0 && errno != EINPROGRESS) {
        int e = errno;
        conn_close(c);
        cli_fail(2, "连接%s %s 失败: %s", C.proxy ? "代理" : "", C.proxy ? C.proxy_host : S->peerstr, strerror(e));
        return -1;
    }
    conn_add(c);
    return 0;
}

static void cli_connected(struct conn *c)
{
    int err = 0;
    socklen_t l = sizeof err;
    getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &l);
    if (err) {
        conn_close(c);
        cli_fail(2, "连接%s %s 失败: %s", C.proxy ? "代理" : "", C.proxy ? C.proxy_host : S->peerstr, strerror(err));
        return;
    }
    if (c->kind == CK_CTRL && !C.quiet) {
        struct sockaddr_storage ls;
        socklen_t ll = sizeof ls;
        char lb[64], pb[300];
        getsockname(c->fd, (struct sockaddr *)&ls, &ll);
        if (C.proxy)
            logmsg("已连接 SOCKS5 代理 %s (本地地址 %s), 正在经代理连接 %s ...",
                   addr_str(&g_caddr, pb, sizeof pb, 1), addr_str(&ls, lb, sizeof lb, 0), S->peerstr);
        else
            logmsg("已连接 %s (本地地址 %s), 正在认证...", S->peerstr, addr_str(&ls, lb, sizeof lb, 0));
    }
    if (C.proxy) {
        /* SOCKS5 问候: 版本 5, 1 种认证方式 (无认证 0x00 或用户名密码 0x02) */
        uint8_t g[3] = { 5, 1, (uint8_t)(C.proxy_ulen ? 2 : 0) };
        if (sock_send_all(c, g, sizeof g) < 0) { conn_close(c); cli_fail(2, "发送 SOCKS5 请求失败"); return; }
        c->st = ST_SOCKS_GREET;
    } else {
        c->st = ST_HELLO;
    }
    conn_upd(c);
}

static const char *socks_err(int rep)
{
    static const char *m[] = { "成功", "代理服务器内部错误", "代理规则不允许该连接", "网络不可达",
                               "目标主机不可达", "目标拒绝连接", "TTL 超时", "代理不支持 CONNECT 命令",
                               "代理不支持该地址类型" };
    return rep >= 0 && rep <= 8 ? m[rep] : "未知错误";
}

static int socks_send_connect(struct conn *c)
{
    uint8_t b[4 + 1 + 255 + 2];
    size_t n = 4;
    b[0] = 5; b[1] = 1; b[2] = 0;   /* VER, CMD=CONNECT, RSV */
    if (g_tdomain[0]) {
        size_t l = strlen(g_tdomain);
        b[3] = 3; b[4] = (uint8_t)l;
        memcpy(b + 5, g_tdomain, l);
        n = 5 + l;
    } else if (g_raddr.ss_family == AF_INET) {
        b[3] = 1;
        memcpy(b + 4, &((struct sockaddr_in *)&g_raddr)->sin_addr, 4);
        n = 8;
    } else {
        b[3] = 4;
        memcpy(b + 4, &((struct sockaddr_in6 *)&g_raddr)->sin6_addr, 16);
        n = 20;
    }
    b[n++] = (uint8_t)(C.port >> 8);
    b[n++] = (uint8_t)C.port;
    return sock_send_all(c, b, n);
}

/* SOCKS5 握手. 返回 1 表示仍在进行或已失败, 0 表示已完成可进入 TinyFlow 握手 */
static int cli_socks(struct conn *c)
{
    int r;
    if (c->st == ST_SOCKS_GREET) {
        r = read_exact(c, 2);
        if (r == 0) return 1;
        if (r < 0 || c->buf[0] != 5) { conn_close(c); cli_fail(2, "SOCKS5 代理握手失败 (对端不是 SOCKS5 代理?)"); return 1; }
        if (c->buf[1] == 0xff) {
            conn_close(c);
            cli_fail(2, C.proxy_ulen ? "SOCKS5 代理不接受用户名密码认证" : "SOCKS5 代理要求认证, 请在 --proxy 中填写 用户名:密码@");
            return 1;
        }
        c->blen = 0;
        if (c->buf[1] == 2 && C.proxy_ulen) {
            uint8_t a[3 + 255 + 255];
            size_t n = 0;
            a[n++] = 1;
            a[n++] = (uint8_t)C.proxy_ulen; memcpy(a + n, C.proxy_user, C.proxy_ulen); n += C.proxy_ulen;
            a[n++] = (uint8_t)C.proxy_plen; memcpy(a + n, C.proxy_pass, C.proxy_plen); n += C.proxy_plen;
            r = sock_send_all(c, a, n);
            memset(a, 0, sizeof a);
            if (r < 0) { conn_close(c); cli_fail(2, "发送 SOCKS5 认证失败"); return 1; }
            c->st = ST_SOCKS_AUTH;
            return 1;
        }
        if (c->buf[1] != 0) { conn_close(c); cli_fail(2, "SOCKS5 代理选择了不支持的认证方式 %d", c->buf[1]); return 1; }
        if (socks_send_connect(c) < 0) { conn_close(c); cli_fail(2, "发送 SOCKS5 请求失败"); return 1; }
        c->st = ST_SOCKS_CONN;
        return 1;
    }
    if (c->st == ST_SOCKS_AUTH) {
        r = read_exact(c, 2);
        if (r == 0) return 1;
        if (r < 0 || c->buf[1] != 0) { conn_close(c); cli_fail(3, "SOCKS5 代理用户名或密码错误"); return 1; }
        c->blen = 0;
        if (socks_send_connect(c) < 0) { conn_close(c); cli_fail(2, "发送 SOCKS5 请求失败"); return 1; }
        c->st = ST_SOCKS_CONN;
        return 1;
    }
    if (c->st == ST_SOCKS_CONN) {
        /* 应答: VER REP RSV ATYP BND.ADDR BND.PORT, 先读 5 字节确定总长度 */
        uint32_t need = 5;
        r = read_exact(c, need);
        if (r == 1) {
            if (c->buf[0] != 5) { conn_close(c); cli_fail(2, "SOCKS5 应答格式错误"); return 1; }
            if (c->buf[1] != 0) {
                int rp = c->buf[1];
                conn_close(c);
                cli_fail(2, "SOCKS5 代理无法连接 %s: %s", S->peerstr, socks_err(rp));
                return 1;
            }
            switch (c->buf[3]) {
            case 1: need = 10; break;
            case 4: need = 22; break;
            case 3: need = 7 + c->buf[4]; break;
            default: conn_close(c); cli_fail(2, "SOCKS5 应答地址类型错误"); return 1;
            }
            r = read_exact(c, need);
        }
        if (r == 0) return 1;
        if (r < 0) { conn_close(c); cli_fail(2, "SOCKS5 代理关闭了连接"); return 1; }
        c->blen = 0;
        c->st = ST_HELLO;
        /* TinyFlow 由服务端先发 HELLO. 但 VLESS 等代理的客户端会等本端先发出数据
         * (最多约 5 秒) 才建立隧道, 双方会互相等待. 所以先发 4 字节前导. */
        if (sock_send_all(c, PREFACE, 4) < 0) { conn_close(c); cli_fail(2, "经代理发送数据失败"); return 1; }
        return 1;   /* 等待 TinyFlow 服务端的 HELLO */
    }
    return 0;
}

static void cli_read_hs(struct conn *c)
{
    int r;
    if (c->st >= ST_SOCKS_GREET && c->st <= ST_SOCKS_CONN) { cli_socks(c); return; }
    if (c->st == ST_HELLO) {
        uint8_t auth[AUTH_LEN];
        r = read_exact(c, HELLO_LEN);
        if (r == 0) return;
        if (r < 0) { int e = errno; conn_close(c); cli_fail(2, "握手失败: %s", e ? strerror(e) : C.proxy
                ? "连接被关闭 (代理可能无法连到目标, 或服务端白名单未包含代理出口 IP / 已被封禁)"
                : "服务端关闭连接 (可能被白名单拒绝或已被封禁)"); return; }
        if (memcmp(c->buf, "TFH1", 4) || c->buf[4] != PROTO_VER) { conn_close(c); cli_fail(2, "对端不是 TinyFlow 服务端或版本不兼容"); return; }
        memcpy(c->snonce, c->buf + 8, 16);
        c->blen = 0;
        build_auth(auth, c, c->kind == CK_CTRL ? T_CTRL : T_DATA);
        if (sock_send_all(c, auth, sizeof auth) < 0) { conn_close(c); cli_fail(2, "发送认证失败"); return; }
        c->st = ST_REPLY;
        return;
    }
    if (c->st == ST_REPLY) {
        uint8_t mac[32];
        int st;
        r = read_exact(c, REPLY_LEN);
        if (r == 0) return;
        if (r < 0) { int e = errno; conn_close(c); cli_fail(2, "握手失败: %s", e ? strerror(e) : "服务端关闭连接"); return; }
        st = c->buf[4];
        if (memcmp(c->buf, "TFR1", 4)) { conn_close(c); cli_fail(2, "协议错误"); return; }
        if (st != RS_OK) { conn_close(c); cli_fail(3, "服务端拒绝: %s", st <= RS_DENIED ? status_desc[st] : "未知错误"); return; }
        hmac_sha256(C.key, C.keylen, c->buf, 24, c->cnonce, 16, c->snonce, 16, mac);
        if (!ct_equal(mac, c->buf + 24, 32)) { conn_close(c); cli_fail(3, "服务端身份校验失败 (密钥不一致或遭到中间人篡改)"); return; }
        c->blen = 0;
        c->st = ST_READY;
        c->deadline = 0;
        if (c->kind == CK_CTRL) {
            int i;
            char rb[32];
            S->id = get32(c->buf + 8);
            S->srv_cap_ms = get32(c->buf + 12);
            S->srv_cap_rate = get64(c->buf + 16);
            /* 与服务端相同的拆分, 让发送端提前限速, 避免数据积压在内核缓冲区 */
            rate_split(C.mode >= M_DUPLEX, S->srv_cap_rate, &C.up_rate, &C.down_rate);
            C.total_rate = minnz(C.total_rate, S->srv_cap_rate);
            if (!C.quiet) {
                logmsg("认证成功, 会话 %08x, 模式 %s(%s), 数据连接 %d", S->id, mode_name[C.mode], mode_desc[C.mode], S->nstreams);
                if (S->srv_cap_ms || S->srv_cap_rate)
                    logmsg("服务端限制: 时长 %s%u 秒, 速率 %s", S->srv_cap_ms ? "" : "不限 ", S->srv_cap_ms / 1000,
                           S->srv_cap_rate ? fmt_rate(rb, sizeof rb, (double)S->srv_cap_rate) : "不限");
            }
            S->st = SS_JOIN;
            S->deadline = g_now + JOIN_TIMEOUT * MS;
            timer_at(S->deadline);
            conn_upd(c);
            for (i = 0; i < S->nstreams; i++) if (cli_open(i) < 0) return;
        } else {
            dirs_for(C.mode, S->nstreams, c->idx, 0, &c->can_tx, &c->can_rx);
            if (c->can_rx) S->rx_open++;
            S->joined++;
            conn_upd(c);
        }
    }
}

static void cli_ctrl_read(struct conn *c)
{
    for (;;) {
        uint32_t need = c->blen ? (uint32_t)ctrl_msg_len(c->buf[0]) : 1;
        int r;
        if (!need) { cli_fail(2, "控制报文错误"); return; }
        r = read_exact(c, need);
        if (r == 0) return;
        if (r < 0) {
            int e = errno;
            conn_close(c);
            if (S->st == SS_STOPPING && S->have_result) { cli_check_done(); return; }   /* 等待下行数据收完 */
            cli_fail(2, "控制连接断开: %s", e ? strerror(e) : "服务端关闭连接");
            return;
        }
        if (c->blen < (uint32_t)ctrl_msg_len(c->buf[0])) continue;
        c->blen = 0;
        switch (c->buf[0]) {
        case MSG_START:
            if (S->st != SS_JOIN) break;
            tb_init(&S->tbtx, C.up_rate);
            tb_init(&S->tbrx, C.down_rate);
            tb_init(&S->tbtot, C.total_rate);
            sess_set_run(S);
            S->deadline = C.dur_ms ? g_now + C.dur_ms * MS : 0;
            timer_at(S->deadline);
            if (!C.quiet) logmsg("测试开始%s", g_tty ? " (按 Ctrl+C 结束)" : "");
            break;
        case MSG_STOP:
            if (S->st == SS_RUN) {
                int rs = c->buf[1] <= SR_ERROR ? c->buf[1] : SR_ERROR;
                if (rs != SR_SRV_TIME && rs != SR_SRV_BYTES && rs != SR_SRV_SHUT) rs = SR_SRV_SHUT;
                cli_stop(rs);
            }
            break;
        case MSG_RESULT:
            S->peer_rx = get64(c->buf + 1);
            S->peer_tx = get64(c->buf + 9);
            S->peer_ms = get32(c->buf + 17);
            S->have_result = 1;
            cli_check_done();
            return;
        }
        if (c->fd < 0 || !g_running) return;
    }
}

static void cli_finish(int code)
{
    char a[32], b[32], r[32], d[32];
    double el;
    if (!g_running) return;
    g_running = 0;
    g_exit = code ? code : (S->stop_reason == SR_IDLE || S->stop_reason == SR_ERROR ? 2 : 0);
    if (!S->t_stop) S->t_stop = g_now;
    el = (double)(S->t_stop - S->t_start) / 1e9;
    if (el <= 0) el = 1e-9;
    live_clear();
    printf("========== TinyFlow 测试结果 ==========\n");
    printf("对端地址   : %s\n", S->peerstr);
    printf("测试模式   : %s (%s), 并发流 %d, 数据连接 %d\n", mode_name[C.mode], mode_desc[C.mode], C.par, S->nstreams);
    printf("运行时间   : %.2f 秒\n", el);
    if (C.mode != M_DOWN) {
        printf("上行       : 本端发送 %s", fmt_bytes(a, sizeof a, (double)S->tx));
        if (S->have_result) printf(", 对端接收 %s", fmt_bytes(b, sizeof b, (double)S->peer_rx));
        printf(", 平均 %s\n", fmt_rate(r, sizeof r, (S->have_result ? S->peer_rx : S->tx) / el));
    }
    if (C.mode != M_UP) {
        printf("下行       : 本端接收 %s", fmt_bytes(a, sizeof a, (double)S->rx));
        if (S->have_result) printf(", 对端发送 %s", fmt_bytes(b, sizeof b, (double)S->peer_tx));
        printf(", 平均 %s\n", fmt_rate(r, sizeof r, S->rx / el));
    }
    printf("合计流量   : %s\n", fmt_bytes(d, sizeof d, (double)(S->tx + S->rx)));
    printf("结束原因   : %s%s\n", stop_desc[S->stop_reason],
           S->have_result || S->failed ? "" : " (未收到服务端统计)");
    fflush(stdout);
}

static void strip_brackets(const char *in, char *out, size_t n)
{
    size_t l = strlen(in);
    if (l >= n) l = n - 1;
    memcpy(out, in, l);
    out[l] = 0;
    if (out[0] == '[' && l > 2 && out[l - 1] == ']') { out[l - 1] = 0; memmove(out, out + 1, l - 1); }
}

static int is_ip_literal(const char *h)
{
    uint8_t t[16];
    return inet_pton(AF_INET, h, t) == 1 || inet_pton(AF_INET6, h, t) == 1;
}

static int resolve(const char *host, int port, int family, struct sockaddr_storage *out, socklen_t *ol)
{
    struct addrinfo hints, *res;
    char ps[16];
    int e;
    snprintf(ps, sizeof ps, "%d", port);
    memset(&hints, 0, sizeof hints);
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    if ((e = getaddrinfo(host, ps, &hints, &res)) != 0) { errmsg("无法解析 %s: %s", host, gai_strerror(e)); return -1; }
    memcpy(out, res->ai_addr, res->ai_addrlen);
    *ol = res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static int cli_resolve(void)
{
    char host[256];
    int e, lfam = AF_UNSPEC;   /* 本机实际 connect 的地址族 */
    if (strlen(C.host) >= sizeof host) { errmsg("主机名过长"); return -1; }
    strip_brackets(C.host, host, sizeof host);
    if (C.bind) {
        /* 指定了出口地址时, 本机连接的地址 (目标或代理) 必须与之同一地址族 */
        struct addrinfo bh, *br;
        memset(&bh, 0, sizeof bh);
        bh.ai_family = C.proxy ? AF_UNSPEC : C.family;
        bh.ai_flags = AI_NUMERICHOST | AI_PASSIVE;
        if ((e = getaddrinfo(C.bind, NULL, &bh, &br)) != 0) { errmsg("本地地址无效 %s: %s", C.bind, gai_strerror(e)); return -1; }
        memcpy(&g_baddr, br->ai_addr, br->ai_addrlen);
        g_blen = br->ai_addrlen;
        lfam = br->ai_family;
        freeaddrinfo(br);
    }
    if (!C.proxy) {
        if (resolve(host, C.port, lfam != AF_UNSPEC ? lfam : C.family, &g_raddr, &g_rlen) < 0) return -1;
        g_caddr = g_raddr; g_clen = g_rlen;
        addr_str(&g_raddr, S->peerstr, sizeof S->peerstr, 1);
        return 0;
    }
    if (resolve(C.proxy_host, C.proxy_port, lfam, &g_caddr, &g_clen) < 0) return -1;
    if (C.proxy_rdns && !is_ip_literal(host)) {
        /* socks5h: 目标域名交给代理解析 */
        if (strlen(host) > 255) { errmsg("主机名过长"); return -1; }
        strcpy(g_tdomain, host);
        snprintf(S->peerstr, sizeof S->peerstr, "%s:%d", host, C.port);
    } else {
        /* socks5: 本地解析一次, 所有连接都用同一个目标 IP */
        if (resolve(host, C.port, C.family, &g_raddr, &g_rlen) < 0) return -1;
        addr_str(&g_raddr, S->peerstr, sizeof S->peerstr, 1);
    }
    return 0;
}

/* --proxy socks5://[用户名:密码@]主机[:端口]  (socks5h:// 表示由代理解析目标域名) */
static int hexv(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* URL 百分号解码, 结果最长 255 字节 (SOCKS5 用户名/密码长度上限) */
static int pct_decode(const char *in, size_t n, char *out, size_t *ol)
{
    size_t i, o = 0;
    for (i = 0; i < n; i++) {
        if (o >= 255) return -1;
        if (in[i] == '%' && i + 2 < n && hexv(in[i + 1]) >= 0 && hexv(in[i + 2]) >= 0) {
            out[o++] = (char)(hexv(in[i + 1]) * 16 + hexv(in[i + 2]));
            i += 2;
        } else {
            out[o++] = in[i];
        }
    }
    out[o] = 0;
    *ol = o;
    return 0;
}

static int parse_proxy(const char *url)
{
    const char *p, *at, *hp;
    char hostport[300], *colon;
    size_t l;
    if (!strncmp(url, "socks5h://", 10)) { C.proxy_rdns = 1; p = url + 10; }
    else if (!strncmp(url, "socks5://", 9)) { C.proxy_rdns = 0; p = url + 9; }
    else return -1;
    at = strrchr(p, '@');
    hp = p;
    if (at) {
        const char *c = memchr(p, ':', (size_t)(at - p));
        if (!c) return -1;
        if (pct_decode(p, (size_t)(c - p), C.proxy_user, &C.proxy_ulen) ||
            pct_decode(c + 1, (size_t)(at - c - 1), C.proxy_pass, &C.proxy_plen)) return -1;
        if (!C.proxy_ulen) return -1;
        hp = at + 1;
    }
    l = strlen(hp);
    if (l && hp[l - 1] == '/') l--;
    if (!l || l >= sizeof hostport) return -1;
    memcpy(hostport, hp, l);
    hostport[l] = 0;
    C.proxy_port = 1080;
    if (hostport[0] == '[') {
        char *rb = strchr(hostport, ']');
        if (!rb) return -1;
        *rb = 0;
        if (rb[1] == ':') C.proxy_port = atoi(rb + 2); else if (rb[1]) return -1;
        memmove(hostport, hostport + 1, strlen(hostport + 1) + 1);
    } else if ((colon = strrchr(hostport, ':'))) {
        if (strchr(hostport, ':') != colon) return -1;   /* IPv6 需要用 [ ] */
        *colon = 0;
        C.proxy_port = atoi(colon + 1);
    }
    if (C.proxy_port < 1 || C.proxy_port > 65535 || !hostport[0]) return -1;
    strcpy(C.proxy_host, hostport);
    C.proxy = 1;
    return 0;
}

static void cli_timers(void)
{
    int i;
    for (i = 0; i < MAX_CONNS; i++) {
        struct conn *c = &g_conns[i];
        if (c->kind == CK_FREE || c->fd < 0 || !c->deadline) continue;
        if (c->deadline <= g_now) {
            int st = c->st;
            conn_close(c);
            cli_fail(2, "%s %s 超时", st == ST_CONNECTING ? "连接" : "握手", S->peerstr);
            return;
        }
        timer_at(c->deadline);
    }
    if (S->deadline && S->deadline <= g_now) {
        S->deadline = 0;
        if (S->st == SS_JOIN) { cli_fail(2, "等待测试开始超时"); return; }
        if (S->st == SS_RUN) cli_stop(SR_TIME);
        else if (S->st == SS_STOPPING) { cli_finish(0); return; }
    }
    if (S->st == SS_RUN && S->t_act + C.idle_ns <= g_now) {
        errmsg("连接空闲超过 %llu 秒, 停止测试", (unsigned long long)(C.idle_ns / NS));
        cli_stop(SR_IDLE);
    }
    if (S->st == SS_RUN || S->st == SS_STOPPING) {
        if (S->next_rep && S->next_rep <= g_now) {
            if (!C.quiet) sess_report(S);
            S->next_rep += (uint64_t)(C.interval * 1e9);
            if (S->next_rep <= g_now) S->next_rep = g_now + (uint64_t)(C.interval * 1e9);
        }
        timer_at(S->next_rep);
        if (S->st == SS_RUN) timer_at(S->t_act + C.idle_ns);
    }
    timer_at(S->deadline);
}

/* ---------- 双端分发 ---------- */
static void on_data_error(struct conn *c, int err)
{
    struct sess *s = c->s;
    if (s->st == SS_STOPPING || s->st == SS_STOPREQ) {
        /* 结束阶段对端关闭连接属正常现象 */
        if (c->can_rx && !c->eof_rx) { c->eof_rx = 1; s->rx_open--; }
        conn_close(c);
        on_rx_done(s);
        return;
    }
    if (C.server) {
        char why[96];
        snprintf(why, sizeof why, "数据连接异常: %s", strerror(err));
        srv_sess_free(s, why);
    } else {
        conn_close(c);
        cli_fail(2, "数据连接异常: %s", strerror(err));
    }
}

static void on_rx_done(struct sess *s)
{
    if (C.server) { if (s->st == SS_STOPPING && s->rx_open <= 0) srv_send_result(s); }
    else cli_check_done();
}

static void on_bytes_limit(struct sess *s)
{
    if (C.server) srv_request_stop(s, SR_SRV_BYTES);
    else cli_stop(SR_BYTES);
}

static void run_timers(void)
{
    int i;
    g_next = 0;
    /* 令牌桶限速唤醒 */
    for (i = 0; i < MAX_CONNS; i++) {
        struct conn *c = &g_conns[i];
        if (c->fd < 0 || !c->wake || c->kind != CK_DATA) continue;
        if (c->wake <= g_now) { c->wake = 0; c->thr_tx = c->thr_rx = 0; conn_upd(c); }
        else timer_at(c->wake);
    }
    for (i = 0; i < MAX_CONNS; i++) {
        struct conn *c = &g_conns[i];
        if (C.server && c->kind == CK_PENDING && c->fd >= 0 && c->deadline) {
            if (c->deadline <= g_now) conn_close(c);
            else timer_at(c->deadline);
        }
    }
    if (C.server) srv_timers(); else if (g_running) cli_timers();
}

static void on_signal(int sfd)
{
    struct signalfd_siginfo si;
    while (read(sfd, &si, sizeof si) == sizeof si) {
        if (C.server) srv_shutdown();
        else {
            if (S->st == SS_STOPPING) { cli_finish(0); return; }
            cli_stop(SR_USER);
        }
    }
}

static void on_event(struct conn *c, uint32_t ev)
{
    switch (c->kind) {
    case CK_LISTEN: srv_accept(c->fd); return;
    case CK_SIG: on_signal(c->fd); return;
    case CK_PENDING: {
        int r;
        if (!c->got_pre) {
            /* 先读 4 字节: 是前导就丢弃, 否则就是 AUTH 的开头 */
            r = read_exact(c, 4);
            if (r < 0) { conn_close(c); return; }
            if (r == 0) return;
            c->got_pre = 1;
            if (!memcmp(c->buf, PREFACE, 4)) c->blen = 0;
        }
        r = read_exact(c, AUTH_LEN);
        if (r > 0) srv_auth(c);
        else if (r < 0) conn_close(c);
        return; }
    case CK_CTRL:
        if (c->st == ST_CONNECTING) { cli_connected(c); return; }
        if (c->st != ST_READY) { cli_read_hs(c); return; }
        if (C.server) srv_ctrl_read(c); else cli_ctrl_read(c);
        return;
    case CK_DATA:
        if (c->st == ST_CONNECTING) { cli_connected(c); return; }
        if (c->st != ST_READY) { cli_read_hs(c); return; }
        if (ev & (EPOLLERR | EPOLLHUP)) { data_hup(c); return; }
        if ((ev & EPOLLIN) && c->can_rx) do_rx(c);
        if (c->fd >= 0 && (ev & EPOLLOUT)) do_tx(c);
        return;
    }
}

static int event_loop(void)
{
    struct epoll_event evs[64];
    while (g_running) {
        int i, n, to = -1;
        now_update();
        if (g_next) {
            if (g_next <= g_now) { run_timers(); if (g_need_reap) reap(); continue; }
            to = (int)((g_next - g_now + MS - 1) / MS);
        }
        n = epoll_wait(g_ep, evs, 64, to);
        if (n < 0) { if (errno == EINTR) continue; errmsg("epoll_wait: %s", strerror(errno)); return 2; }
        now_update();
        for (i = 0; i < n && g_running; i++) {
            struct conn *c = evs[i].data.ptr;
            if (c->fd < 0 || c->dead) continue;
            on_event(c, evs[i].events);
        }
        if (g_need_reap) reap();
        if (g_next && g_next <= g_now) { run_timers(); if (g_need_reap) reap(); }
    }
    return g_exit;
}

/* ======================================================================
 *                               参数解析
 * ====================================================================== */
static void usage(FILE *f)
{
    fprintf(f,
"TinyFlow %s - 轻量级双向网络性能测试工具\n"
"\n"
"用法:\n"
"  服务端: tinyflow -s [-p 端口] -k 密钥 [选项]\n"
"  客户端: tinyflow -c 服务器地址 [-p 端口] -k 密钥 [选项]\n"
"\n"
"通用选项:\n"
"  -s, --server              服务端模式 (监听端口)\n"
"  -c, --client HOST         客户端模式, 连接到 HOST\n"
"  -p, --port N              端口 (默认 %d)\n"
"  -k, --key KEY             共享密钥 (也可用环境变量 TINYFLOW_KEY)\n"
"  -K, --key-file FILE       从文件读取密钥 (第一行)\n"
"  -4 / -6                   仅使用 IPv4 / IPv6\n"
"  -B, --bind ADDR           服务端: 监听地址; 客户端: 本地出口地址\n"
"  -I, --interface IFACE     绑定网卡 (SO_BINDTODEVICE, 需要 root)\n"
"  -i, --interval SEC        实时统计间隔秒数 (默认 1, 0 关闭)\n"
"  -q, --quiet               静默模式: 不显示实时统计\n"
"  -w, --window SIZE         TCP 收发缓冲区大小 (如 256K, 默认由内核自动调节)\n"
"      --idle-timeout SEC    无数据流动超过该时间视为异常 (默认 10)\n"
"  -h, --help                显示帮助\n"
"  -V, --version             显示版本\n"
"\n"
"客户端选项:\n"
"  -m, --mode MODE           up 单向上传 | down 单向下载 | duplex 全双工(默认)\n"
"                            | bidir 双向同时传输 (上传/下载各用独立连接)\n"
"  -P, --parallel N          每个方向的并发 TCP 流数量 (1-%d, 默认 1)\n"
"  -t, --time SEC            测试时长 (默认 10, 支持 30s/5m/1h, 0 不限)\n"
"  -n, --bytes SIZE          最大传输流量 (上+下合计, 如 500M, 2G)\n"
"  -u, --up-rate RATE        上传限速 (如 100M = 100 Mbit/s, 10MB = 10 MByte/s)\n"
"  -d, --down-rate RATE      下载限速\n"
"  -r, --rate RATE           总带宽限制 (上+下合计)\n"
"      --connect-timeout SEC 连接/握手超时 (默认 5, 使用 --proxy 时默认 15)\n"
"      --proxy URL           经 SOCKS5 代理连接, 如 socks5://127.0.0.1:1080\n"
"                            带认证: socks5://用户名:密码@主机:端口\n"
"                            socks5h:// 表示目标域名由代理解析\n"
"\n"
"服务端选项:\n"
"  -a, --allow CIDR          仅允许这些地址访问, 可重复 (如 1.2.3.0/24, 2001:db8::/32)\n"
"      --max-sessions N      最大同时会话数 (默认 2)\n"
"      --max-time SEC        单次会话最长时长 (默认 0 不限)\n"
"      --max-rate RATE       单次会话总带宽上限\n"
"      --max-bytes SIZE      单次会话最大流量\n"
"  -1, --once                完成一次会话后退出\n"
"\n"
"示例:\n"
"  服务器 A: tinyflow -s -k 'S3cret!'\n"
"  服务器 B: tinyflow -c 203.0.113.10 -k 'S3cret!' -m bidir -t 30 -u 100M -d 200M\n",
    TF_VERSION, DEF_PORT, MAX_PAR);
}

static int parse_num(const char *s, double *v, const char **end)
{
    char *e;
    errno = 0;
    *v = strtod(s, &e);
    if (e == s || errno || *v < 0) return -1;
    *end = e;
    return 0;
}

static double unit_mult(char u, double base)
{
    switch (u) {
    case 'k': case 'K': return base;
    case 'm': case 'M': return base * base;
    case 'g': case 'G': return base * base * base;
    case 't': case 'T': return base * base * base * base;
    }
    return 0;
}

/* 速率: 默认 bit/s, 以 B 结尾表示 Byte/s, 单位 1000 进制. 返回 Byte/s */
static int parse_rate(const char *s, uint64_t *out)
{
    double v, m = 1;
    const char *e;
    int bytes = 0;
    if (parse_num(s, &v, &e)) return -1;
    if (*e && unit_mult(*e, 1000)) { m = unit_mult(*e, 1000); e++; }
    if (*e == 'B') { bytes = 1; e++; if (!strcmp(e, "/s") || !strcmp(e, "ps")) e += strlen(e); }
    else if (!strcmp(e, "bps") || !strcmp(e, "bit") || !strcmp(e, "b") || !strcmp(e, "bit/s")) e += strlen(e);
    if (*e) return -1;
    v *= m;
    if (!bytes) v /= 8;
    if (v > 0 && v < 1) v = 1;
    *out = (uint64_t)v;
    return 0;
}

/* 大小: 1024 进制, K/M/G/T, 可带 B 或 iB */
static int parse_size(const char *s, uint64_t *out)
{
    double v, m = 1;
    const char *e;
    if (parse_num(s, &v, &e)) return -1;
    if (*e && unit_mult(*e, 1024)) { m = unit_mult(*e, 1024); e++; if (*e == 'i') e++; }
    if (*e == 'B' || *e == 'b') e++;
    if (*e) return -1;
    *out = (uint64_t)(v * m);
    return 0;
}

/* 时长: 秒, 可带 s/m/h, 返回 ms */
static int parse_time(const char *s, uint64_t *out_ms)
{
    double v, m = 1000;
    const char *e;
    if (parse_num(s, &v, &e)) return -1;
    if (*e == 's') e++;
    else if (*e == 'm') { m = 60000; e++; }
    else if (*e == 'h') { m = 3600000; e++; }
    if (*e || v * m > 4.0e9) return -1;
    *out_ms = (uint64_t)(v * m);
    return 0;
}

static int parse_cidr(const char *s, struct cidr *c)
{
    char buf[64], *sl;
    struct in_addr a4;
    struct in6_addr a6;
    int plen = -1;
    if (strlen(s) >= sizeof buf) return -1;
    strcpy(buf, s);
    if ((sl = strchr(buf, '/'))) {
        char *e;
        *sl++ = 0;
        plen = (int)strtol(sl, &e, 10);
        if (*e || e == sl) return -1;
    }
    memset(c, 0, sizeof *c);
    if (inet_pton(AF_INET, buf, &a4) == 1) {
        if (plen < 0) plen = 32;
        if (plen > 32) return -1;
        c->a[10] = c->a[11] = 0xff;
        memcpy(c->a + 12, &a4, 4);
        c->plen = plen + 96;
    } else if (inet_pton(AF_INET6, buf, &a6) == 1) {
        if (plen < 0) plen = 128;
        if (plen > 128) return -1;
        memcpy(c->a, &a6, 16);
        c->plen = plen;
    } else return -1;
    return 0;
}

static void set_key(const char *k)
{
    size_t n = strlen(k);
    if (n > sizeof C.key) n = sizeof C.key;
    memcpy(C.key, k, n);
    C.keylen = n;
}

static int load_key_file(const char *path)
{
    char buf[sizeof C.key + 2];
    FILE *f = fopen(path, "r");
    size_t n;
    if (!f) { errmsg("无法读取密钥文件 %s: %s", path, strerror(errno)); return -1; }
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    buf[strcspn(buf, "\r\n")] = 0;
    set_key(buf);
    memset(buf, 0, sizeof buf);
    return 0;
}

static void die_usage(const char *fmt, const char *arg)
{
    fprintf(stderr, "tinyflow: ");
    fprintf(stderr, fmt, arg);
    fprintf(stderr, "\n使用 tinyflow -h 查看帮助\n");
    exit(1);
}

enum { O_IDLE = 256, O_CTO, O_MAXSESS, O_MAXTIME, O_MAXRATE, O_MAXBYTES, O_PROXY };

static void parse_args(int argc, char **argv)
{
    static const struct option lo[] = {
        { "server", 0, 0, 's' }, { "client", 1, 0, 'c' }, { "port", 1, 0, 'p' },
        { "key", 1, 0, 'k' }, { "key-file", 1, 0, 'K' }, { "bind", 1, 0, 'B' },
        { "interface", 1, 0, 'I' }, { "interval", 1, 0, 'i' }, { "quiet", 0, 0, 'q' },
        { "window", 1, 0, 'w' }, { "mode", 1, 0, 'm' }, { "parallel", 1, 0, 'P' },
        { "time", 1, 0, 't' }, { "bytes", 1, 0, 'n' }, { "up-rate", 1, 0, 'u' },
        { "down-rate", 1, 0, 'd' }, { "rate", 1, 0, 'r' }, { "allow", 1, 0, 'a' },
        { "once", 0, 0, '1' }, { "help", 0, 0, 'h' }, { "version", 0, 0, 'V' },
        { "idle-timeout", 1, 0, O_IDLE }, { "connect-timeout", 1, 0, O_CTO },
        { "max-sessions", 1, 0, O_MAXSESS }, { "max-time", 1, 0, O_MAXTIME },
        { "max-rate", 1, 0, O_MAXRATE }, { "max-bytes", 1, 0, O_MAXBYTES },
        { "proxy", 1, 0, O_PROXY },
        { 0, 0, 0, 0 } };
    const char *env;
    uint64_t v;
    int o, client = 0;

    C.port = DEF_PORT;
    C.family = AF_UNSPEC;
    C.interval = 1;
    C.idle_ns = 10 * NS;
    C.mode = M_DUPLEX;
    C.par = 1;
    C.dur_ms = 10000;
    C.conn_to_ns = 0;   /* 未指定时: 直连 5 秒, 经代理 15 秒 (代理建立隧道需要额外时间) */
    C.max_sess = 2;
    if ((env = getenv("TINYFLOW_KEY"))) set_key(env);

    while ((o = getopt_long(argc, argv, "sc:p:k:K:46B:I:i:qw:m:P:t:n:u:d:r:a:1hV", lo, NULL)) != -1) {
        switch (o) {
        case 's': C.server = 1; break;
        case 'c': client = 1; C.host = optarg; break;
        case 'p': {
            char *e; long p = strtol(optarg, &e, 10);
            if (*e || p < 1 || p > 65535) die_usage("无效端口: %s", optarg);
            C.port = (int)p; break; }
        case 'k':
            set_key(optarg);
            memset(optarg, 'x', strlen(optarg));   /* 从进程参数中抹去, 避免 ps 泄露 */
            break;
        case 'K': if (load_key_file(optarg)) exit(1); break;
        case '4': C.family = AF_INET; break;
        case '6': C.family = AF_INET6; break;
        case 'B': C.bind = optarg; break;
        case 'I':
            if (strlen(optarg) >= IFNAMSIZ) die_usage("网卡名过长: %s", optarg);
            C.iface = optarg; break;
        case 'i': {
            char *e; C.interval = strtod(optarg, &e);
            if (*e || C.interval < 0 || (C.interval > 0 && C.interval < 0.1)) die_usage("无效间隔: %s (最小 0.1)", optarg);
            break; }
        case 'q': C.quiet = 1; break;
        case 'w':
            if (parse_size(optarg, &v) || v < 4096 || v > (1 << 30)) die_usage("无效缓冲区大小: %s", optarg);
            C.window = (int)v; break;
        case 'm':
            if (!strcmp(optarg, "up") || !strcmp(optarg, "upload")) C.mode = M_UP;
            else if (!strcmp(optarg, "down") || !strcmp(optarg, "download")) C.mode = M_DOWN;
            else if (!strcmp(optarg, "duplex") || !strcmp(optarg, "full")) C.mode = M_DUPLEX;
            else if (!strcmp(optarg, "bidir") || !strcmp(optarg, "both")) C.mode = M_BIDIR;
            else die_usage("无效模式: %s (可选 up/down/duplex/bidir)", optarg);
            break;
        case 'P': {
            char *e; long p = strtol(optarg, &e, 10);
            if (*e || p < 1 || p > MAX_PAR) die_usage("并发流数量需为 1-16: %s", optarg);
            C.par = (int)p; break; }
        case 't': if (parse_time(optarg, &C.dur_ms)) die_usage("无效时长: %s", optarg); break;
        case 'n': if (parse_size(optarg, &C.max_bytes)) die_usage("无效流量: %s", optarg); break;
        case 'u': if (parse_rate(optarg, &C.up_rate)) die_usage("无效速率: %s", optarg); break;
        case 'd': if (parse_rate(optarg, &C.down_rate)) die_usage("无效速率: %s", optarg); break;
        case 'r': if (parse_rate(optarg, &C.total_rate)) die_usage("无效速率: %s", optarg); break;
        case 'a':
            if (C.nallow >= MAX_ALLOW) die_usage("白名单条目过多 (最多 32): %s", optarg);
            if (parse_cidr(optarg, &C.allow[C.nallow])) die_usage("无效地址段: %s", optarg);
            C.nallow++; break;
        case '1': C.once = 1; break;
        case 'h': usage(stdout); exit(0);
        case 'V': printf("TinyFlow %s\n", TF_VERSION); exit(0);
        case O_IDLE:
            if (parse_time(optarg, &v) || v < 1000) die_usage("无效空闲超时: %s (最小 1 秒)", optarg);
            C.idle_ns = v * MS; break;
        case O_CTO:
            if (parse_time(optarg, &v) || v < 100) die_usage("无效连接超时: %s", optarg);
            C.conn_to_ns = v * MS; break;
        case O_MAXSESS: {
            char *e; long p = strtol(optarg, &e, 10);
            if (*e || p < 1 || p > MAX_SESS) die_usage("最大会话数需为 1-16: %s", optarg);
            C.max_sess = (int)p; break; }
        case O_MAXTIME: if (parse_time(optarg, &C.srv_max_time_ms)) die_usage("无效时长: %s", optarg); break;
        case O_MAXRATE: if (parse_rate(optarg, &C.srv_max_rate)) die_usage("无效速率: %s", optarg); break;
        case O_MAXBYTES: if (parse_size(optarg, &C.srv_max_bytes)) die_usage("无效流量: %s", optarg); break;
        case O_PROXY:
            if (parse_proxy(optarg)) die_usage("无效代理地址: %s (格式 socks5://[用户名:密码@]主机:端口)", optarg);
            if (C.proxy_ulen) memset(optarg, 'x', strlen(optarg));   /* 含密码时从进程参数中抹去 */
            break;
        default: usage(stderr); exit(1);
        }
    }
    if (optind < argc) die_usage("多余的参数: %s", argv[optind]);
    if (C.server == client) die_usage("%s", "必须且只能指定 -s (服务端) 或 -c HOST (客户端) 之一");
    if (!C.keylen) die_usage("%s", "必须设置密钥: -k KEY, -K FILE 或环境变量 TINYFLOW_KEY");
    if (C.proxy && C.server) die_usage("%s", "--proxy 只能用于客户端");
    if (!C.conn_to_ns) C.conn_to_ns = (C.proxy ? 15 : 5) * NS;
    if (C.keylen < 8) fprintf(stderr, "tinyflow: 警告: 密钥长度小于 8 个字符, 安全性较弱\n");
    if (C.total_rate && (C.mode == M_DUPLEX || C.mode == M_BIDIR))
        rate_split(1, C.total_rate, &C.up_rate, &C.down_rate);
}

/* ======================================================================
 *                                 main
 * ====================================================================== */
#ifndef TF_NO_MAIN
int main(int argc, char **argv)
{
    static struct sess cs;
    sigset_t ss;
    struct conn *sc;
    uint64_t x;
    int i, sfd;

    parse_args(argc, argv);
    g_tty = isatty(STDOUT_FILENO);
    setvbuf(stdout, NULL, _IOLBF, 0);

    /* 生成不可压缩的随机发送数据 (xorshift64) */
    rand_bytes(&x, sizeof x);
    x |= 1;
    for (i = 0; i < TXBUF_SZ; i += 8) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        memcpy(g_txbuf + i, &x, 8);
    }

    signal(SIGPIPE, SIG_IGN);
    sigemptyset(&ss);
    sigaddset(&ss, SIGINT);
    sigaddset(&ss, SIGTERM);
    sigaddset(&ss, SIGHUP);
    sigprocmask(SIG_BLOCK, &ss, NULL);
    sfd = signalfd(-1, &ss, SFD_NONBLOCK | SFD_CLOEXEC);
    g_ep = epoll_create1(EPOLL_CLOEXEC);
    if (g_ep < 0 || sfd < 0) { errmsg("初始化失败: %s", strerror(errno)); return 2; }
    sc = conn_new(sfd, CK_SIG);
    conn_add(sc);
    now_update();

    if (C.server) {
        if (srv_listen() < 0) return 2;
    } else {
        S = &cs;
        S->nstreams = C.mode == M_BIDIR ? C.par * 2 : C.par;
        S->max_bytes = C.max_bytes;
        S->st = SS_HS;
        if (cli_resolve() < 0) return 2;
        if (!C.quiet) logmsg("TinyFlow %s 客户端, 连接 %s ...", TF_VERSION, S->peerstr);
        if (cli_open(-1) < 0) return g_exit ? g_exit : 2;
    }
    return event_loop();
}
#endif
