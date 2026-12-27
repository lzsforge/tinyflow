/* 单元测试: SHA-256 / HMAC-SHA256 (RFC 4231) / 参数解析 / CIDR / 令牌桶 */
#define TF_NO_MAIN
#include "../src/tinyflow.c"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void hex(const uint8_t *d, size_t n, char *out)
{
    size_t i;
    for (i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", d[i]);
}

int main(void)
{
    uint8_t out[32], key[131];
    char h[65];
    sha256_t s;
    uint64_t v;
    struct cidr c;
    uint8_t a[16];

    sha256_init(&s); sha256_update(&s, "abc", 3); sha256_final(&s, out); hex(out, 32, h);
    CHECK(!strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    sha256_init(&s);
    sha256_update(&s, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56);
    sha256_final(&s, out); hex(out, 32, h);
    CHECK(!strcmp(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    /* RFC 4231 test case 2 */
    hmac_sha256((const uint8_t *)"Jefe", 4, "what do ya want ", 16, "for nothing?", 12, NULL, 0, out);
    hex(out, 32, h);
    CHECK(!strcmp(h, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

    /* RFC 4231 test case 6: 131 字节密钥 */
    memset(key, 0xaa, sizeof key);
    hmac_sha256(key, sizeof key, "Test Using Larger Than Block-Size Key - Hash Key First", 54, NULL, 0, NULL, 0, out);
    hex(out, 32, h);
    CHECK(!strcmp(h, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));

    CHECK(!parse_rate("100M", &v) && v == 12500000);
    CHECK(!parse_rate("100Mbps", &v) && v == 12500000);
    CHECK(!parse_rate("10MB", &v) && v == 10000000);
    CHECK(!parse_rate("1G", &v) && v == 125000000);
    CHECK(!parse_rate("800k", &v) && v == 100000);
    CHECK(parse_rate("abc", &v) == -1);
    CHECK(parse_rate("10X", &v) == -1);
    CHECK(!parse_size("1G", &v) && v == 1073741824ULL);
    CHECK(!parse_size("512MiB", &v) && v == 536870912ULL);
    CHECK(!parse_size("100", &v) && v == 100);
    CHECK(!parse_time("30", &v) && v == 30000);
    CHECK(!parse_time("5m", &v) && v == 300000);
    CHECK(!parse_time("1.5s", &v) && v == 1500);
    CHECK(!parse_time("1h", &v) && v == 3600000);

    CHECK(!parse_cidr("192.168.1.0/24", &c));
    C.nallow = 1; C.allow[0] = c;
    memset(a, 0, 16); a[10] = a[11] = 0xff; a[12] = 192; a[13] = 168; a[14] = 1; a[15] = 77;
    CHECK(allow_check(a));
    a[14] = 2;
    CHECK(!allow_check(a));
    CHECK(!parse_cidr("2001:db8::/32", &C.allow[0]));
    inet_pton(AF_INET6, "2001:db8:1::5", a);
    CHECK(allow_check(a));
    inet_pton(AF_INET6, "2001:db9::5", a);
    CHECK(!allow_check(a));
    CHECK(parse_cidr("1.2.3.4/33", &c) == -1);
    CHECK(parse_cidr("nonsense", &c) == -1);

    /* SOCKS5 代理地址解析 */
    memset(&C, 0, sizeof C);
    CHECK(!parse_proxy("socks5://127.0.0.1:1080") && C.proxy && !C.proxy_rdns && C.proxy_port == 1080
          && !strcmp(C.proxy_host, "127.0.0.1") && C.proxy_ulen == 0);
    memset(&C, 0, sizeof C);
    CHECK(!parse_proxy("socks5h://user:p%40ss:w@proxy.example.com:7890/") && C.proxy_rdns && C.proxy_port == 7890
          && !strcmp(C.proxy_host, "proxy.example.com") && !strcmp(C.proxy_user, "user")
          && !strcmp(C.proxy_pass, "p@ss:w") && C.proxy_plen == 6);
    memset(&C, 0, sizeof C);
    CHECK(!parse_proxy("socks5://[::1]:1081") && !strcmp(C.proxy_host, "::1") && C.proxy_port == 1081);
    memset(&C, 0, sizeof C);
    CHECK(!parse_proxy("socks5://localhost") && C.proxy_port == 1080);
    CHECK(parse_proxy("http://127.0.0.1:8080") == -1);
    CHECK(parse_proxy("socks5://::1:1080") == -1);
    CHECK(parse_proxy("socks5://127.0.0.1:0") == -1);
    CHECK(parse_proxy("socks5://127.0.0.1:99999") == -1);
    CHECK(parse_proxy("socks5://nopass@127.0.0.1") == -1);
    CHECK(parse_proxy("socks5://") == -1);

    /* 令牌桶: 1 MB/s, 消耗完后 0.5 秒补充约 0.5 MB */
    {
        struct sess ss;
        uint64_t w;
        size_t n;
        memset(&ss, 0, sizeof ss);
        g_now = 1000 * NS;
        tb_init(&ss.tbtx, 1000000);
        n = sess_avail(&ss, 1, 1 << 20, &w);
        CHECK(n == 10000);              /* 初始一个 chunk (rate/100) */
        sess_consume(&ss, 1, n);
        n = sess_avail(&ss, 1, 1 << 20, &w);
        CHECK(n == 0 && w > 0 && w <= 10 * MS + 1);
        g_now += NS / 2;
        n = sess_avail(&ss, 1, 1 << 20, &w);
        CHECK(n == 100000);             /* 上限 cap = rate/10 */
    }

    printf(fails ? "%d 项测试失败\n" : "全部单元测试通过\n", fails);
    return fails != 0;
}
