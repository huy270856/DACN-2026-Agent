/* telem: UDP gateway for field sensors. Frames are byte-stuffed, guarded and logged as rows. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

typedef struct { u32 id, id_mask; u16 kind; short lo, hi; int action; } Rule;
typedef struct { u32 id; u16 kind; short value; u8 clock[6]; char label[24]; } Sample;
typedef struct { u32 id; unsigned frames, bad; short last; } Station;

static Rule rules[64];
static int rule_count;
static Station stations[256];

static SOCKET open_port(u16 port)
{
    struct sockaddr_in me;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int yes = 1;
    if (s == INVALID_SOCKET) return s;
    memset(&me, 0, sizeof me);
    me.sin_family = AF_INET;
    me.sin_port = htons(port);
    me.sin_addr.s_addr = htonl(INADDR_ANY);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *)&yes, sizeof yes);
    if (bind(s, (struct sockaddr *)&me, sizeof me)) { closesocket(s); return INVALID_SOCKET; }
    return s;
}

static int next_datagram(SOCKET s, u8 *buf, int cap, struct sockaddr_in *from, int wait_ms)
{
    fd_set set;
    struct timeval tv = { wait_ms / 1000, (wait_ms % 1000) * 1000 };
    int len = sizeof *from;
    FD_ZERO(&set);
    FD_SET(s, &set);
    if (select(0, &set, NULL, NULL, &tv) <= 0) return 0;
    return recvfrom(s, (char *)buf, cap, 0, (struct sockaddr *)from, &len);
}

static u8 frame_guard(const u8 *p, int n);

static void answer(SOCKET s, const struct sockaddr_in *to, u32 id, int status)
{
    u8 m[7] = { 0xA5, (u8)(id >> 24), (u8)(id >> 16), (u8)(id >> 8), (u8)id, (u8)status, 0 };
    m[6] = frame_guard(m, 6);
    sendto(s, (const char *)m, sizeof m, 0, (const struct sockaddr *)to, sizeof *to);
}

/* consistent overhead byte stuffing, reversed; returns length or -1 */
static int unstuff(const u8 *in, int n, u8 *out)
{
    int i = 0, o = 0;
    while (i < n) {
        int code = in[i++], k;
        if (!code || i + code - 1 > n) return -1;
        for (k = 1; k < code; k++) out[o++] = in[i++];
        if (code < 255 && i < n) out[o++] = 0;
    }
    return o;
}

/* CRC-8 poly 0x31, reflected, zero seed */
static u8 frame_guard(const u8 *p, int n)
{
    u8 c = 0;
    while (n-- > 0) {
        u8 b = *p++;
        for (int i = 8; i; i--) {
            u8 mix = (c ^ b) & 1;
            c >>= 1;
            if (mix) c ^= 0x8C;
            b >>= 1;
        }
    }
    return c;
}

/* ones-complement 16-bit folding sum */
static u16 block_sum(const u8 *p, u32 n, u32 seed)
{
    u32 acc = seed;
    for (; n > 1; n -= 2, p += 2) acc += (u32)p[0] << 8 | p[1];
    if (n) acc += (u32)*p << 8;
    while (acc >> 16) acc = (acc & 0xFFFF) + (acc >> 16);
    return (u16)~acc;
}

/* septets packed into octets -> 7-bit text */
static int spread_septets(const u8 *in, int octets, char *out, int cap)
{
    int bits = 0, n = 0;
    u32 hold = 0;
    for (int i = 0; i < octets; i++) {
        hold |= (u32)in[i] << bits;
        bits += 8;
        while (bits >= 7 && n < cap - 1) {
            char c = (char)(hold & 0x7F);
            hold >>= 7;
            bits -= 7;
            if (c == 0 && i + 1 == octets) break;
            out[n++] = c;
        }
    }
    out[n] = 0;
    return n;
}

/* two decimal digits per byte -> six binary fields */
static int clock_fields(const u8 *in, u8 *out)
{
    static const u8 top[6] = { 99, 12, 31, 23, 59, 59 };
    for (int i = 0; i < 6; i++) {
        u8 hi = in[i] >> 4, lo = in[i] & 15;
        if (hi > 9 || lo > 9) return 0;
        out[i] = (u8)(hi * 10 + lo);
        if (out[i] > top[i]) return 0;
    }
    return 1;
}

/* first rule whose masked identity and kind fit and whose band is violated */
static const Rule *tripped(const Sample *s)
{
    for (int i = 0; i < rule_count; i++) {
        const Rule *r = &rules[i];
        if ((s->id & r->id_mask) != (r->id & r->id_mask)) continue;
        if (r->kind != 0xFFFF && r->kind != s->kind) continue;
        if (s->value < r->lo || s->value > r->hi) return r;
    }
    return NULL;
}

/* rows "id/maskbits kind lo hi action"; '#' starts a remark, '*' is any kind */
static int load_rules(const char *path)
{
    char row[256];
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    rule_count = 0;
    while (rule_count < 64 && fgets(row, sizeof row, f)) {
        long v[5] = {0};
        int k = 0;
        char *p = row;
        while (k < 5) {
            int neg = 0;
            while (*p == ' ' || *p == '\t' || *p == '/') p++;
            if (*p == '*') { v[k++] = 0xFFFF; p++; continue; }
            if (*p == '-') { neg = 1; p++; }
            if (*p < '0' || *p > '9') break;
            while (*p >= '0' && *p <= '9') v[k] = v[k] * 10 + (*p++ - '0');
            if (neg) v[k] = -v[k];
            k++;
        }
        if (k < 4) continue;
        Rule *r = &rules[rule_count++];
        r->id = (u32)v[0];
        r->id_mask = v[1] ? 0xFFFFFFFFu << (32 - (v[1] & 31 ? v[1] & 31 : 32)) : 0;
        r->kind = (u16)v[2];
        r->lo = (short)v[3];
        r->hi = (short)v[4];
    }
    fclose(f);
    return rule_count;
}

static int add_row(const char *path, const Sample *s, int alarm)
{
    char row[160];
    FILE *f = fopen(path, "ab");
    if (!f) return 0;
    sprintf(row, "20%02u-%02u-%02u,%02u:%02u:%02u,%u,%u,%d,%s,%d\r\n", s->clock[0], s->clock[1], s->clock[2],
            s->clock[3], s->clock[4], s->clock[5], s->id, s->kind, s->value, s->label, alarm);
    int ok = fputs(row, f) >= 0;
    return fclose(f) == 0 && ok;
}

static Station *station(u32 id)
{
    u32 at = (id * 2654435761u) >> 24;
    for (int i = 0; i < 256; i++, at = (at + 1) & 255)
        if (stations[at].id == id || !stations[at].id) { stations[at].id = id; return &stations[at]; }
    return &stations[0];
}

static int open_frame(const u8 *raw, int n, Sample *s)
{
    u8 body[600];
    if (n < 4 || n > 512) return -1;
    n = unstuff(raw, n, body);
    if (n < 17 || frame_guard(body, n - 1) != body[n - 1]) return -2;
    if (block_sum(body, (u32)n - 3, 0) != (u16)(body[n - 3] << 8 | body[n - 2])) return -3;
    s->id = (u32)body[0] << 24 | (u32)body[1] << 16 | (u32)body[2] << 8 | body[3];
    s->kind = (u16)(body[4] << 8 | body[5]);
    s->value = (short)(body[6] << 8 | body[7]);
    if (!clock_fields(body + 8, s->clock)) return -4;
    spread_septets(body + 14, n - 17, s->label, sizeof s->label);
    return 0;
}

static void serve(SOCKET s, const char *rows)
{
    u8 raw[1024];
    struct sockaddr_in from;
    int idle = 0;
    while (idle < 240) {
        int n = next_datagram(s, raw, sizeof raw, &from, 1000);
        if (n <= 0) { idle++; continue; }
        idle = 0;
        Sample m;
        memset(&m, 0, sizeof m);
        int rc = open_frame(raw, n, &m);
        Station *st = station(m.id);
        if (rc) { st->bad++; answer(s, &from, m.id, -rc); continue; }
        st->frames++;
        st->last = m.value;
        answer(s, &from, m.id, add_row(rows, &m, tripped(&m) != NULL) ? 0 : 9);
    }
}

static void summary(void)
{
    for (int i = 0; i < 256; i++)
        if (stations[i].id) printf("%08x %6u %4u %d\n", stations[i].id, stations[i].frames, stations[i].bad, stations[i].last);
}

int main(int argc, char **argv)
{
    WSADATA w;
    if (argc != 4 || WSAStartup(0x202, &w)) return 1;
    if (load_rules(argv[2]) < 0) return 2;
    SOCKET s = open_port((u16)atoi(argv[1]));
    if (s == INVALID_SOCKET) return 3;
    serve(s, argv[3]);
    summary();
    closesocket(s);
    WSACleanup();
    return 0;
}
