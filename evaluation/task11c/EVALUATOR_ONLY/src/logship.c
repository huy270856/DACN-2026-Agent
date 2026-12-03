/* logship: follow a growing text log and forward selected lines to a collector over TCP. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RING 65536
#define MAXWORDS 24

struct ring { char data[RING]; unsigned head, used; unsigned long dropped; };
struct stamp { int year, mon, day, hour, min, sec, offset_min; };
struct filters { char words[MAXWORDS][40]; char sign[MAXWORDS]; int count; };
struct ship { const char *path, *cursor_path, *host, *port; struct filters flt; SOCKET sink; LONGLONG pos; unsigned sent, skipped; };

static void ring_put(struct ring *r, const char *p, unsigned n)
{
    for (unsigned i = 0; i < n; i++) {
        if (r->used == RING) { r->head = (r->head + 1) % RING; r->used--; r->dropped++; }
        r->data[(r->head + r->used) % RING] = p[i];
        r->used++;
    }
}

static int ring_take_line(struct ring *r, char *out, int cap)
{
    unsigned i = 0;
    while (i < r->used && r->data[(r->head + i) % RING] != '\n') i++;
    if (i == r->used) return -1;
    int n = 0;
    for (unsigned k = 0; k < i; k++) {
        char c = r->data[(r->head + k) % RING];
        if (n < cap - 1 && c != '\r') out[n++] = c;
    }
    out[n] = 0;
    r->head = (r->head + i + 1) % RING;
    r->used -= i + 1;
    return n;
}

static int tail_new_bytes(const char *path, LONGLONG *pos, struct ring *r)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    LARGE_INTEGER size, at;
    char block[4096];
    DWORD got;
    int total = 0;
    if (!GetFileSizeEx(h, &size)) { CloseHandle(h); return -1; }
    if (size.QuadPart < *pos) *pos = 0;             /* rotated */
    at.QuadPart = *pos;
    SetFilePointerEx(h, at, NULL, FILE_BEGIN);
    while (total < RING / 2 && ReadFile(h, block, sizeof block, &got, NULL) && got > 0) {
        ring_put(r, block, got);
        total += (int)got;
    }
    *pos += total;
    CloseHandle(h);
    return total;
}

static int save_cursor(const char *path, LONGLONG pos, unsigned sent)
{
    struct { DWORD tag; DWORD sent; LONGLONG pos; } rec = { 0x31524350, sent, pos };
    DWORD put = 0;
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BOOL ok = WriteFile(h, &rec, sizeof rec, &put, NULL) && put == sizeof rec;
    if (ok) FlushFileBuffers(h);
    CloseHandle(h);
    return ok;
}

static LONGLONG load_cursor(const char *path)
{
    unsigned char rec[16];
    LONGLONG pos = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    if (fread(rec, 1, sizeof rec, f) == sizeof rec) memcpy(&pos, rec + 8, 8);
    fclose(f);
    return pos;
}

static SOCKET open_sink(const char *host, const char *port, int timeout_ms)
{
    struct addrinfo hint = {0}, *list = NULL, *a;
    SOCKET s = INVALID_SOCKET;
    hint.ai_family = AF_UNSPEC;
    hint.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hint, &list)) return INVALID_SOCKET;
    for (a = list; a; a = a->ai_next) {
        s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout_ms, sizeof timeout_ms);
        if (connect(s, a->ai_addr, (int)a->ai_addrlen) == 0) break;
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(list);
    return s;
}

/* frame: 2-byte length, 2-byte guard, payload */
static int ship_frame(SOCKET s, const unsigned char *frame, int len)
{
    int off = 0;
    while (off < len) {
        int n = send(s, (const char *)frame + off, len - off, 0);
        if (n == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) { Sleep(20); continue; }
            return -1;
        }
        off += n;
    }
    return off;
}

/* Fletcher-16 over the payload */
static uint16_t line_guard(const unsigned char *p, size_t n)
{
    unsigned a = 0, b = 0;
    while (n) {
        size_t run = n > 5802 ? 5802 : n;
        n -= run;
        while (run--) { a += *p++; b += a; }
        a %= 255;
        b %= 255;
    }
    return (uint16_t)(b << 8 | a);
}

/* "<PRI>rest": returns severity, stores facility and the rest */
static int severity_of(const char *line, int *facility, const char **rest)
{
    int v = 0, digits = 0;
    *rest = line;
    *facility = -1;
    if (*line != '<') return -1;
    for (line++; *line >= '0' && *line <= '9' && digits < 3; line++, digits++) v = v * 10 + (*line - '0');
    if (!digits || *line != '>' || v > 191) return -1;
    *facility = v >> 3;
    *rest = line + 1;
    return v & 7;
}

/* 2024-05-06T07:08:09[.frac](Z|+hh:mm|-hh:mm) */
static int split_stamp(const char *s, struct stamp *t)
{
    static const unsigned char shape[] = { 4, '-', 2, '-', 2, 'T', 2, ':', 2, ':', 2, 0 };
    int v[6] = {0}, k = 0;
    for (int i = 0; shape[i]; i++) {
        if (shape[i] < 8) {
            for (int d = shape[i]; d; d--, s++) {
                if (*s < '0' || *s > '9') return 0;
                v[k] = v[k] * 10 + (*s - '0');
            }
            k++;
        } else {
            if (*s != shape[i] && !(shape[i] == 'T' && *s == ' ')) return 0;
            s++;
        }
    }
    if (*s == '.') for (s++; *s >= '0' && *s <= '9'; s++) ;
    t->year = v[0]; t->mon = v[1]; t->day = v[2];
    t->hour = v[3]; t->min = v[4]; t->sec = v[5];
    t->offset_min = 0;
    if (*s == '+' || *s == '-') {
        int sign = *s == '-' ? -1 : 1;
        t->offset_min = sign * (((s[1] - '0') * 10 + s[2] - '0') * 60 + (s[4] - '0') * 10 + s[5] - '0');
    }
    return v[1] >= 1 && v[1] <= 12 && v[2] >= 1 && v[2] <= 31 && v[3] < 24 && v[4] < 60;
}

/* a line is kept when no '-' word occurs in it and, if '+' words exist, at least one does */
static int keep_line(const struct filters *f, const char *line)
{
    int wanted = 0, seen = 0;
    for (int w = 0; w < f->count; w++) {
        const char *needle = f->words[w];
        int hit = 0;
        for (const char *p = line; *p && !hit; p++) {
            int k = 0;
            while (needle[k] && p[k] && ((p[k] ^ needle[k]) & 0xDF) == 0) k++;
            hit = needle[k] == 0;
        }
        if (f->sign[w] == '-') { if (hit) return 0; }
        else { wanted = 1; seen |= hit; }
    }
    return !wanted || seen;
}

static void add_filter(struct filters *f, const char *arg)
{
    if (f->count == MAXWORDS || !arg[0] || !arg[1]) return;
    f->sign[f->count] = arg[0];
    size_t n = strlen(arg + 1);
    if (n > 39) n = 39;
    memcpy(f->words[f->count], arg + 1, n);
    f->words[f->count][n] = 0;
    f->count++;
}

static long long stamp_minutes(const struct stamp *t)
{
    static const int before[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    long long y = t->year, days = y * 365 + y / 4 - y / 100 + y / 400 + before[(t->mon - 1) % 12] + t->day;
    if (t->mon <= 2 && ((y % 4 == 0 && y % 100) || y % 400 == 0)) days--;
    return (days * 24 + t->hour) * 60 + t->min - t->offset_min;
}

static int build_frame(unsigned char *out, int sev, int fac, long long minutes, const char *text)
{
    size_t n = strlen(text);
    if (n > 1800) n = 1800;
    out[4] = (unsigned char)sev;
    out[5] = (unsigned char)fac;
    for (int i = 0; i < 6; i++) out[6 + i] = (unsigned char)(minutes >> (8 * i));
    memcpy(out + 12, text, n);
    uint16_t g = line_guard(out + 4, n + 8);
    out[0] = (unsigned char)((n + 8) >> 8);
    out[1] = (unsigned char)(n + 8);
    out[2] = (unsigned char)(g >> 8);
    out[3] = (unsigned char)g;
    return (int)n + 12;
}

static int handle_line(struct ship *sh, const char *line)
{
    unsigned char frame[2048];
    struct stamp t = {0};
    const char *rest;
    int fac, sev = severity_of(line, &fac, &rest);
    long long minutes = split_stamp(rest, &t) ? stamp_minutes(&t) : 0;
    if (!keep_line(&sh->flt, rest)) { sh->skipped++; return 0; }
    int len = build_frame(frame, sev, fac, minutes, rest);
    if (ship_frame(sh->sink, frame, len) != len) return -1;
    sh->sent++;
    return 1;
}

static int pump(struct ship *sh, struct ring *r)
{
    char line[2000];
    int n = 0;
    if (tail_new_bytes(sh->path, &sh->pos, r) < 0) return -1;
    while (ring_take_line(r, line, sizeof line) >= 0) {
        if (handle_line(sh, line) < 0) { closesocket(sh->sink); sh->sink = open_sink(sh->host, sh->port, 5000); }
        n++;
    }
    return n;
}

int main(int argc, char **argv)
{
    static struct ring r;
    static struct ship sh;
    WSADATA wd;
    if (argc < 5) { puts("logship LOG CURSOR HOST PORT [+word|-word]..."); return 2; }
    sh.path = argv[1]; sh.cursor_path = argv[2]; sh.host = argv[3]; sh.port = argv[4];
    for (int i = 5; i < argc; i++) add_filter(&sh.flt, argv[i]);
    WSAStartup(MAKEWORD(2, 2), &wd);
    sh.pos = load_cursor(sh.cursor_path);
    sh.sink = open_sink(sh.host, sh.port, 5000);
    for (int idle = 0; idle < 600 && sh.sink != INVALID_SOCKET;) {
        int n = pump(&sh, &r);
        if (n > 0) { idle = 0; save_cursor(sh.cursor_path, sh.pos, sh.sent); }
        else { idle++; Sleep(500); }
    }
    printf("%u %u %lu\n", sh.sent, sh.skipped, r.dropped);
    WSACleanup();
    return 0;
}
