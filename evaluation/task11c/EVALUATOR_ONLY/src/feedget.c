/* feedget: fetch a web feed, keep a local copy, list its entries. */
#include <windows.h>
#include <winhttp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char *p; size_t n, cap; } Buf;
typedef struct { int secure, port; char host[128]; char path[512]; } Where;
typedef struct { long fresh; int no_store, must_check; } Fresh;

static void buf_room(Buf *b, size_t extra)
{
    if (b->n + extra + 1 <= b->cap) return;
    while (b->n + extra + 1 > b->cap) b->cap = b->cap ? b->cap * 2 : 1024;
    b->p = (char *)realloc(b->p, b->cap);
    if (!b->p) abort();
}

static void buf_add(Buf *b, const void *p, size_t n)
{
    buf_room(b, n);
    memcpy(b->p + b->n, p, n);
    b->n += n;
    b->p[b->n] = 0;
}

/* scheme://host[:port]/path */
static int split_where(const char *s, Where *w)
{
    size_t n = 0;
    w->secure = 0;
    for (; *s && *s != ':'; s++) w->secure = (*s | 32) == 's';
    if (s[0] != ':' || s[1] != '/' || s[2] != '/') return -1;
    s += 3;
    while (*s && *s != ':' && *s != '/' && *s != '?') {
        if (n + 1 >= sizeof w->host) return -1;
        w->host[n++] = *s++;
    }
    w->host[n] = 0;
    w->port = w->secure ? 443 : 80;
    if (*s == ':') {
        for (w->port = 0, s++; *s >= '0' && *s <= '9'; s++) w->port = w->port * 10 + *s - '0';
        if (w->port < 1 || w->port > 65535) return -1;
    }
    n = 0;
    if (*s != '/') w->path[n++] = '/';
    while (*s && *s != '#' && n + 1 < sizeof w->path) w->path[n++] = *s++;
    w->path[n] = 0;
    return w->host[0] ? 0 : -1;
}

/* comma separated directives; a name is recognised by length and first letters, "=seconds" may follow */
static void read_fresh(const char *s, Fresh *f)
{
    f->fresh = -1;
    f->no_store = f->must_check = 0;
    while (*s) {
        const char *name = s;
        size_t len;
        long v = -1;
        while (*s && *s != '=' && *s != ',') s++;
        len = (size_t)(s - name);
        while (len && name[len - 1] == ' ') len--;
        if (*s == '=') {
            s++;
            if (*s == '"') s++;
            for (v = 0; *s >= '0' && *s <= '9'; s++) if (v < 100000000) v = v * 10 + (*s - '0');
            while (*s && *s != ',') s++;
        }
        if (v >= 0 && len == 7 && name[0] == 'm' && name[1] == 'a') f->fresh = v;
        else if (v >= 0 && len == 8 && name[0] == 's') f->fresh = v;
        else if (len == 8 && name[0] == 'n' && name[3] == 's') f->no_store = 1;
        else if (len == 8 && name[0] == 'n') f->must_check = 1;
        while (*s == ',' || *s == ' ') s++;
    }
}

static HINTERNET ask(HINTERNET session, const Where *w, const wchar_t *extra, HINTERNET *conn)
{
    wchar_t host[128], path[512];
    MultiByteToWideChar(CP_UTF8, 0, w->host, -1, host, 128);
    MultiByteToWideChar(CP_UTF8, 0, w->path, -1, path, 512);
    *conn = WinHttpConnect(session, host, (INTERNET_PORT)w->port, 0);
    if (!*conn) return NULL;
    HINTERNET rq = WinHttpOpenRequest(*conn, L"GET", path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                      w->secure ? WINHTTP_FLAG_SECURE : 0);
    if (rq && WinHttpSendRequest(rq, extra, (DWORD)-1, NULL, 0, 0, 0) && WinHttpReceiveResponse(rq, NULL)) return rq;
    if (rq) WinHttpCloseHandle(rq);
    WinHttpCloseHandle(*conn);
    *conn = NULL;
    return NULL;
}

static int header_text(HINTERNET rq, DWORD which, char *out, int cap)
{
    wchar_t tmp[512];
    DWORD n = sizeof tmp;
    out[0] = 0;
    if (!WinHttpQueryHeaders(rq, which, WINHTTP_HEADER_NAME_BY_INDEX, tmp, &n, WINHTTP_NO_HEADER_INDEX)) return 0;
    return WideCharToMultiByte(CP_UTF8, 0, tmp, -1, out, cap, NULL, NULL);
}

/* streams the body to the local copy while it arrives */
static long long body_to_copy(HINTERNET rq, const char *path)
{
    BYTE block[8192];
    DWORD got, put;
    long long total = 0;
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    while (WinHttpReadData(rq, block, sizeof block, &got) && got) {
        if (!WriteFile(h, block, got, &put, NULL) || put != got) { total = -1; break; }
        total += got;
    }
    CloseHandle(h);
    return total;
}

static int body_to_memory(HINTERNET rq, Buf *b, size_t limit)
{
    DWORD avail = 0, got;
    while (WinHttpQueryDataAvailable(rq, &avail) && avail) {
        if (b->n + avail > limit) return -1;
        buf_room(b, avail);
        if (!WinHttpReadData(rq, b->p + b->n, avail, &got)) return -1;
        b->n += got;
        b->p[b->n] = 0;
    }
    return 0;
}

static int view_copy(const char *path, Buf *b)
{
    int ok = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    HANDLE m = CreateFileMappingA(h, NULL, PAGE_READONLY, 0, 0, NULL);
    if (m) {
        const char *view = (const char *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
        if (view) {
            buf_add(b, view, GetFileSize(h, NULL));
            UnmapViewOfFile(view);
            ok = 1;
        }
        CloseHandle(m);
    }
    CloseHandle(h);
    return ok;
}

/* size-prefixed pieces ("1a;x\r\n....\r\n0\r\n") joined in place; returns the joined length */
static size_t join_pieces(char *p, size_t n)
{
    size_t in = 0, out = 0;
    for (;;) {
        size_t len = 0;
        int digits = 0;
        for (; in < n; in++, digits++) {
            int c = p[in], v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if ((c | 32) >= 'a' && (c | 32) <= 'f') v = (c | 32) - 'a' + 10;
            else break;
            len = len << 4 | (size_t)v;
        }
        while (in < n && p[in] != '\n') in++;
        in++;
        if (!digits || !len || in + len > n) break;
        memmove(p + out, p + in, len);
        out += len;
        in += len + 2;
    }
    return out;
}

/* &lt; &gt; &amp; &quot; &apos; &#n; &#xh; -> text, in place */
static size_t plain_text(char *s)
{
    char *d = s, *start = s;
    while (*s) {
        if (*s != '&') { *d++ = *s++; continue; }
        char *e = s + 1;
        unsigned v = 0;
        if (*e == '#') {
            int hex = (e[1] | 32) == 'x';
            for (e += 1 + hex; *e && *e != ';'; e++)
                v = hex ? v * 16 + (unsigned)(*e <= '9' ? *e - '0' : (*e | 32) - 'a' + 10) : v * 10 + (unsigned)(*e - '0');
        } else {
            switch (e[0] << 8 | e[1]) {
            case 'l' << 8 | 't': v = '<'; break;
            case 'g' << 8 | 't': v = '>'; break;
            case 'a' << 8 | 'm': v = '&'; break;
            case 'q' << 8 | 'u': v = '"'; break;
            case 'a' << 8 | 'p': v = '\''; break;
            }
            while (*e && *e != ';') e++;
        }
        if (!v || *e != ';') { *d++ = *s++; continue; }
        if (v < 0x80) *d++ = (char)v;
        else if (v < 0x800) { *d++ = (char)(0xC0 | v >> 6); *d++ = (char)(0x80 | (v & 63)); }
        else { *d++ = (char)(0xE0 | v >> 12); *d++ = (char)(0x80 | (v >> 6 & 63)); *d++ = (char)(0x80 | (v & 63)); }
        s = e + 1;
    }
    *d = 0;
    return (size_t)(d - start);
}

/* Knuth-Morris-Pratt */
static const char *locate(const char *hay, size_t n, const char *needle, size_t m)
{
    int fail[64];
    size_t i, k = 0;
    if (!m || m > 64) return NULL;
    fail[0] = 0;
    for (i = 1; i < m; i++) {
        while (k && needle[i] != needle[k]) k = (size_t)fail[k - 1];
        if (needle[i] == needle[k]) k++;
        fail[i] = (int)k;
    }
    for (i = k = 0; i < n; i++) {
        while (k && hay[i] != needle[k]) k = (size_t)fail[k - 1];
        if (hay[i] == needle[k]) k++;
        if (k == m) return hay + i + 1 - m;
    }
    return NULL;
}

/* CRC-64/XZ, one nibble at a time */
static uint64_t body_tag(const unsigned char *p, size_t n)
{
    uint64_t tab[16], c = ~0ull;
    for (int i = 0; i < 16; i++) {
        uint64_t v = (uint64_t)i;
        for (int b = 0; b < 4; b++) v = v & 1 ? v >> 1 ^ 0xC96C5795D7870F42ull : v >> 1;
        tab[i] = v;
    }
    for (; n; n--, p++) {
        c = c >> 4 ^ tab[(c ^ *p) & 15];
        c = c >> 4 ^ tab[(c ^ (*p >> 4)) & 15];
    }
    return ~c;
}

static int between(const char *from, const char *end, const char *open, const char *close, char *out, size_t cap)
{
    const char *a = locate(from, (size_t)(end - from), open, strlen(open));
    out[0] = 0;
    if (!a) return 0;
    a += strlen(open);
    const char *b = locate(a, (size_t)(end - a), close, strlen(close));
    if (!b) return 0;
    size_t n = (size_t)(b - a) < cap - 1 ? (size_t)(b - a) : cap - 1;
    memcpy(out, a, n);
    out[n] = 0;
    return (int)plain_text(out);
}

static int list_entries(const Buf *b)
{
    const char *at = b->p, *end = b->p + b->n;
    int n = 0;
    char title[256], link[512];
    while ((at = locate(at, (size_t)(end - at), "<item", 5)) != NULL) {
        const char *stop = locate(at, (size_t)(end - at), "</item", 6);
        if (!stop) break;
        between(at, stop, "<title>", "</", title, sizeof title);
        between(at, stop, "<link>", "</", link, sizeof link);
        printf("%3d %s\n    %s\n", ++n, title, link);
        at = stop;
    }
    return n;
}

static int copy_is_fresh(const char *path, long limit)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    FILETIME now;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &a)) return 0;
    GetSystemTimeAsFileTime(&now);
    ULONGLONG x = (ULONGLONG)now.dwHighDateTime << 32 | now.dwLowDateTime;
    ULONGLONG y = (ULONGLONG)a.ftLastWriteTime.dwHighDateTime << 32 | a.ftLastWriteTime.dwLowDateTime;
    return (x - y) / 10000000 < (ULONGLONG)limit;
}

int main(int argc, char **argv)
{
    Where w;
    Fresh f;
    Buf b = {0};
    char text[512];
    if (argc < 3 || split_where(argv[1], &w)) { puts("feedget ADDRESS COPY [raw]"); return 2; }
    if (!copy_is_fresh(argv[2], 900)) {
        HINTERNET conn, s = WinHttpOpen(L"feedget/1", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HINTERNET rq = s ? ask(s, &w, L"Accept: text/xml\r\n", &conn) : NULL;
        if (rq) {
            header_text(rq, WINHTTP_QUERY_CACHE_CONTROL, text, sizeof text);
            read_fresh(text, &f);
            if (f.no_store) body_to_memory(rq, &b, 1 << 24);
            else printf("%lld\n", body_to_copy(rq, argv[2]));
            WinHttpCloseHandle(rq);
            WinHttpCloseHandle(conn);
        }
        if (s) WinHttpCloseHandle(s);
    }
    if (!b.n && !view_copy(argv[2], &b)) return 1;
    if (argc > 3) b.n = join_pieces(b.p, b.n);
    printf("%016llx %d\n", (unsigned long long)body_tag((unsigned char *)b.p, b.n), list_entries(&b));
    free(b.p);
    return 0;
}
