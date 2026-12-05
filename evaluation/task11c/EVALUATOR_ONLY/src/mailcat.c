/* mailcat: show a stored or remote mail message and save its parts. */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct part { char type[64], enc[24], name[96]; const char *body; size_t len; } part;
typedef struct addr { char shown[96], local[64], domain[96]; } addr;

static char *read_message(const char *path, size_t *n)
{
    size_t cap = 8192, got;
    char *p = malloc(cap);
    FILE *f = fopen(path, "rb");
    *n = 0;
    if (!f) { free(p); return NULL; }
    while ((got = fread(p + *n, 1, cap - *n - 1, f)) > 0) {
        *n += got;
        if (cap - *n < 2048) { char *q = realloc(p, cap *= 2); if (!q) break; p = q; }
    }
    p[*n] = 0;
    fclose(f);
    return p;
}

/* one dot-terminated multi-line reply from a mailbox server */
static char *remote_message(SOCKET s, const char *cmd, size_t *n)
{
    size_t cap = 16384;
    char *p = malloc(cap);
    *n = 0;
    if (send(s, cmd, (int)strlen(cmd), 0) < 0) { free(p); return NULL; }
    for (;;) {
        int got = recv(s, p + *n, (int)(cap - *n - 1), 0);
        if (got <= 0) break;
        *n += got;
        p[*n] = 0;
        if (*n >= 5 && p[*n - 5] == '\r' && p[*n - 4] == '\n' && p[*n - 3] == '.' && p[*n - 2] == '\r') break;
        if (p[0] == '-') break;
        if (cap - *n < 2048) p = realloc(p, cap *= 2);
    }
    return p;
}

static SOCKET dial(const char *ip, int port)
{
    struct sockaddr_in a = {0};
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = inet_addr(ip);
    if (connect(s, (struct sockaddr *)&a, sizeof a)) { closesocket(s); return INVALID_SOCKET; }
    return s;
}

/* =XX escapes and soft line ends */
static size_t soft_text(const char *in, size_t n, unsigned char *out)
{
    size_t i = 0, o = 0;
    while (i < n) {
        if (in[i] != '=') { out[o++] = (unsigned char)in[i++]; continue; }
        if (i + 1 < n && in[i + 1] == '\n') { i += 2; continue; }
        if (i + 2 < n && in[i + 1] == '\r') { i += 3; continue; }
        if (i + 2 < n) {
            int a = in[i + 1], b = in[i + 2];
            a = a <= '9' ? a - '0' : (a & 0xDF) - 'A' + 10;
            b = b <= '9' ? b - '0' : (b & 0xDF) - 'A' + 10;
            if (a >= 0 && a < 16 && b >= 0 && b < 16) { out[o++] = (unsigned char)(a * 16 + b); i += 3; continue; }
        }
        out[o++] = (unsigned char)in[i++];
    }
    return o;
}

/* historic unix mail attachments: length character, then groups of four printable characters */
static size_t uu_lines(const char *in, size_t n, unsigned char *out)
{
    const char *end = in + n;
    size_t o = 0;
    while (in < end) {
        int len = (*in++ - 32) & 63;
        if (!len) break;
        while (len > 0 && in + 4 <= end) {
            unsigned v = ((in[0] - 32) & 63) << 18 | ((in[1] - 32) & 63) << 12 | ((in[2] - 32) & 63) << 6 | ((in[3] - 32) & 63);
            out[o] = (unsigned char)(v >> 16);
            if (len > 1) out[o + 1] = (unsigned char)(v >> 8);
            if (len > 2) out[o + 2] = (unsigned char)v;
            o += len > 3 ? 3 : len;
            len -= 3;
            in += 4;
        }
        while (in < end && *in != '\n') in++;
        in++;
    }
    return o;
}

/* five bits per character, A-Z2-7 */
static size_t five_bit(const char *in, size_t n, unsigned char *out)
{
    unsigned long long hold = 0;
    int bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        int c = in[i], v;
        if (c >= 'a' && c <= 'z') c -= 32;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= '2' && c <= '7') v = c - '2' + 26;
        else if (c == '=') break;
        else continue;
        hold = hold << 5 | (unsigned)v;
        bits += 5;
        if (bits >= 8) { bits -= 8; out[o++] = (unsigned char)(hold >> bits); }
    }
    return o;
}

/* next "Name: value" with folded continuation lines joined; returns the position after it, NULL at the blank line */
static const char *next_field(const char *p, char *name, int ncap, char *value, int vcap)
{
    int n = 0, v = 0;
    if (*p == '\r' || *p == '\n' || !*p) return NULL;
    for (; *p && *p != ':' && *p != '\n'; p++) if (n < ncap - 1 && *p != ' ') name[n++] = (char)(*p | 0x20);
    name[n] = 0;
    if (*p == ':') p++;
    while (*p == ' ') p++;
    for (; *p; p++) {
        if (*p == '\r') continue;
        if (*p == '\n') {
            if (p[1] != ' ' && p[1] != '\t') { p++; break; }
            while (p[1] == ' ' || p[1] == '\t') p++;
            if (v < vcap - 1) value[v++] = ' ';
            continue;
        }
        if (v < vcap - 1) value[v++] = *p;
    }
    value[v] = 0;
    return p;
}

/* value of one ";key=value" or ";key=\"quoted\"" attribute */
static int attribute(const char *s, const char *key, char *out, int cap)
{
    int quoted = 0;
    out[0] = 0;
    while (*s) {
        if (*s == '"') quoted = !quoted;
        if (*s++ != ';' || quoted) continue;
        while (*s == ' ') s++;
        const char *k = key;
        while (*k && (*s | 32) == *k) s++, k++;
        if (*k || *s != '=') continue;
        s++;
        int n = 0, q = *s == '"';
        if (q) s++;
        while (*s && (q ? *s != '"' : *s != ';' && *s != ' ')) {
            if (q && *s == '\\' && s[1]) s++;
            if (n < cap - 1) out[n++] = *s;
            s++;
        }
        out[n] = 0;
        return n;
    }
    return 0;
}

/* Shown Name <local@domain>  or  local@domain (Shown Name) */
static int read_addr(const char *s, addr *a)
{
    const char *lt = NULL, *at = NULL, *p;
    int n = 0;
    memset(a, 0, sizeof *a);
    for (p = s; *p; p++) { if (*p == '<') lt = p; if (*p == '@' && !at) at = p; }
    if (!at) return 0;
    for (p = lt ? lt + 1 : s; p < at && n < 63; p++) if (*p != ' ') a->local[n++] = *p;
    for (n = 0, p = at + 1; *p && *p != '>' && *p != ' ' && *p != ',' && n < 95; p++) a->domain[n++] = *p;
    n = 0;
    if (lt) { for (p = s; p < lt && n < 95; p++) if (*p != '"') a->shown[n++] = *p; }
    else { while (*p && *p != '(') p++; if (*p) for (p++; *p && *p != ')' && n < 95; p++) a->shown[n++] = *p; }
    while (n && a->shown[n - 1] == ' ') a->shown[--n] = 0;
    return a->local[0] && a->domain[0];
}

/* Boyer-Moore-Horspool; the edge must start a line. Returns offset or (size_t)-1 */
static size_t find_edge(const char *text, size_t n, const char *edge, size_t m)
{
    size_t skip[256], i, at;
    if (!m || n < m) return (size_t)-1;
    for (i = 0; i < 256; i++) skip[i] = m;
    for (i = 0; i + 1 < m; i++) skip[(unsigned char)edge[i]] = m - 1 - i;
    for (at = 0; at + m <= n; at += skip[(unsigned char)text[at + m - 1]]) {
        for (i = m; i && text[at + i - 1] == edge[i - 1]; i--) ;
        if (!i && (at == 0 || text[at - 1] == '\n')) return at;
    }
    return (size_t)-1;
}

static int save_part(const char *dir, const part *p, const unsigned char *data, size_t n)
{
    char path[MAX_PATH];
    DWORD put;
    _snprintf(path, sizeof path, "%s\\%s", dir, p->name[0] ? p->name : "part.dat");
    for (char *c = path + strlen(dir) + 1; *c; c++) if (strchr("\\/:*?\"<>|", *c)) *c = '-';
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_EXISTS ? 1 : -1;
    BOOL ok = WriteFile(h, data, (DWORD)n, &put, NULL);
    CloseHandle(h);
    return ok && put == n ? 0 : -1;
}

static int show_in_editor(const char *path)
{
    char line[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    _snprintf(line, sizeof line, "notepad.exe \"%s\"", path);
    if (!CreateProcessA(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
}

static const char *part_fields(const char *p, part *out)
{
    char name[64], value[1024];
    const char *next;
    memset(out, 0, sizeof *out);
    while ((next = next_field(p, name, sizeof name, value, sizeof value)) != NULL) {
        if (!strcmp(name, "content-type")) { strncpy(out->type, value, 63); attribute(value, "name", out->name, 96); }
        else if (!strcmp(name, "content-transfer-encoding")) strncpy(out->enc, value, 23);
        else if (!strcmp(name, "content-disposition") && !out->name[0]) attribute(value, "filename", out->name, 96);
        p = next;
    }
    if (*p == '\r') p++;
    if (*p == '\n') p++;
    return p;
}

static int handle_part(const char *p, size_t n, const char *dir)
{
    part pt;
    const char *body = part_fields(p, &pt);
    pt.body = body;
    n -= (size_t)(body - p);
    unsigned char *out = malloc(n + 4);
    size_t len;
    switch (pt.enc[0] | 32) {
    case 'q': len = soft_text(body, n, out); break;
    case 'x': len = uu_lines(body, n, out); break;
    case 'b': len = pt.enc[4] == '3' ? five_bit(body, n, out) : 0; break;
    default: memcpy(out, body, n); len = n;
    }
    printf("  [%s] %u %s\n", pt.type, (unsigned)len, pt.name);
    int rc = len && dir ? save_part(dir, &pt, out, len) : 0;
    free(out);
    return rc;
}

static int handle_message(const char *msg, size_t n, const char *dir)
{
    char name[64], value[1024], edge[128] = "--";
    const char *p = msg, *next;
    addr a;
    size_t m = 0, at, from;
    while ((next = next_field(p, name, sizeof name, value, sizeof value)) != NULL) {
        if (!strcmp(name, "from") && read_addr(value, &a)) printf("%s: %s @ %s\n", a.shown, a.local, a.domain);
        if (!strcmp(name, "subject")) puts(value);
        if (!strcmp(name, "content-type")) m = attribute(value, "boundary", edge + 2, 120);
        p = next;
    }
    if (!m) return handle_part(msg, n, dir);
    n -= (size_t)(p - msg);
    from = find_edge(p, n, edge, m + 2);
    while (from != (size_t)-1) {
        const char *body = p + from + m + 2;
        if (body[0] == '-' && body[1] == '-') break;
        while (*body && *body != '\n') body++;
        body++;
        at = find_edge(body, n - (size_t)(body - p), edge, m + 2);
        if (at == (size_t)-1) break;
        handle_part(body, at, dir);
        from = (size_t)(body - p) + at;
    }
    return 0;
}

int main(int argc, char **argv)
{
    size_t n = 0;
    char *msg;
    WSADATA w;
    if (argc < 3) { puts("mailcat MESSAGE|@IP OUT [NUMBER] [-e]"); return 2; }
    if (argv[1][0] == '@') {
        char cmd[64];
        WSAStartup(0x202, &w);
        SOCKET s = dial(argv[1] + 1, 110);
        if (s == INVALID_SOCKET) return 1;
        sprintf(cmd, "RETR %d\r\n", argc > 3 ? atoi(argv[3]) : 1);
        msg = remote_message(s, cmd, &n);
        closesocket(s);
        WSACleanup();
    } else {
        msg = read_message(argv[1], &n);
        if (argc > 3 && argv[3][0] == '-') show_in_editor(argv[1]);
    }
    if (!msg) return 1;
    int rc = handle_message(msg, n, argv[2]);
    free(msg);
    return rc != 0;
}
