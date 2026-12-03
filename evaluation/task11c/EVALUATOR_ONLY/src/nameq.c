/* nameq: stub resolver with a local override table, block list and answer cache. */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char byte;
struct answer { byte ip[4]; unsigned ttl; char name[256]; };
struct net4 { unsigned base, bits; };

static struct net4 private_nets[] = { { 0x0A000000, 8 }, { 0xAC100000, 12 }, { 0xC0A80000, 16 }, { 0x7F000000, 8 } };

/* first configured server of this machine */
static int system_server(char *out, DWORD cap)
{
    static const char *values[] = { "NameServer", "DhcpNameServer" };
    HKEY k;
    DWORD type, n, i;
    out[0] = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", 0, KEY_READ, &k)) return 0;
    for (i = 0; i < 2 && !out[0]; i++) {
        n = cap - 1;
        if (RegQueryValueExA(k, values[i], NULL, &type, (BYTE *)out, &n) || type != REG_SZ) out[0] = 0;
        else out[n] = 0;
    }
    RegCloseKey(k);
    for (i = 0; out[i]; i++) if (out[i] == ' ' || out[i] == ',') { out[i] = 0; break; }
    return out[0] != 0;
}

static int ask_datagram(const char *server, const byte *q, int qn, byte *a, int cap)
{
    struct sockaddr_in to = {0};
    int wait = 2500, n = -1, tries;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return -1;
    to.sin_family = AF_INET;
    to.sin_port = htons(53);
    to.sin_addr.s_addr = inet_addr(server);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&wait, sizeof wait);
    for (tries = 0; tries < 3 && n < 12; tries++) {
        if (sendto(s, (const char *)q, qn, 0, (struct sockaddr *)&to, sizeof to) != qn) break;
        n = recv(s, (char *)a, cap, 0);
        if (n >= 2 && (a[0] != q[0] || a[1] != q[1])) n = -1;
    }
    closesocket(s);
    return n;
}

static int ask_stream(const char *server, const byte *q, int qn, byte *a, int cap)
{
    struct sockaddr_in to = {0};
    byte len[2] = { (byte)(qn >> 8), (byte)qn };
    int have = 0, want = 2, n, sized = 0;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    to.sin_family = AF_INET;
    to.sin_port = htons(53);
    to.sin_addr.s_addr = inet_addr(server);
    if (connect(s, (struct sockaddr *)&to, sizeof to) || send(s, (char *)len, 2, 0) != 2 || send(s, (const char *)q, qn, 0) != qn)
        want = 0;
    while (have < want && (n = recv(s, (char *)a + have, want - have, 0)) > 0) {
        have += n;
        if (!sized && have == 2) { sized = 1; want = a[0] << 8 | a[1]; if (want > cap) want = cap; have = 0; }
    }
    closesocket(s);
    return sized ? have : -1;
}

/* length-prefixed labels with back pointers -> dotted text; returns the position after the name or -1 */
static int wire_name(const byte *msg, int n, int at, char *out, int cap)
{
    int after = 0, o = 0, hops = 0;
    while (at < n) {
        int len = msg[at++];
        if (len >= 0xC0) {
            if (at >= n || ++hops > 16) return -1;
            if (hops == 1) after = at + 1;
            at = (len & 0x3F) << 8 | msg[at];
            continue;
        }
        if (!len) {
            out[o ? o - 1 : 0] = 0;
            return hops ? after : at;
        }
        if (at + len > n || o + len + 1 >= cap) return -1;
        while (len--) out[o++] = (char)msg[at++];
        out[o++] = '.';
    }
    return -1;
}

/* RFC 3492, one label without its prefix, to UTF-16 code units */
static int wide_label(const char *in, int n, unsigned short *out, int cap)
{
    unsigned code = 128, i = 0, bias = 72;
    int b = 0, count = 0, j;
    for (j = 0; j < n; j++) if (in[j] == '-') b = j;
    for (j = 0; j < b; j++) if (count < cap) out[count++] = (unsigned short)in[j];
    for (j = b ? b + 1 : 0; j < n;) {
        unsigned old = i, w = 1, k, d, t, delta, steps = 0;
        for (k = 36;; k += 36) {
            if (j >= n) return -1;
            d = (unsigned)(in[j] <= '9' ? in[j] - '0' + 26 : (in[j] | 32) - 'a');
            j++;
            if (d >= 36) return -1;
            i += d * w;
            t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
            if (d < t) break;
            w *= 36 - t;
        }
        delta = old ? (i - old) / 2 : i / 700;
        for (delta += delta / (unsigned)(count + 1); delta > 455; steps += 36) delta /= 35;
        bias = steps + 36 * delta / (delta + 38);
        code += i / (unsigned)(count + 1);
        i %= (unsigned)(count + 1);
        if (count >= cap || code > 0xFFFF) return -1;
        memmove(out + i + 1, out + i, ((unsigned)count - i) * sizeof *out);
        out[i++] = (unsigned short)code;
        count++;
    }
    return count;
}

/* index + 1 of the first network that contains the address */
static int in_nets(const byte ip[4], const struct net4 *nets, int count)
{
    unsigned v = (unsigned)ip[0] << 24 | ip[1] << 16 | ip[2] << 8 | ip[3];
    int i;
    for (i = 0; i < count; i++) {
        unsigned mask = nets[i].bits ? ~0u << (32 - nets[i].bits) : 0;
        if ((v & mask) == nets[i].base) return i + 1;
    }
    return 0;
}

/* list of domains, one per line; a name is covered by itself and by any parent domain */
static const char *covered_by(const char *list, const char *name)
{
    size_t n = strlen(name);
    while (*list) {
        const char *end = list;
        size_t len, i;
        while (*end && *end != '\n' && *end != '\r') end++;
        len = (size_t)(end - list);
        if (len && len <= n && (len == n || name[n - len - 1] == '.')) {
            for (i = 0; i < len && (name[n - len + i] | 32) == (list[i] | 32); i++) ;
            if (i == len) return list;
        }
        while (*end == '\n' || *end == '\r') end++;
        list = end;
    }
    return NULL;
}

/* 10.1.2.3/8 style text */
static int read_net(const char *s, struct net4 *out)
{
    unsigned v = 0, part;
    int i;
    for (i = 0; i < 4; i++) {
        if (*s < '0' || *s > '9') return 0;
        for (part = 0; *s >= '0' && *s <= '9'; s++) part = part * 10 + (unsigned)(*s - '0');
        if (part > 255) return 0;
        v = v << 8 | part;
        if (i < 3 && *s++ != '.') return 0;
    }
    out->bits = 32;
    if (*s == '/') for (out->bits = 0, s++; *s >= '0' && *s <= '9'; s++) out->bits = out->bits * 10 + (unsigned)(*s - '0');
    if (out->bits > 32 || *s) return 0;
    out->base = out->bits ? v & (~0u << (32 - out->bits)) : 0;
    return 1;
}

/* "address name name ..." table lookup */
static int override_for(const char *path, const char *name, char *addr)
{
    char row[512];
    FILE *f = fopen(path, "r");
    int hit = 0;
    if (!f) return 0;
    while (!hit && fgets(row, sizeof row, f)) {
        char *p = row, *w;
        for (w = row; *w && *w != '#'; w++) ;
        *w = 0;
        while (*p > ' ') p++;
        while (*p && !hit) {
            while (*p && *p <= ' ') *p++ = 0;
            w = p;
            while (*p > ' ') p++;
            if (p > w) {
                char keep = *p;
                *p = 0;
                hit = lstrcmpiA(w, name) == 0;
                *p = keep;
            }
        }
        if (hit) lstrcpynA(addr, row, 64);
    }
    fclose(f);
    return hit;
}

static char *list_text(const char *path)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, 1, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n, got = 0;
    char *p;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    n = GetFileSize(h, NULL);
    p = (char *)VirtualAlloc(NULL, (SIZE_T)n + 1, MEM_COMMIT, PAGE_READWRITE);
    if (p) ReadFile(h, p, n, &got, NULL);
    CloseHandle(h);
    return p;
}

static int remember(const char *path, const struct answer *a, int n)
{
    char row[400];
    DWORD put;
    int i, len;
    HANDLE h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    for (i = 0; i < n; i++) {
        len = wsprintfA(row, "%s %u.%u.%u.%u %u %u\r\n", a[i].name, a[i].ip[0], a[i].ip[1], a[i].ip[2], a[i].ip[3], a[i].ttl, GetTickCount());
        if (!WriteFile(h, row, (DWORD)len, &put, NULL)) break;
    }
    CloseHandle(h);
    return i;
}

static int make_query(const char *name, byte *q, unsigned short id)
{
    int n = 12, at;
    memset(q, 0, 12);
    q[0] = (byte)(id >> 8); q[1] = (byte)id; q[2] = 1; q[5] = 1;
    while (*name) {
        at = n++;
        while (*name && *name != '.') q[n++] = (byte)*name++;
        q[at] = (byte)(n - at - 1);
        if (*name) name++;
    }
    q[n++] = 0; q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
    return n;
}

static int take_answers(const byte *m, int n, struct answer *out, int cap)
{
    char skip[256];
    int at, i, found = 0, qd = m[4] << 8 | m[5], an = m[6] << 8 | m[7];
    for (at = 12, i = 0; i < qd; i++) { at = wire_name(m, n, at, skip, sizeof skip); if (at < 0) return 0; at += 4; }
    for (i = 0; i < an && found < cap; i++) {
        at = wire_name(m, n, at, out[found].name, 256);
        if (at < 0 || at + 10 > n) break;
        int type = m[at] << 8 | m[at + 1], len = m[at + 8] << 8 | m[at + 9];
        out[found].ttl = (unsigned)m[at + 4] << 24 | m[at + 5] << 16 | m[at + 6] << 8 | m[at + 7];
        at += 10;
        if (type == 1 && len == 4 && at + 4 <= n) memcpy(out[found++].ip, m + at, 4);
        at += len;
    }
    return found;
}

static void show(const char *name)
{
    unsigned short wide[64];
    if ((name[0] | 32) == 'x' && (name[1] | 32) == 'n' && name[2] == '-' && name[3] == '-') {
        int n = 0, k;
        while (name[4 + n] && name[4 + n] != '.') n++;
        k = wide_label(name + 4, n, wide, 63);
        if (k > 0) { wide[k] = 0; wprintf(L"%s\n", wide); return; }
    }
    puts(name);
}

int main(int argc, char **argv)
{
    byte q[300], a[4096];
    struct answer ans[16];
    char server[128], fixed[64], *list;
    struct net4 mine = {0};
    WSADATA w;
    int n, i;
    if (argc < 5) { puts("nameq NAME TABLE BLOCK KEEP [NET]"); return 2; }
    if (argc > 5 && !read_net(argv[5], &mine)) return 2;
    if (override_for(argv[2], argv[1], fixed)) { puts(fixed); return 0; }
    list = list_text(argv[3]);
    if (list && covered_by(list, argv[1])) { puts("0.0.0.0"); return 0; }
    if (!system_server(server, sizeof server)) return 1;
    WSAStartup(0x202, &w);
    n = make_query(argv[1], q, (unsigned short)GetTickCount());
    i = ask_datagram(server, q, n, a, sizeof a);
    if (i > 2 && a[2] & 2) i = ask_stream(server, q, n, a, sizeof a);
    n = i >= 12 ? take_answers(a, i, ans, 16) : 0;
    for (i = 0; i < n; i++) {
        show(ans[i].name);
        printf("%u.%u.%u.%u%s%s\n", ans[i].ip[0], ans[i].ip[1], ans[i].ip[2], ans[i].ip[3],
               in_nets(ans[i].ip, private_nets, 4) ? " local" : "", in_nets(ans[i].ip, &mine, 1) ? " mine" : "");
    }
    remember(argv[4], ans, n);
    WSACleanup();
    return n == 0;
}
