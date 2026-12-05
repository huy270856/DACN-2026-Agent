/* hostinv: software and hardware inventory of one workstation. */
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNINST "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"

typedef struct { unsigned part[4]; char tail[16]; } Ver;
typedef struct { char key[128], title[128], vendor[96], ver[48]; DWORD size_kb; } Product;
typedef struct { Product *v; int n, cap; } Products;

static Product *product_slot(Products *ps)
{
    if (ps->n == ps->cap) {
        int cap = ps->cap ? ps->cap * 2 : 64;
        Product *q = (Product *)realloc(ps->v, cap * sizeof *q);
        if (!q) return NULL;
        ps->v = q;
        ps->cap = cap;
    }
    return (Product *)memset(&ps->v[ps->n++], 0, sizeof(Product));
}

static void product_details(HKEY root, Product *p)
{
    char path[300];
    HKEY k;
    DWORD n, type;
    _snprintf(path, sizeof path, "%s\\%s", UNINST, p->key);
    if (RegOpenKeyExA(root, path, 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return;
    n = sizeof p->title;  RegQueryValueExA(k, "DisplayName", NULL, &type, (BYTE *)p->title, &n);
    n = sizeof p->vendor; RegQueryValueExA(k, "Publisher", NULL, &type, (BYTE *)p->vendor, &n);
    n = sizeof p->ver;    RegQueryValueExA(k, "DisplayVersion", NULL, &type, (BYTE *)p->ver, &n);
    n = sizeof p->size_kb;
    if (RegQueryValueExA(k, "EstimatedSize", NULL, &type, (BYTE *)&p->size_kb, &n) || type != REG_DWORD) p->size_kb = 0;
    RegCloseKey(k);
}

static int each_product(HKEY root, Products *ps)
{
    HKEY k;
    char name[128];
    DWORD i = 0, n = sizeof name;
    FILETIME ft;
    if (RegOpenKeyExA(root, UNINST, 0, KEY_ENUMERATE_SUB_KEYS, &k)) return -1;
    while (RegEnumKeyExA(k, i++, name, &n, NULL, NULL, NULL, &ft) != ERROR_NO_MORE_ITEMS) {
        Product *p = product_slot(ps);
        if (!p) break;
        lstrcpyA(p->key, name);
        product_details(root, p);
        if (!p->title[0]) ps->n--;
        n = sizeof name;
    }
    RegCloseKey(k);
    return (int)i - 1;
}

/* runs a command line tool and keeps the first non-empty line it prints */
static int first_line_of(const char *cmd, char *out, int cap)
{
    char row[512];
    FILE *p = _popen(cmd, "rt");
    out[0] = 0;
    if (!p) return 0;
    while (fgets(row, sizeof row, p)) {
        size_t n = strlen(row);
        while (n && (unsigned char)row[n - 1] <= ' ') row[--n] = 0;
        if (n && !out[0]) { strncpy(out, row, cap - 1); out[cap - 1] = 0; }
    }
    _pclose(p);
    return out[0] != 0;
}

static int deliver(const char *ip, unsigned short port, const char *text, size_t n)
{
    struct sockaddr_in a;
    SOCKET s = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    WSABUF b[2];
    DWORD sent = 0;
    char head[16];
    if (s == INVALID_SOCKET) return 0;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = inet_addr(ip);
    if (WSAConnect(s, (struct sockaddr *)&a, sizeof a, NULL, NULL, NULL, NULL) == 0) {
        b[0].buf = head; b[0].len = (ULONG)sprintf(head, "%u\n", (unsigned)n);
        b[1].buf = (char *)text; b[1].len = (ULONG)n;
        WSASend(s, b, 2, &sent, 0, NULL, NULL);
    }
    closesocket(s);
    return sent > n;
}

/* 1.2.3.4-tail; missing parts are zero */
static int read_ver(const char *s, Ver *v)
{
    int i = 0, t = 0;
    memset(v, 0, sizeof *v);
    if (*s == 'v' || *s == 'V') s++;
    if (*s < '0' || *s > '9') return 0;
    while (i < 4) {
        while (*s >= '0' && *s <= '9') v->part[i] = v->part[i] * 10 + (unsigned)(*s++ - '0');
        i++;
        if (*s != '.' || s[1] < '0' || s[1] > '9') break;
        s++;
    }
    if (*s == '-' || *s == '+') s++;
    while (*s > ' ' && t < 15) v->tail[t++] = *s++;
    return i;
}

static int ver_cmp(const Ver *a, const Ver *b)
{
    for (int i = 0; i < 4; i++) if (a->part[i] != b->part[i]) return a->part[i] < b->part[i] ? -1 : 1;
    if (!a->tail[0] != !b->tail[0]) return a->tail[0] ? -1 : 1;
    return strcmp(a->tail, b->tail);
}

/* ">=1.2 <2" style conditions, all must hold */
static int ver_within(const char *cond, const Ver *v)
{
    while (*cond) {
        char op = 0, eq = 0;
        Ver w;
        while (*cond == ' ') cond++;
        if (*cond == '<' || *cond == '>') op = *cond++;
        if (*cond == '=') { eq = 1; cond++; }
        if (!read_ver(cond, &w)) return 0;
        while (*cond && *cond != ' ') cond++;
        int c = ver_cmp(v, &w);
        if (!((eq && c == 0) || (op == '<' && c < 0) || (op == '>' && c > 0))) return 0;
    }
    return 1;
}

/* letters of the query must occur in the title in order; a run of neighbours scores higher */
static int loose_fit(const char *query, const char *title)
{
    int score = 0, run = 0;
    for (; *query; query++) {
        if (*query == ' ') { run = 0; continue; }
        for (;; title++) {
            if (!*title) return 0;
            if (((*title ^ *query) & 0xDF) == 0) break;
            run = 0;
        }
        title++;
        score += 1 + 2 * run++;
    }
    return score;
}

/* Luhn digit of an asset label; anything that is not a digit is skipped */
static int label_digit(const char *s)
{
    int total = 0, twice = 1;
    const char *p = s;
    while (*p) p++;
    while (p-- > s) {
        int d = *p - '0';
        if (d < 0 || d > 9) continue;
        if (twice) { d *= 2; if (d > 9) d -= 9; }
        twice ^= 1;
        total += d;
    }
    return (10 - total % 10) % 10;
}

/* ISO 7064 MOD 97-10 over letters and digits */
static int serial_remainder(const char *s)
{
    unsigned r = 0;
    for (; *s; s++) {
        if (*s >= '0' && *s <= '9') r = (r * 10 + (unsigned)(*s - '0')) % 97;
        else if ((*s & 0xDF) >= 'A' && (*s & 0xDF) <= 'Z') r = (r * 100 + (unsigned)((*s & 0xDF) - 'A' + 10)) % 97;
    }
    return (int)(98 - r * 100 % 97);
}

/* aa:bb:cc:dd:ee:ff, aa-bb-..., aabb.ccdd.eeff */
static int read_mac(const char *s, unsigned char mac[6])
{
    int nib = 0;
    memset(mac, 0, 6);
    for (; *s; s++) {
        int c = *s, v;
        if (c == ':' || c == '-' || c == '.') { if (nib & 1) return 0; continue; }
        if (c >= '0' && c <= '9') v = c - '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f') v = (c | 32) - 'a' + 10;
        else return 0;
        if (nib == 12) return 0;
        mac[nib >> 1] = (unsigned char)(mac[nib >> 1] << 4 | v);
        nib++;
    }
    return nib == 12;
}

static int has_adapter(const unsigned char mac[6])
{
    IP_ADAPTER_INFO *list, *a;
    ULONG n = 0;
    int hit = 0;
    GetAdaptersInfo(NULL, &n);
    list = (IP_ADAPTER_INFO *)malloc(n + 64);
    if (list && GetAdaptersInfo(list, &n) == NO_ERROR)
        for (a = list; a && !hit; a = a->Next) hit = a->AddressLength == 6 && !memcmp(a->Address, mac, 6);
    free(list);
    return hit;
}

static size_t render(const Products *ps, const char *query, const char *cond, char *out, size_t cap)
{
    size_t at = 0;
    for (int i = 0; i < ps->n && at + 512 < cap; i++) {
        const Product *p = &ps->v[i];
        Ver v;
        if (query[0] != '*' && !loose_fit(query, p->title)) continue;
        if (cond && (!read_ver(p->ver, &v) || !ver_within(cond, &v))) continue;
        at += (size_t)sprintf(out + at, "%s\t%s\t%s\t%lu\r\n", p->title, p->ver, p->vendor, p->size_kb);
    }
    out[at] = 0;
    return at;
}

static int keep_text(const char *path, const char *text, const char *label)
{
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fputs(label, f);
    fputc('0' + label_digit(label), f);
    fputc('\n', f);
    fputs(text, f);
    return fclose(f) == 0;
}

static int by_title(const void *a, const void *b) { return lstrcmpiA(((const Product *)a)->title, ((const Product *)b)->title); }

int main(int argc, char **argv)
{
    static char text[1 << 18];
    Products ps = {0};
    char serial[128];
    unsigned char mac[6];
    WSADATA w;
    if (argc < 4) { puts("hostinv LABEL OUT QUERY [COND] [IP] [MAC]"); return 2; }
    each_product(HKEY_LOCAL_MACHINE, &ps);
    each_product(HKEY_CURRENT_USER, &ps);
    qsort(ps.v, ps.n, sizeof *ps.v, by_title);
    if (first_line_of("wmic bios get serialnumber /value", serial, sizeof serial)) printf("%s %02d\n", serial, serial_remainder(serial));
    size_t n = render(&ps, argv[3], argc > 4 ? argv[4] : NULL, text, sizeof text);
    if (!keep_text(argv[2], text, argv[1])) return 1;
    if (argc > 6 && read_mac(argv[6], mac) && !has_adapter(mac)) return 3;
    if (argc > 5 && WSAStartup(0x202, &w) == 0) { if (!deliver(argv[5], 7070, text, n)) puts("not delivered"); WSACleanup(); }
    free(ps.v);
    return 0;
}
