/* prefsync: keep one application's per-user settings in step with a text profile. */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define ROOT L"Software\\DacnLab\\Viewer"
enum kind { K_TEXT, K_NUMBER, K_BLOB };

struct pref {
    struct pref *next;
    enum kind kind;
    WCHAR name[96];
    union { DWORD number; WCHAR text[256]; struct { BYTE b[256]; DWORD n; } blob; } v;
    WORD mark;
};
struct profile { struct pref *first, **tail; int count; };

static void profile_init(struct profile *p) { p->first = NULL; p->tail = &p->first; p->count = 0; }

static struct pref *profile_add(struct profile *p, const WCHAR *name, enum kind k)
{
    struct pref *n = (struct pref *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *n);
    if (!n) ExitProcess(8);
    lstrcpynW(n->name, name, 96);
    n->kind = k;
    *p->tail = n;
    p->tail = &n->next;
    p->count++;
    return n;
}

static struct pref *profile_get(struct profile *p, const WCHAR *name)
{
    struct pref *n;
    for (n = p->first; n; n = n->next) if (lstrcmpiW(n->name, name) == 0) return n;
    return NULL;
}

static void profile_free(struct profile *p)
{
    while (p->first) { struct pref *n = p->first; p->first = n->next; HeapFree(GetProcessHeap(), 0, n); }
    profile_init(p);
}

/* CRC-16/CCITT-FALSE, bit by bit, over name and value bytes */
static WORD pref_mark(const BYTE *p, size_t n, WORD reg)
{
    while (n--) {
        int bit;
        reg ^= (WORD)(*p++ << 8);
        for (bit = 0; bit < 8; bit++)
            reg = (reg & 0x8000) ? (WORD)((reg << 1) ^ 0x1021) : (WORD)(reg << 1);
    }
    return reg;
}

static void seal(struct pref *p)
{
    WORD m = pref_mark((const BYTE *)p->name, lstrlenW(p->name) * sizeof(WCHAR), 0xFFFF);
    switch (p->kind) {
    case K_TEXT:   m = pref_mark((const BYTE *)p->v.text, lstrlenW(p->v.text) * sizeof(WCHAR), m); break;
    case K_NUMBER: m = pref_mark((const BYTE *)&p->v.number, 4, m); break;
    case K_BLOB:   m = pref_mark(p->v.blob.b, p->v.blob.n, m); break;
    }
    p->mark = m;
}

/* enumerate every value below the application key into memory */
static LSTATUS pull_live(struct profile *out)
{
    HKEY key;
    DWORD i, type, nlen, dlen;
    WCHAR name[96];
    BYTE data[512];
    LSTATUS st = RegOpenKeyExW(HKEY_CURRENT_USER, ROOT, 0, KEY_READ, &key);
    if (st) return st;
    for (i = 0;; i++) {
        nlen = 96; dlen = sizeof data - 2;
        st = RegEnumValueW(key, i, name, &nlen, NULL, &type, data, &dlen);
        if (st == ERROR_MORE_DATA) continue;
        if (st) break;
        if (type == REG_DWORD) profile_add(out, name, K_NUMBER)->v.number = *(DWORD *)data;
        else if (type == REG_SZ) { data[dlen] = data[dlen + 1] = 0; lstrcpynW(profile_add(out, name, K_TEXT)->v.text, (WCHAR *)data, 256); }
        else if (type == REG_BINARY && dlen <= 256) {
            struct pref *p = profile_add(out, name, K_BLOB);
            memcpy(p->v.blob.b, data, dlen);
            p->v.blob.n = dlen;
        }
    }
    RegCloseKey(key);
    return st == ERROR_NO_MORE_ITEMS ? ERROR_SUCCESS : st;
}

static int push_one(HKEY key, const struct pref *p)
{
    switch (p->kind) {
    case K_NUMBER: return RegSetValueExW(key, p->name, 0, REG_DWORD, (const BYTE *)&p->v.number, 4) == 0;
    case K_TEXT:   return RegSetValueExW(key, p->name, 0, REG_SZ, (const BYTE *)p->v.text, (lstrlenW(p->v.text) + 1) * 2) == 0;
    default:       return RegSetValueExW(key, p->name, 0, REG_BINARY, p->v.blob.b, p->v.blob.n) == 0;
    }
}

static int drop_stale(HKEY key, struct profile *live, struct profile *want)
{
    int n = 0;
    struct pref *p;
    for (p = live->first; p; p = p->next)
        if (!profile_get(want, p->name) && RegDeleteValueW(key, p->name) == ERROR_SUCCESS) n++;
    return n;
}

static int hexval(WCHAR c)
{
    if (c >= L'0' && c <= L'9') return c - L'0';
    c |= 32;
    return c >= L'a' && c <= L'f' ? c - L'a' + 10 : -1;
}

/* "0a,ff,1c" with optional blanks and line continuations, into bytes */
static int blob_from_text(const WCHAR *s, BYTE *out, int cap)
{
    int n = 0, hi, lo;
    while (*s) {
        while (*s == L' ' || *s == L'\\' || *s == L'\t' || *s == L',') s++;
        if (!*s) break;
        hi = hexval(s[0]);
        if (hi < 0) return -1;
        lo = hexval(s[1]);
        if (lo < 0) { lo = hi; hi = 0; s++; } else s += 2;
        if (n == cap) return -1;
        out[n++] = (BYTE)(hi << 4 | lo);
    }
    return n;
}

/* #rgb, #rrggbb or r,g,b */
static BOOL tint_value(const WCHAR *s, DWORD *rgb)
{
    int part[3] = {0, 0, 0}, i, n = 0;
    if (*s == L'#') {
        for (s++; hexval(s[n]) >= 0; n++) ;
        if (s[n] || (n != 3 && n != 6)) return FALSE;
        for (i = 0; i < 3; i++)
            part[i] = n == 3 ? hexval(s[i]) * 17 : hexval(s[2 * i]) * 16 + hexval(s[2 * i + 1]);
    } else {
        for (i = 0; i < 3; i++) {
            if (*s < L'0' || *s > L'9') return FALSE;
            while (*s >= L'0' && *s <= L'9') part[i] = part[i] * 10 + (*s++ - L'0');
            if (part[i] > 255 || *s != (i < 2 ? L',' : 0)) return FALSE;
            s++;
        }
    }
    *rgb = (DWORD)part[0] | (DWORD)part[1] << 8 | (DWORD)part[2] << 16;
    return TRUE;
}

/* dotted scopes: "ui.*.size" accepts one segment per star, a trailing ">" accepts the remainder */
static int in_scope(const WCHAR *scope, const WCHAR *name)
{
    for (;;) {
        if (*scope == L'>' && scope[1] == 0) return *name != 0;
        if (*scope == L'*') {
            if (*name == 0 || *name == L'.') return 0;
            while (*name && *name != L'.') name++;
            scope++;
        } else {
            while (*scope && *scope != L'.') {
                if ((*scope | 32) != (*name | 32)) return 0;
                scope++; name++;
            }
        }
        if (*scope != *name) return 0;
        if (*scope == 0) return 1;
        scope++; name++;
    }
}

static WCHAR *trim(WCHAR *s)
{
    WCHAR *e;
    while (*s == L' ' || *s == L'\t') s++;
    e = s + lstrlenW(s);
    while (e > s && (e[-1] == L'\n' || e[-1] == L'\r' || e[-1] == L' ')) *--e = 0;
    return s;
}

/* one "name = value" line of the profile; the first value character selects the type */
static void take_line(struct profile *p, WCHAR *line)
{
    WCHAR *eq = line, *value;
    DWORD n;
    struct pref *item;
    while (*eq && *eq != L'=') eq++;
    if (!*eq || *line == L';') return;
    *eq = 0;
    value = trim(eq + 1);
    line = trim(line);
    if (*value == L'#' && tint_value(value, &n)) { profile_add(p, line, K_NUMBER)->v.number = n; return; }
    if (*value == L'%') {
        item = profile_add(p, line, K_NUMBER);
        for (value++; *value >= L'0' && *value <= L'9'; value++) item->v.number = item->v.number * 10 + (*value - L'0');
        return;
    }
    if (*value == L'$') {
        item = profile_add(p, line, K_BLOB);
        n = (DWORD)blob_from_text(value + 1, item->v.blob.b, 256);
        item->v.blob.n = n > 256 ? 0 : n;
        return;
    }
    lstrcpynW(profile_add(p, line, K_TEXT)->v.text, value, 256);
}

static int slurp_profile(struct profile *p, const WCHAR *path)
{
    WCHAR line[1200];
    FILE *f = _wfopen(path, L"rt, ccs=UTF-8");
    if (!f) return 0;
    while (fgetws(line, 1200, f)) take_line(p, trim(line));
    fclose(f);
    return 1;
}

static int dump_profile(const struct profile *p, const WCHAR *path, const WCHAR *scope)
{
    WCHAR buf[1100];
    const struct pref *n;
    DWORD put, i;
    int len, rows = 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    for (n = p->first; n; n = n->next) {
        if (!in_scope(scope, n->name)) continue;
        if (n->kind == K_NUMBER) len = wsprintfW(buf, L"%s = %%%u\r\n", n->name, n->v.number);
        else if (n->kind == K_TEXT) len = wsprintfW(buf, L"%s = %s\r\n", n->name, n->v.text);
        else {
            len = wsprintfW(buf, L"%s = $", n->name);
            for (i = 0; i < n->v.blob.n; i++) len += wsprintfW(buf + len, L"%02x,", n->v.blob.b[i]);
            len += wsprintfW(buf + len, L"\r\n");
        }
        if (!WriteFile(h, buf, len * sizeof(WCHAR), &put, NULL)) break;
        rows++;
    }
    CloseHandle(h);
    return rows;
}

static int same(struct pref *a, struct pref *b) { seal(a); seal(b); return a->kind == b->kind && a->mark == b->mark; }

static int reconcile(struct profile *live, struct profile *want, const WCHAR *scope)
{
    HKEY key;
    struct pref *p, *old;
    int n = 0;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, ROOT, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL)) return -1;
    for (p = want->first; p; p = p->next) {
        if (!in_scope(scope, p->name)) continue;
        old = profile_get(live, p->name);
        if (!old || !same(old, p)) n += push_one(key, p);
    }
    n += drop_stale(key, live, want);
    RegCloseKey(key);
    return n;
}

int main(void)
{
    int argc;
    WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    struct profile live, want;
    const WCHAR *scope = argc > 3 ? argv[3] : L">";
    if (argc < 3) return 1;
    profile_init(&live);
    profile_init(&want);
    pull_live(&live);
    if (argv[1][0] == L's') wprintf(L"%d\n", dump_profile(&live, argv[2], scope));
    else if (slurp_profile(&want, argv[2])) wprintf(L"%d\n", reconcile(&live, &want, scope));
    profile_free(&live);
    profile_free(&want);
    LocalFree(argv);
    return 0;
}
