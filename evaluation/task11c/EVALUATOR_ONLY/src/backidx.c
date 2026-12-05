/* backidx: incremental backup with a block catalogue. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct Item {
    uint64_t sum;
    uint64_t size;
    uint64_t when;
    uint32_t key;
    char     name[260];
} Item;

typedef struct {
    Item    *items;
    size_t   count, cap;
    int32_t *slots;
    size_t   nslots;
} Catalog;

typedef struct { int days, weeks, months, years; } Keep;

static void *grow(void *p, size_t n)
{
    void *q = realloc(p, n);
    if (!q) { fputs("out of memory\n", stderr); exit(3); }
    return q;
}

static char fold(char c)
{
    if (c == '/') return '\\';
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

/* MurmurHash3 x86_32 of the case-folded path */
static uint32_t path_key(const char *s)
{
    uint32_t h = 0x2f0e1c5bu, k = 0;
    size_t n = 0;
    for (; s[n]; n++) {
        k |= (uint32_t)(uint8_t)fold(s[n]) << (8 * (n & 3));
        if ((n & 3) == 3) {
            k *= 0xcc9e2d51u; k = k << 15 | k >> 17; k *= 0x1b873593u;
            h ^= k; h = h << 13 | h >> 19; h = h * 5 + 0xe6546b64u;
            k = 0;
        }
    }
    k *= 0xcc9e2d51u; k = k << 15 | k >> 17; k *= 0x1b873593u;
    h ^= k;
    h ^= (uint32_t)n;
    h ^= h >> 16; h *= 0x85ebca6bu; h ^= h >> 13; h *= 0xc2b2ae35u; h ^= h >> 16;
    return h;
}

static void reindex(Catalog *c)
{
    size_t n = 64, i;
    while (n < c->count * 2) n *= 2;
    c->slots = grow(c->slots, n * sizeof *c->slots);
    c->nslots = n;
    for (i = 0; i < n; i++) c->slots[i] = -1;
    for (i = 0; i < c->count; i++) {
        size_t at = c->items[i].key & (n - 1);
        while (c->slots[at] >= 0) at = (at + 1) & (n - 1);
        c->slots[at] = (int32_t)i;
    }
}

static Item *lookup(Catalog *c, const char *name)
{
    uint32_t key = path_key(name);
    size_t at = key & (c->nslots - 1);
    for (; c->slots[at] >= 0; at = (at + 1) & (c->nslots - 1)) {
        Item *it = &c->items[c->slots[at]];
        const char *a = it->name, *b = name;
        if (it->key != key) continue;
        while (*a && fold(*a) == fold(*b)) a++, b++;
        if (*a == 0 && *b == 0) return it;
    }
    return NULL;
}

static Item *append(Catalog *c, const char *name)
{
    if (c->count == c->cap) {
        c->cap = c->cap ? c->cap * 2 : 128;
        c->items = grow(c->items, c->cap * sizeof *c->items);
    }
    Item *it = &c->items[c->count++];
    memset(it, 0, sizeof *it);
    lstrcpynA(it->name, name, sizeof it->name);
    it->key = path_key(it->name);
    if (c->count * 2 > c->nslots) reindex(c);
    else {
        size_t at = it->key & (c->nslots - 1);
        while (c->slots[at] >= 0) at = (at + 1) & (c->nslots - 1);
        c->slots[at] = (int32_t)(c->count - 1);
    }
    return it;
}

/* PackBits: n>=0 copies n+1 literals, n<0 repeats the next byte 1-n times */
static size_t unpack_runs(const int8_t *in, size_t inlen, uint8_t *out, size_t outcap)
{
    size_t i = 0, o = 0;
    while (i < inlen) {
        int n = in[i++];
        if (n == -128) continue;
        if (n >= 0) {
            size_t len = (size_t)n + 1;
            if (i + len > inlen || o + len > outcap) return (size_t)-1;
            memcpy(out + o, in + i, len);
            i += len; o += len;
        } else {
            size_t len = (size_t)(1 - n);
            if (i >= inlen || o + len > outcap) return (size_t)-1;
            memset(out + o, in[i++], len);
            o += len;
        }
    }
    return o;
}

static size_t pack_runs(const uint8_t *in, size_t n, int8_t *out)
{
    size_t i = 0, o = 0;
    while (i < n) {
        size_t run = 1;
        while (i + run < n && run < 128 && in[i + run] == in[i]) run++;
        if (run > 2) { out[o++] = (int8_t)(1 - (int)run); out[o++] = (int8_t)in[i]; i += run; }
        else {
            size_t start = i, len = 0;
            while (i < n && len < 128 && !(i + 2 < n && in[i] == in[i + 1] && in[i] == in[i + 2])) i++, len++;
            out[o++] = (int8_t)(len - 1);
            memcpy(out + o, in + start, len);
            o += len;
        }
    }
    return o;
}

/* zig-zag LEB128 deltas back to absolute 64-bit values */
static size_t read_deltas(const uint8_t *p, size_t n, uint64_t *out, size_t want)
{
    uint64_t prev = 0;
    size_t i = 0, k;
    for (k = 0; k < want; k++) {
        uint64_t v = 0;
        int shift = 0;
        do {
            if (i == n || shift > 63) return k;
            v |= (uint64_t)(p[i] & 0x7f) << shift;
            shift += 7;
        } while (p[i++] & 0x80);
        prev += (v >> 1) ^ (0 - (v & 1));
        out[k] = prev;
    }
    return k;
}

static int catalog_load(Catalog *c, const char *path)
{
    uint32_t head[4];
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    if (fread(head, sizeof head, 1, f) != 1 || head[0] != 0x58444b42u || head[1] > 1000000) { fclose(f); return -1; }
    int8_t *packed = malloc(head[2] + 1);
    uint8_t *raw = malloc(head[3] + 1);
    size_t got = packed && raw ? fread(packed, 1, head[2], f) : 0;
    fclose(f);
    size_t n = got == head[2] ? unpack_runs(packed, got, raw, head[3]) : (size_t)-1;
    if (n == head[3] && n >= head[1] * 268u) {
        for (uint32_t i = 0; i < head[1]; i++) {
            const uint8_t *r = raw + i * 268u;
            Item *it = append(c, (const char *)r);
            memcpy(&it->size, r + 260, 8);
        }
        uint64_t *vals = malloc((head[1] + 1) * 16u);
        size_t k = read_deltas(raw + head[1] * 268u, n - head[1] * 268u, vals, head[1] * 2u);
        for (size_t i = 0; i + 1 < k; i += 2) { c->items[i / 2].sum = vals[i]; c->items[i / 2].when = vals[i + 1]; }
        free(vals);
    }
    free(packed); free(raw);
    return (int)c->count;
}

static size_t flatten(const Catalog *c, uint8_t *raw)
{
    size_t at = c->count * 268;
    uint64_t prev = 0;
    for (size_t i = 0; i < c->count; i++) {
        memcpy(raw + i * 268, c->items[i].name, 260);
        memcpy(raw + i * 268 + 260, &c->items[i].size, 8);
    }
    for (size_t i = 0; i < c->count * 2; i++) {
        uint64_t v = (i & 1) ? c->items[i / 2].when : c->items[i / 2].sum, d = v - prev;
        d = d << 1 ^ (uint64_t)((int64_t)d >> 63);
        prev = v;
        while (d > 127) { raw[at++] = (uint8_t)(d | 128); d >>= 7; }
        raw[at++] = (uint8_t)d;
    }
    return at;
}

static int catalog_store(const Catalog *c, const char *path)
{
    char tmp[300];
    uint8_t *raw = calloc(1, c->count * 288 + 1);
    size_t n = flatten(c, raw);
    int8_t *packed = malloc(n + n / 64 + 64);
    uint32_t head[4] = { 0x58444b42u, (uint32_t)c->count, (uint32_t)pack_runs(raw, n, packed), (uint32_t)n };
    lstrcpynA(tmp, path, 290);
    lstrcatA(tmp, "~");
    FILE *f = fopen(tmp, "wb");
    int ok = f && fwrite(head, sizeof head, 1, f) == 1 && fwrite(packed, 1, head[2], f) == head[2];
    if (f && fclose(f)) ok = 0;
    free(raw); free(packed);
    return ok && MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING);
}

/* copies one object and accumulates an FNV-1a 64 value over the bytes that went through */
static int copy_payload(const char *from, const char *to, uint64_t *sum, uint64_t *size)
{
    static uint8_t block[1 << 16];
    DWORD got, put;
    int rc = -1;
    uint64_t h = 0xcbf29ce484222325ull, total = 0;
    HANDLE in = CreateFileA(from, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (in == INVALID_HANDLE_VALUE) return -1;
    HANDLE out = CreateFileA(to, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (out == INVALID_HANDLE_VALUE) goto done;
    for (;;) {
        if (!ReadFile(in, block, sizeof block, &got, NULL)) goto done;
        if (!got) break;
        for (DWORD i = 0; i < got; i++) { h ^= block[i]; h *= 0x100000001b3ull; }
        if (!WriteFile(out, block, got, &put, NULL) || put != got) goto done;
        total += got;
    }
    *sum = h;
    *size = total;
    rc = 0;
done:
    if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
    CloseHandle(in);
    return rc;
}

/* "7d4w12m2y" in any order */
static int read_keep(const char *s, Keep *k)
{
    memset(k, 0, sizeof *k);
    while (*s) {
        int v = 0, any = 0;
        while (*s >= '0' && *s <= '9') { v = v * 10 + *s++ - '0'; any = 1; }
        if (!any) return 0;
        switch (*s++ | 32) {
        case 'd': k->days = v; break;
        case 'w': k->weeks = v; break;
        case 'm': k->months = v; break;
        case 'y': k->years = v; break;
        default: return 0;
        }
    }
    return 1;
}

/* semicolon list of name endings, e.g. ".tmp;.bak;~" */
static int is_excluded(const char *name, const char *endings)
{
    size_t n = strlen(name);
    while (*endings) {
        size_t len = 0;
        while (endings[len] && endings[len] != ';') len++;
        if (len && len <= n) {
            size_t i = 0;
            while (i < len && fold(name[n - len + i]) == fold(endings[i])) i++;
            if (i == len) return 1;
        }
        endings += len;
        if (*endings) endings++;
    }
    return 0;
}

static int still_wanted(const Keep *k, uint64_t when, uint64_t now)
{
    uint64_t age = (now - when) / 864000000000ull;
    if (age <= (uint64_t)k->days) return 1;
    if (age <= (uint64_t)k->weeks * 7) return age % 7 == 0;
    if (age <= (uint64_t)k->months * 30) return age % 30 == 0;
    return age <= (uint64_t)k->years * 365 && age % 365 == 0;
}

static int visit(Catalog *c, const char *dir, const char *dest, const char *endings, int depth)
{
    char find[MAX_PATH], full[MAX_PATH], target[MAX_PATH];
    WIN32_FIND_DATAA fd;
    int changed = 0;
    if (depth > 12) return 0;
    wsprintfA(find, "%s\\*", dir);
    HANDLE h = FindFirstFileA(find, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        uint64_t when = (uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32 | fd.ftLastWriteTime.dwLowDateTime;
        if (fd.cFileName[0] == '.' || is_excluded(fd.cFileName, endings)) continue;
        wsprintfA(full, "%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { changed += visit(c, full, dest, endings, depth + 1); continue; }
        Item *it = lookup(c, full);
        if (it && it->when == when) continue;
        if (!it) it = append(c, full);
        wsprintfA(target, "%s\\%08x%08x", dest, it->key, (unsigned)(when >> 20));
        if (copy_payload(full, target, &it->sum, &it->size) == 0) { it->when = when; changed++; }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return changed;
}

static size_t expire(Catalog *c, const Keep *k, uint64_t now)
{
    size_t w = 0;
    for (size_t i = 0; i < c->count; i++)
        if (still_wanted(k, c->items[i].when, now)) c->items[w++] = c->items[i];
    size_t gone = c->count - w;
    c->count = w;
    reindex(c);
    return gone;
}

int main(int argc, char **argv)
{
    Catalog c = {0};
    Keep k;
    FILETIME now;
    if (argc != 6 || !read_keep(argv[5], &k)) { fputs("backidx INDEX FROM TO ENDINGS KEEP\n", stderr); return 1; }
    reindex(&c);
    if (catalog_load(&c, argv[1]) < 0) return 2;
    int n = visit(&c, argv[2], argv[3], argv[4], 0);
    GetSystemTimeAsFileTime(&now);
    size_t gone = expire(&c, &k, (uint64_t)now.dwHighDateTime << 32 | now.dwLowDateTime);
    printf("%d new, %u old\n", n, (unsigned)gone);
    return catalog_store(&c, argv[1]) ? 0 : 4;
}
