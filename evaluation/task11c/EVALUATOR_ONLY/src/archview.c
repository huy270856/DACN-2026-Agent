/* archview: list and unpack members of old archive formats. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

struct blob { uint8_t *p; uint32_t n; };
struct member { char name[101]; uint32_t size, mode, when; int type; uint32_t at; };
struct kind { uint16_t offset; uint8_t len; uint8_t magic[8]; int id; };
struct bits { const uint8_t *p, *end; uint32_t hold; int have; };

static const struct kind kinds[] = {
    { 0, 2, { 0x1f, 0x9d }, 1 }, { 0, 4, { 0x60, 0xea, 0, 0 }, 2 }, { 257, 5, { 'u', 's', 't', 'a', 'r' }, 3 },
    { 0, 4, { 'L', 'Z', 'S', 0x1a }, 4 }, { 0, 4, { 'B', 'W', 'X', 0x1a }, 5 }, { 0, 4, { 'H', 'U', 'F', 0x1a }, 6 },
    { 2, 3, { '-', 'l', 'h' }, 7 },
};

static int take_all(const char *path, struct blob *b)
{
    DWORD got = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    b->n = GetFileSize(h, 0);
    b->p = b->n < 0x10000000 ? (uint8_t *)malloc(b->n + 1) : 0;
    if (b->p && (!ReadFile(h, b->p, b->n, &got, 0) || got != b->n)) { free(b->p); b->p = 0; }
    CloseHandle(h);
    return b->p != 0;
}

static int put_member(const char *dir, const char *name, const uint8_t *p, uint32_t n)
{
    char path[400], *c;
    FILE *f;
    int ok;
    if (strlen(name) > 100) return 0;
    strcpy(path, dir);
    strcat(path, "\\");
    c = path + strlen(path);
    strcpy(c, name);
    for (; *c; c++) if (*c == '/' || *c == ':' || (c[0] == '.' && c[1] == '.')) *c = '_';
    if ((f = fopen(path, "wb")) == 0) return 0;
    ok = fwrite(p, 1, n, f) == n;
    ok &= fclose(f) == 0;
    return ok;
}

/* returns the id of the first table entry whose bytes are found at its offset */
static int kind_of(const struct blob *b)
{
    unsigned i, k;
    for (i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
        if (b->n < (uint32_t)kinds[i].offset + kinds[i].len) continue;
        for (k = 0; k < kinds[i].len && b->p[kinds[i].offset + k] == kinds[i].magic[k]; k++) ;
        if (k == kinds[i].len) return kinds[i].id;
    }
    return 0;
}

/* LZSS with a 4 KiB window: flag bit 1 = literal, 0 = 12-bit position and 4-bit length */
static uint32_t unfold(const uint8_t *in, uint32_t n, uint8_t *out, uint32_t cap)
{
    uint8_t win[4096];
    uint32_t i = 0, o = 0, w = 4078;
    unsigned flags = 0;
    memset(win, ' ', sizeof win);
    while (i < n && o < cap) {
        if (((flags >>= 1) & 0x100) == 0) {
            flags = in[i++] | 0xFF00;
            if (i >= n) break;
        }
        if (flags & 1) {
            win[w] = out[o++] = in[i++];
            w = (w + 1) & 4095;
        } else {
            unsigned pos, len;
            if (i + 1 >= n) break;
            pos = in[i] | (in[i + 1] & 0xF0) << 4;
            len = (in[i + 1] & 15) + 3;
            i += 2;
            while (len-- && o < cap) {
                win[w] = out[o++] = win[pos];
                w = (w + 1) & 4095;
                pos = (pos + 1) & 4095;
            }
        }
    }
    return o;
}

/* ranks in a move-to-front list -> original symbols, in place */
static void ranks_to_symbols(uint8_t *p, uint32_t n)
{
    uint8_t order[256];
    unsigned i;
    for (i = 0; i < 256; i++) order[i] = (uint8_t)i;
    while (n--) {
        unsigned r = *p;
        uint8_t s = order[r];
        for (; r; r--) order[r] = order[r - 1];
        order[0] = s;
        *p++ = s;
    }
}

/* last column of the sorted rotations plus the primary row -> original order */
static int unsort(const uint8_t *last, uint32_t n, uint32_t primary, uint8_t *out)
{
    uint32_t start[257] = {0}, i, *next = (uint32_t *)malloc((n + 1) * sizeof *next);
    if (!next || primary >= n) { free(next); return 0; }
    for (i = 0; i < n; i++) start[last[i] + 1]++;
    for (i = 1; i < 257; i++) start[i] += start[i - 1];
    for (i = 0; i < n; i++) next[start[last[i]]++] = i;
    for (i = 0; i < n; i++) {
        primary = next[primary];
        out[i] = last[primary];
    }
    free(next);
    return 1;
}

static unsigned need(struct bits *b, int n)
{
    unsigned v;
    while (b->have < n) {
        b->hold = b->hold << 8 | (b->p < b->end ? *b->p++ : 0);
        b->have += 8;
    }
    v = b->hold >> (b->have - n) & ((1u << n) - 1);
    b->have -= n;
    return v;
}

/* canonical prefix codes given by 256 four-bit lengths */
static uint32_t expand_codes(const uint8_t *in, uint32_t n, uint8_t *out, uint32_t cap)
{
    uint16_t count[16] = {0}, offs[16], sym[256];
    struct bits b = { in + 128, in + n, 0, 0 };
    uint32_t o = 0;
    int i;
    if (n < 128) return 0;
    for (i = 0; i < 256; i++) count[in[i >> 1] >> (i & 1 ? 0 : 4) & 15]++;
    count[0] = 0;
    for (offs[1] = 0, i = 1; i < 15; i++) offs[i + 1] = offs[i] + count[i];
    for (i = 0; i < 256; i++) {
        int len = in[i >> 1] >> (i & 1 ? 0 : 4) & 15;
        if (len) sym[offs[len]++] = (uint16_t)i;
    }
    while (o < cap && (b.p < b.end || b.have)) {
        int code = 0, first = 0, index = 0, len;
        for (len = 1; len < 16; len++) {
            code |= (int)need(&b, 1);
            if (code - count[len] < first) break;
            index += count[len];
            first = (first + count[len]) << 1;
            code <<= 1;
        }
        if (len == 16) break;
        out[o++] = (uint8_t)sym[index + (code - first)];
    }
    return o;
}

static uint32_t octal(const uint8_t *p, int n)
{
    uint32_t v = 0;
    while (n && (*p == ' ' || *p == '0')) p++, n--;
    while (n-- && *p >= '0' && *p <= '7') v = v << 3 | (uint32_t)(*p++ - '0');
    return v;
}

/* fixed-width text fields of a 512-byte block */
static int read_block(const uint8_t *h, struct member *m)
{
    int i;
    for (i = 0; i < 100 && h[i]; i++) m->name[i] = (char)h[i];
    m->name[i] = 0;
    m->mode = octal(h + 100, 8);
    m->size = octal(h + 124, 12);
    m->when = octal(h + 136, 12);
    m->type = h[156] == 0 ? '0' : h[156];
    return i > 0;
}

/* byte sum with the stored field taken as blanks, compared with the stored value */
static int block_ok(const uint8_t *h)
{
    uint32_t total = 0;
    int i;
    for (i = 0; i < 512; i++) total += (i >= 148 && i < 156) ? ' ' : h[i];
    return total == octal(h + 148, 8);
}

/* 16-bit right-rotating sum */
static uint16_t turning_sum(const uint8_t *p, uint32_t n)
{
    uint16_t s = 0;
    uint32_t i;
    for (i = 0; i < n; i++) s = (uint16_t)((s >> 1 | s << 15) + p[i]);
    return s;
}

static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

static int single(const struct blob *b, int kind, const char *dir)
{
    uint32_t want = le32(b->p + 4), got = 0;
    uint8_t *out = (uint8_t *)calloc(1, want + 1), *mid;
    if (!out || b->n < 16) return 1;
    if (kind == 4) got = unfold(b->p + 16, b->n - 16, out, want);
    else if (kind == 6) got = expand_codes(b->p + 16, b->n - 16, out, want);
    else if (want <= b->n - 16) {
        mid = b->p + 16;
        ranks_to_symbols(mid, want);
        got = unsort(mid, want, le32(b->p + 8), out) ? want : 0;
    }
    printf("%u %u %04x\n", want, got, turning_sum(out, got));
    if (got != want || turning_sum(out, got) != (uint16_t)le32(b->p + 12)) { free(out); return 1; }
    got = (uint32_t)put_member(dir, "member.bin", out, want);
    free(out);
    return got ? 0 : 1;
}

static int many(const struct blob *b, const char *dir, const char *only)
{
    uint32_t at = 0;
    int n = 0;
    struct member m;
    while (at + 512 <= b->n && b->p[at]) {
        if (!block_ok(b->p + at) || !read_block(b->p + at, &m)) return -1;
        m.at = at + 512;
        if (m.size > b->n - m.at) return -1;
        printf("%c %06o %10u %s\n", m.type, m.mode, m.size, m.name);
        if (dir && m.type == '0' && (!only || !strcmp(only, m.name))) n += put_member(dir, m.name, b->p + m.at, m.size);
        at = m.at + ((m.size + 511) & ~511u);
    }
    return n;
}

int main(int argc, char **argv)
{
    struct blob b;
    int k, rc = 1;
    if (argc < 3 || !take_all(argv[1], &b)) return 2;
    k = kind_of(&b);
    if (k == 3) rc = many(&b, argv[2], argc > 3 ? argv[3] : 0) < 0;
    else if (k >= 4 && k <= 6) rc = single(&b, k, argv[2]);
    else printf("kind %d\n", k);
    free(b.p);
    return rc;
}
