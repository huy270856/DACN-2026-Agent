/* notekeep: personal notes with light scrambling, a recent list and incremental find. */
#include <windows.h>
#include <shellapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RECENT "Software\\DacnLab\\NoteKeep"
typedef struct { uint8_t mods; uint8_t key; } KeyChord;
typedef struct { char *text; size_t len; uint8_t seal; } Note;

static const uint8_t swap_tab[16] = { 11, 4, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1 };

/* Pearson style byte digest over a 16-entry nibble table */
static uint8_t seal_of(const char *p, size_t n)
{
    uint8_t h = (uint8_t)n;
    while (n--) {
        uint8_t x = h ^ (uint8_t)*p++;
        h = (uint8_t)(swap_tab[x & 15] << 4 | swap_tab[(x >> 4) ^ (x & 3)]);
    }
    return h;
}

/* keystream from a 16-bit LFSR seeded by the pass phrase; the same call scrambles and unscrambles */
static void unscramble(uint8_t *p, size_t n, const char *phrase)
{
    unsigned s = 0xACE1;
    while (*phrase) s = ((s << 3) + (uint8_t)*phrase++) & 0xFFFF;
    if (!s) s = 1;
    for (size_t i = 0; i < n; i++) {
        for (int k = 0; k < 8; k++) s = s >> 1 ^ (0xB400u & (0u - (s & 1)));
        p[i] ^= (uint8_t)s;
    }
}

/* five printable characters -> four bytes, 'z' is four zero bytes */
static size_t five_to_four(const char *in, uint8_t *out)
{
    uint32_t v = 0;
    int k = 0, i;
    size_t o = 0;
    for (; *in && *in != '~'; in++) {
        if (*in == 'z' && !k) { for (i = 0; i < 4; i++) out[o++] = 0; continue; }
        if (*in < '!' || *in > 'u') continue;
        v = v * 85 + (uint32_t)(*in - '!');
        if (++k == 5) { for (i = 24; i >= 0; i -= 8) out[o++] = (uint8_t)(v >> i); v = 0; k = 0; }
    }
    if (k > 1) {
        for (i = k; i < 5; i++) v = v * 85 + 84;
        for (i = 0; i < k - 1; i++) out[o++] = (uint8_t)(v >> (24 - 8 * i));
    }
    return o;
}

/* "c+s+F5", "a+x": modifiers then a key */
static int read_chord(const char *s, KeyChord *c)
{
    c->mods = c->key = 0;
    while (s[0] && s[1] == '+') {
        switch (s[0] | 32) {
        case 'c': c->mods |= 2; break;
        case 's': c->mods |= 4; break;
        case 'a': c->mods |= 1; break;
        default: return 0;
        }
        s += 2;
    }
    if ((s[0] | 32) == 'f' && s[1] >= '1' && s[1] <= '9') {
        int n = s[1] - '0';
        if (s[2] >= '0' && s[2] <= '9') n = n * 10 + s[2] - '0';
        if (n > 24) return 0;
        c->key = (uint8_t)(0x6F + n);
    } else if (s[0] && !s[1]) c->key = (uint8_t)(s[0] & 0xDF);
    return c->key != 0;
}

/* bit-parallel shift-and search, up to 64 characters, case blind */
static long seek_word(const char *text, size_t n, const char *word)
{
    uint64_t at[256] = {0}, state = 0, last;
    size_t m = 0;
    for (; word[m] && m < 64; m++) {
        uint8_t c = (uint8_t)word[m];
        at[c] |= 1ull << m;
        if ((c | 32) >= 'a' && (c | 32) <= 'z') at[c ^ 32] |= 1ull << m;
    }
    if (!m) return -1;
    last = 1ull << (m - 1);
    for (size_t i = 0; i < n; i++) {
        state = (state << 1 | 1) & at[(uint8_t)text[i]];
        if (state & last) return (long)(i + 1 - m);
    }
    return -1;
}

static int take_note(const char *path, Note *n, const char *phrase)
{
    long size;
    uint8_t head[2];
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    size = ftell(f) - 2;
    rewind(f);
    n->text = size >= 0 ? calloc(1, (size_t)size + 1) : NULL;
    n->len = n->text && fread(head, 1, 2, f) == 2 ? fread(n->text, 1, (size_t)size, f) : 0;
    fclose(f);
    if (!n->text || head[0] != 'N') return 0;
    unscramble((uint8_t *)n->text, n->len, phrase);
    n->seal = head[1];
    return seal_of(n->text, n->len) == n->seal;
}

static int put_note(const char *path, const Note *n, const char *phrase)
{
    DWORD put = 0;
    uint8_t *copy = malloc(n->len + 2);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(copy); return 0; }
    copy[0] = 'N';
    copy[1] = seal_of(n->text, n->len);
    memcpy(copy + 2, n->text, n->len);
    unscramble(copy + 2, n->len, phrase);
    WriteFile(h, copy, (DWORD)n->len + 2, &put, NULL);
    CloseHandle(h);
    free(copy);
    return put == n->len + 2;
}

static void note_recent(const char *path)
{
    HKEY k;
    char slot[8];
    DWORD next = 0, n = sizeof next;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, RECENT, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &k, NULL)) return;
    RegQueryValueExA(k, "next", NULL, NULL, (BYTE *)&next, &n);
    wsprintfA(slot, "r%u", next % 8);
    RegSetValueExA(k, slot, 0, REG_SZ, (const BYTE *)path, lstrlenA(path) + 1);
    next++;
    RegSetValueExA(k, "next", 0, REG_DWORD, (const BYTE *)&next, sizeof next);
    RegCloseKey(k);
}

static int show_recent(void)
{
    char slot[8], path[MAX_PATH];
    int shown = 0;
    for (int i = 0; i < 8; i++) {
        DWORD n = sizeof path;
        wsprintfA(slot, "r%d", i);
        if (RegGetValueA(HKEY_CURRENT_USER, RECENT, slot, RRF_RT_REG_SZ, NULL, path, &n) == ERROR_SUCCESS) { puts(path); shown++; }
    }
    return shown;
}

static int hand_over(const char *path)
{
    SHELLEXECUTEINFOA x = { sizeof x };
    x.fMask = SEE_MASK_NOCLOSEPROCESS;
    x.lpVerb = "open";
    x.lpFile = path;
    x.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExA(&x)) return 0;
    if (x.hProcess) { WaitForInputIdle(x.hProcess, 3000); CloseHandle(x.hProcess); }
    return 1;
}

static void insert_at(Note *n, size_t at, const char *s, size_t len)
{
    n->text = realloc(n->text, n->len + len + 1);
    if (at > n->len) at = n->len;
    memmove(n->text + at + len, n->text + at, n->len - at + 1);
    memcpy(n->text + at, s, len);
    n->len += len;
}

static int count_words(const Note *n)
{
    int in = 0, words = 0;
    for (size_t i = 0; i < n->len; i++) {
        int sp = (uint8_t)n->text[i] <= ' ';
        if (!sp && !in) words++;
        in = !sp;
    }
    return words;
}

static int act(const KeyChord *c, Note *n, const char *arg)
{
    uint8_t tmp[4096];
    if (c->mods == 2 && c->key == 'F') { printf("%ld\n", seek_word(n->text, n->len, arg)); return 0; }
    if (c->mods == 2 && c->key == 'W') { printf("%d\n", count_words(n)); return 0; }
    if (c->mods == 2 && c->key == 'V' && strlen(arg) < 4000) { insert_at(n, n->len, (char *)tmp, five_to_four(arg, tmp)); return 1; }
    if (c->key == 0x74) { insert_at(n, n->len, arg, strlen(arg)); return 1; }
    return 0;
}

int main(int argc, char **argv)
{
    Note n = {0};
    KeyChord c;
    if (argc < 5) { show_recent(); return 2; }
    if (!take_note(argv[1], &n, argv[2])) { free(n.text); n.text = calloc(1, 1); n.len = 0; }
    if (!read_chord(argv[3], &c)) return 1;
    if (act(&c, &n, argv[4]) && put_note(argv[1], &n, argv[2])) note_recent(argv[1]);
    if (c.mods == 1) hand_over(argv[1]);
    free(n.text);
    return 0;
}
