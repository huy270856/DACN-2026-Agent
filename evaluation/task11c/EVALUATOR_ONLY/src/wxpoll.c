/* wxpoll: poll position and weather beacons from a web relay and keep a small history. */
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct fix { double lat, lon; int speed; char call[16]; };
struct zone { const char *prefix; int region; };
struct span { int from, to; };

static const struct zone zones[] = {
    { "3", 1 }, { "33", 2 }, { "336", 3 }, { "44", 4 }, { "447", 5 }, { "49", 6 }, { "84", 7 }, { "849", 8 }, { "1", 9 },
};
static const short steps[16] = { 7, 9, 12, 16, 21, 28, 37, 49, 64, 84, 110, 145, 190, 250, 328, 431 };

static char *get_text(const char *url, DWORD *len)
{
    char *p = NULL;
    DWORD got, cap = 0;
    HINTERNET net = InternetOpenA("wxpoll", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), u;
    *len = 0;
    if (!net) return NULL;
    u = InternetOpenUrlA(net, url, NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_UI, 0);
    while (u) {
        if (cap - *len < 4097) p = (char *)realloc(p, cap += 16384);
        if (!InternetReadFile(u, p + *len, 4096, &got) || !got) break;
        *len += got;
    }
    if (p) p[*len] = 0;
    if (u) InternetCloseHandle(u);
    InternetCloseHandle(net);
    return p;
}

/* exclusive-or of everything between '$' and '*', compared with the two digits that follow */
static int sentence_ok(const char *s)
{
    unsigned char x = 0;
    int want = 0, i;
    if (*s++ != '$') return 0;
    while (*s && *s != '*') x ^= (unsigned char)*s++;
    if (!*s) return 0;
    for (i = 1; i < 3; i++) want = want * 16 + (s[i] <= '9' ? s[i] - '0' : (s[i] & 0xDF) - 'A' + 10);
    return x == want;
}

/* comma separated field number n as ddmm.mmmm plus hemisphere letter -> signed degrees */
static int degrees_field(const char *s, int n, double *out)
{
    long whole = 0, frac = 0, scale = 1;
    while (n && *s) if (*s++ == ',') n--;
    if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9') whole = whole * 10 + (*s++ - '0');
    if (*s == '.') for (s++; *s >= '0' && *s <= '9'; s++) if (scale < 1000000) { frac = frac * 10 + (*s - '0'); scale *= 10; }
    if (*s++ != ',') return 0;
    *out = (double)(whole / 100) + ((double)(whole % 100) + (double)frac / (double)scale) / 60.0;
    if (*s == 'S' || *s == 'W') *out = -*out;
    return *s == 'N' || *s == 'S' || *s == 'E' || *s == 'W';
}

/* "0830-1745" -> minutes */
static int read_span(const char *s, struct span *w)
{
    int v[2], i, k;
    for (i = 0; i < 2; i++) {
        for (k = 0; k < 4; k++) if (s[k] < '0' || s[k] > '9') return 0;
        v[i] = ((s[0] - '0') * 10 + s[1] - '0') * 60 + (s[2] - '0') * 10 + s[3] - '0';
        if (v[i] > 1440 || s[4] != (i ? 0 : '-')) return 0;
        s += 5;
    }
    w->from = v[0];
    w->to = v[1];
    return 1;
}

/* longest listed prefix of the number wins */
static int region_of(const char *number)
{
    size_t i, k, best = 0;
    int region = 0;
    for (i = 0; i < sizeof zones / sizeof *zones; i++) {
        const char *p = zones[i].prefix;
        for (k = 0; p[k] && p[k] == number[k]; k++) ;
        if (!p[k] && k > best) { best = k; region = zones[i].region; }
    }
    return region;
}

/* four-bit adaptive differences -> 16-bit samples */
static int widen(const unsigned char *in, int n, short *out)
{
    int value = 0, index = 0, i;
    for (i = 0; i < n * 2; i++) {
        int code = in[i >> 1] >> ((i & 1) * 4) & 15, step = steps[index], d = step >> 3;
        if (code & 1) d += step >> 2;
        if (code & 2) d += step >> 1;
        if (code & 4) d += step;
        value += code & 8 ? -d : d;
        if (value > 32767) value = 32767;
        if (value < -32768) value = -32768;
        out[i] = (short)value;
        index += (code & 7) < 4 ? -1 : 2 * ((code & 7) - 3);
        if (index < 0) index = 0;
        if (index > 15) index = 15;
    }
    return n * 2;
}

static int add_history(const char *path, const struct fix *f, int count)
{
    int i, ok;
    FILE *h = fopen(path, "ab");
    if (!h) return 0;
    ok = fwrite(&count, sizeof count, 1, h) == 1;
    for (i = 0; ok && i < count; i++) ok = fwrite(&f[i], sizeof *f, 1, h) == 1;
    fclose(h);
    return ok;
}

static int last_history(const char *path, struct fix *f)
{
    LARGE_INTEGER back;
    DWORD got = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    back.QuadPart = -(LONGLONG)sizeof *f;
    if (SetFilePointerEx(h, back, NULL, FILE_END)) ReadFile(h, f, sizeof *f, &got, NULL);
    CloseHandle(h);
    return got == sizeof *f;
}

static double apart(const struct fix *a, const struct fix *b)
{
    double x = a->lat - b->lat, y = a->lon - b->lon;
    return x * x + y * y;
}

static int each_sentence(char *text, struct fix *out, int cap)
{
    int n = 0;
    char *p = text, *e;
    while (*p && n < cap) {
        for (e = p; *e && *e != '\n' && *e != '\r'; e++) ;
        if (*e) *e++ = 0;
        if (sentence_ok(p) && degrees_field(p, 2, &out[n].lat) && degrees_field(p, 4, &out[n].lon)) {
            lstrcpynA(out[n].call, p + 1, 6);
            n++;
        }
        while (*e == '\n' || *e == '\r') e++;
        p = e;
    }
    return n;
}

static void level(const char *text, DWORD len)
{
    short wave[512];
    long total = 0;
    int i, n = widen((const unsigned char *)text, len < 256 ? (int)len : 256, wave);
    for (i = 0; i < n; i++) total += wave[i] < 0 ? -wave[i] : wave[i];
    printf("%ld\n", n ? total / n : 0);
}

int main(int argc, char **argv)
{
    struct fix f[64], old;
    struct span w;
    SYSTEMTIME t;
    DWORD len;
    char *text;
    int n;
    if (argc < 5 || !read_span(argv[3], &w)) { puts("wxpoll ADDRESS HISTORY HHMM-HHMM NUMBER"); return 2; }
    GetLocalTime(&t);
    if (t.wHour * 60 + t.wMinute < w.from || t.wHour * 60 + t.wMinute > w.to) return 0;
    text = get_text(argv[1], &len);
    if (!text) return 1;
    if (text[0] == 'W') level(text + 1, len - 1);
    memset(f, 0, sizeof f);
    n = each_sentence(text, f, 64);
    if (n && last_history(argv[2], &old)) printf("%f\n", apart(&f[0], &old));
    if (n) add_history(argv[2], f, n);
    printf("%d %d\n", n, region_of(argv[4]));
    free(text);
    return 0;
}
