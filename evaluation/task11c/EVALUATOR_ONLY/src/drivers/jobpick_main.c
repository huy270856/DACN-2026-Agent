/* jobpick: run the tools named in a JSON list and keep output lines that fit an expression
   (uses jsmn, tiny-regex-c and subprocess.h). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "jsmn.h"
#include "re.h"
#include "subprocess.h"

static char *list_text(const char *path, int *n)
{
    char *p = NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    *n = (int)ftell(f);
    fseek(f, 0, SEEK_SET);
    p = (char *)malloc(*n + 1);
    if (p) { *n = (int)fread(p, 1, *n, f); p[*n] = 0; }
    fclose(f);
    return p;
}

static int run_one(const char *const args[], const char *expr)
{
    struct subprocess_s sub;
    char buf[1025], line[1024];
    int code = -1, kept = 0, at, n = 0;
    unsigned got;
    if (subprocess_create(args, subprocess_option_inherit_environment | subprocess_option_enable_async | subprocess_option_no_window, &sub)) return -1;
    while ((got = subprocess_read_stdout(&sub, buf, 1024)) != 0)
        for (unsigned i = 0; i < got; i++) {
            if (buf[i] != '\n') { if (n < 1023) line[n++] = buf[i]; continue; }
            line[n] = 0; n = 0;
            if (re_match(expr, line, &at) >= 0) { puts(line); kept++; }
        }
    subprocess_join(&sub, &code);
    subprocess_destroy(&sub);
    return code ? -code : kept;
}

static int each_job(char *text, const jsmntok_t *t, int n, const char *expr)
{
    const char *args[16];
    int total = 0;
    for (int i = 0; i < n; i++) {
        if (t[i].type != JSMN_ARRAY || t[i].size < 1 || t[i].size > 15 || t[i + 1].type != JSMN_STRING) continue;
        for (int k = 0; k < t[i].size; k++) { text[t[i + 1 + k].end] = 0; args[k] = text + t[i + 1 + k].start; }
        args[t[i].size] = NULL;
        total += run_one(args, expr) >= 0;
    }
    return total;
}

int main(int argc, char **argv)
{
    static jsmntok_t tok[1024];
    jsmn_parser p;
    int n;
    if (argc < 3) return 2;
    char *text = list_text(argv[1], &n);
    if (!text) return 1;
    jsmn_init(&p);
    n = jsmn_parse(&p, text, (size_t)n, tok, 1024);
    n = n > 0 ? each_job(text, tok, n, argv[2]) : 0;
    free(text);
    return n == 0;
}
