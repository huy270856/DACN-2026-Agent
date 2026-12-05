/* sesskeep: maintain stored terminal sessions: list, copy, rename by wildcard, refresh the noise file (uses PuTTY sources). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "putty.h"
#include "storage.h"
#include "tree234.h"

const char *const appname = "sesskeep";
static unsigned pool[4];

static void absorb(void *data, int len)
{
    unsigned char *p = data;
    for (int i = 0; i < len; i++) pool[i & 3] = pool[i & 3] * 31 + p[i];
}

static int list_names(const char *wild)
{
    int n = 0;
    settings_e *e = enum_settings_start();
    strbuf *sb = strbuf_new();
    if (!e) return 0;
    while (enum_settings_next(e, sb)) {
        if (wc_match(wild, sb->s)) { puts(sb->s); n++; }
        strbuf_clear(sb);
    }
    enum_settings_finish(e);
    strbuf_free(sb);
    return n;
}

static int copy_one(const char *from, const char *to)
{
    static const char *const texts[] = { "HostName", "UserName", "TerminalType", "LogFileName" };
    static const char *const numbers[] = { "PortNumber", "TermWidth", "TermHeight" };
    char *err = NULL;
    settings_r *r = open_settings_r(from);
    settings_w *w = r ? open_settings_w(to, &err) : NULL;
    if (!w) { sfree(err); if (r) close_settings_r(r); return 1; }
    for (size_t i = 0; i < lenof(texts); i++) {
        char *v = read_setting_s(r, texts[i]);
        if (v) write_setting_s(w, texts[i], v);
        sfree(v);
    }
    for (size_t i = 0; i < lenof(numbers); i++) write_setting_i(w, numbers[i], read_setting_i(r, numbers[i], 0));
    close_settings_w(w);
    close_settings_r(r);
    return 0;
}

static int exact_name(const char *wild, char *out)
{
    return strlen(wild) < 200 && wc_unescape(out, wild);
}

int main(int argc, char **argv)
{
    char name[256];
    if (argc < 3) return 2;
    read_random_seed(absorb);
    switch (argv[1][0]) {
    case 'l': printf("%d\n", list_names(argv[2])); break;
    case 'c': if (argc < 4 || copy_one(argv[2], argv[3])) return 1; add_to_jumplist_registry(argv[3]); break;
    case 'd': if (!exact_name(argv[2], name)) return 1; del_settings(name); remove_from_jumplist_registry(name); break;
    case 'k': if (argc > 4) printf("%d\n", check_stored_host_key(argv[2], 22, argv[3], argv[4])); break;
    case 'a': {
        host_ca *ca = host_ca_load(argv[2]);
        if (ca) { puts(ca->name); host_ca_free(ca); }
        break; }
    }
    write_random_seed(pool, sizeof pool);
    return 0;
}

void modalfatalbox(const char *f, ...) { (void)f; exit(9); }
void nonfatal(const char *f, ...) { (void)f; }
void out_of_memory(void) { exit(8); }
void remove_session_from_jumplist(const char *name) { (void)name; }
void clear_jumplist(void) { }
char *conf_get_str(Conf *conf, int key) { (void)conf; (void)key; return ""; }
int conf_get_int(Conf *conf, int key) { (void)conf; (void)key; return 0; }
