/* webshare: small document server with an upload address (uses CivetWeb). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "civetweb.h"


struct site { char inbox[260]; long uploads; long long bytes; int keep; };

static int on_upload(struct mg_connection *c, void *arg)
{
    struct site *s = (struct site *)arg;
    const struct mg_request_info *ri = mg_get_request_info(c);
    char name[128], path[400];
    if (!ri->query_string || mg_get_var(ri->query_string, strlen(ri->query_string), "n", name, sizeof name) < 1 || strpbrk(name, "\\/:")) {
        mg_send_http_error(c, 400, "%s", "bad name");
        return 400;
    }
    snprintf(path, sizeof path, "%s/%s", s->inbox, name);
    long long n = mg_store_body(c, path);
    s->uploads++;
    s->bytes += n > 0 ? n : 0;
    mg_send_http_ok(c, "text/plain", 3);
    mg_write(c, "ok\n", 3);
    return 200;
}

static int on_status(struct mg_connection *c, void *arg)
{
    struct site *s = (struct site *)arg;
    const char *agent = mg_get_header(c, "User-Agent");
    char body[256];
    int n = sprintf(body, "%ld %lld %s\n", s->uploads, s->bytes, agent ? agent : "-");
    mg_send_http_ok(c, "text/plain", n);
    mg_write(c, body, (size_t)n);
    return 200;
}

static int mirror(const char *host, int port, const char *path)
{
    char err[128], buf[2048];
    int n, total = 0;
    struct mg_connection *c = mg_download(host, port, 0, err, sizeof err, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, host);
    if (!c) return -1;
    while ((n = mg_read(c, buf, sizeof buf)) > 0) total += n;
    mg_close_connection(c);
    return total;
}

int main(int argc, char **argv)
{
    static struct site s;
    const char *opt[] = { "document_root", argc > 1 ? argv[1] : ".", "listening_ports", argc > 2 ? argv[2] : "8080", "cgi_pattern", "**.cmd$", NULL };
    struct mg_callbacks cb;
    if (argc < 4) return 2;
    strncpy(s.inbox, argv[3], sizeof s.inbox - 1);
    memset(&cb, 0, sizeof cb);
    mg_init_library(0);
    struct mg_context *ctx = mg_start(&cb, &s, opt);
    if (!ctx) return 1;
    mg_set_request_handler(ctx, "/up", on_upload, &s);
    mg_set_request_handler(ctx, "/status", on_status, &s);
    if (argc > 5) printf("%d\n", mirror(argv[4], atoi(argv[5]), "/"));
    while (GetFileAttributesA("stop") == INVALID_FILE_ATTRIBUTES) Sleep(1000);
    mg_stop(ctx);
    mg_exit_library();
    return 0;
}
