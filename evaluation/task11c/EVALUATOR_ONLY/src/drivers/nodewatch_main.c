/* nodewatch: agentless status node: serves its state over TCP and UDP, runs a tool, rotates a file (uses libuv). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uv.h"

struct state { uv_loop_t *loop; char line[1024]; int len, exits; const char *from, *to, *tool; };
static struct state st;
static uv_tcp_t server;
static uv_udp_t beacon;
static uv_timer_t timer;
static uv_process_t child;
static uv_getaddrinfo_t resolve;

static void gone(uv_handle_t *h) { free(h); }
static void sent(uv_write_t *w, int status) { (void)status; uv_close((uv_handle_t *)w->handle, gone); free(w); }

static void describe(void)
{
    uv_utsname_t u;
    uv_cpu_info_t *cpu;
    int n = 0;
    if (uv_os_uname(&u)) return;
    if (uv_cpu_info(&cpu, &n)) n = 0;
    st.len = snprintf(st.line, sizeof st.line, "%s %s %s %d %s\r\n", u.sysname, u.release, u.machine, n, n ? cpu[0].model : "-");
    if (n) uv_free_cpu_info(cpu, n);
}

static void on_client(uv_stream_t *s, int status)
{
    uv_tcp_t *c = malloc(sizeof *c);
    uv_buf_t b = uv_buf_init(st.line, (unsigned)st.len);
    if (status < 0) { free(c); return; }
    uv_tcp_init(st.loop, c);
    if (uv_accept(s, (uv_stream_t *)c)) { uv_close((uv_handle_t *)c, gone); return; }
    int n = uv_try_write((uv_stream_t *)c, &b, 1);
    if (n == st.len) { uv_close((uv_handle_t *)c, gone); return; }
    b = uv_buf_init(st.line + (n > 0 ? n : 0), (unsigned)(st.len - (n > 0 ? n : 0)));
    uv_write_t *w = malloc(sizeof *w);
    uv_write(w, (uv_stream_t *)c, &b, 1, sent);
}

static void on_exit(uv_process_t *p, int64_t code, int sig) { st.exits += code == 0 && !sig; uv_close((uv_handle_t *)p, NULL); }

static void run_tool(void)
{
    char *args[] = { (char *)st.tool, NULL };
    uv_process_options_t o;
    memset(&o, 0, sizeof o);
    o.file = st.tool;
    o.args = args;
    o.exit_cb = on_exit;
    o.flags = UV_PROCESS_WINDOWS_HIDE;
    if (!uv_is_active((uv_handle_t *)&child)) uv_spawn(st.loop, &child, &o);
}

static void copy_file(void)
{
    uv_fs_t rq;
    char block[4096];
    int64_t at = 0;
    int in = uv_fs_open(st.loop, &rq, st.from, UV_FS_O_RDONLY, 0, NULL);
    uv_fs_req_cleanup(&rq);
    int out = uv_fs_open(st.loop, &rq, st.to, UV_FS_O_CREAT | UV_FS_O_WRONLY | UV_FS_O_TRUNC, 0644, NULL);
    uv_fs_req_cleanup(&rq);
    while (in >= 0 && out >= 0) {
        uv_buf_t b = uv_buf_init(block, sizeof block);
        int n = uv_fs_read(st.loop, &rq, in, &b, 1, at, NULL);
        uv_fs_req_cleanup(&rq);
        if (n <= 0) break;
        b.len = (unsigned)n;
        uv_fs_write(st.loop, &rq, out, &b, 1, at, NULL);
        uv_fs_req_cleanup(&rq);
        at += n;
    }
    if (in >= 0) { uv_fs_close(st.loop, &rq, in, NULL); uv_fs_req_cleanup(&rq); }
    if (out >= 0) { uv_fs_close(st.loop, &rq, out, NULL); uv_fs_req_cleanup(&rq); }
}

static void tick(uv_timer_t *t)
{
    (void)t;
    struct sockaddr_in to;
    uv_buf_t b = uv_buf_init(st.line, (unsigned)st.len);
    describe();
    copy_file();
    run_tool();
    uv_ip4_addr("255.255.255.255", 7007, &to);
    uv_udp_try_send(&beacon, &b, 1, (const struct sockaddr *)&to);
}

static void resolved(uv_getaddrinfo_t *r, int status, struct addrinfo *ai)
{
    char ip[64];
    (void)r;
    if (!status && ai->ai_family == AF_INET && !uv_ip4_name((struct sockaddr_in *)ai->ai_addr, ip, sizeof ip)) puts(ip);
    uv_freeaddrinfo(ai);
}

int main(int argc, char **argv)
{
    struct sockaddr_in any;
    if (argc < 5) return 2;
    st.loop = uv_default_loop();
    st.from = argv[1]; st.to = argv[2]; st.tool = argv[3];
    describe();
    uv_ip4_addr("0.0.0.0", 7008, &any);
    uv_tcp_init(st.loop, &server);
    uv_tcp_bind(&server, (const struct sockaddr *)&any, 0);
    if (uv_listen((uv_stream_t *)&server, 16, on_client)) return 1;
    uv_udp_init(st.loop, &beacon);
    uv_ip4_addr("0.0.0.0", 0, &any);
    uv_udp_bind(&beacon, (const struct sockaddr *)&any, 0);
    uv_udp_set_broadcast(&beacon, 1);
    uv_getaddrinfo(st.loop, &resolve, resolved, argv[4], NULL, NULL);
    uv_timer_init(st.loop, &timer);
    uv_timer_start(&timer, tick, 1000, 60000);
    return uv_run(st.loop, UV_RUN_DEFAULT);
}
