/* relay: line relay between TCP clients, set up from an INI file (uses dyad and inih). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dyad.h"
#include "ini.h"

struct setup { char host[64], up_host[64]; int port, up_port, limit, seen; };
struct room { dyad_Stream *peer[32]; int n; struct setup set; unsigned long lines; };
static struct room room;

static int on_item(void *user, const char *section, const char *name, const char *value)
{
    struct setup *s = (struct setup *)user;
    s->seen++;
    if (!strcmp(section, "in") && !strcmp(name, "host")) strncpy(s->host, value, 63);
    else if (!strcmp(section, "in") && !strcmp(name, "port")) s->port = atoi(value);
    else if (!strcmp(section, "out") && !strcmp(name, "host")) strncpy(s->up_host, value, 63);
    else if (!strcmp(section, "out") && !strcmp(name, "port")) s->up_port = atoi(value);
    else if (!strcmp(name, "limit")) s->limit = atoi(value);
    return 1;
}

static void drop(dyad_Event *e)
{
    for (int i = 0; i < room.n; i++) if (room.peer[i] == e->stream) { room.peer[i] = room.peer[--room.n]; break; }
}

static void on_line(dyad_Event *e)
{
    room.lines++;
    for (int i = 0; i < room.n; i++) if (room.peer[i] != e->stream) dyad_writef(room.peer[i], "%s\r\n", e->data);
}

static void join(dyad_Stream *s)
{
    if (room.n >= 32 || room.n >= room.set.limit) { dyad_end(s); return; }
    room.peer[room.n++] = s;
    dyad_addListener(s, DYAD_EVENT_LINE, on_line, NULL);
    dyad_addListener(s, DYAD_EVENT_CLOSE, drop, NULL);
    dyad_setTimeout(s, 600);
}

static void on_accept(dyad_Event *e) { join(e->remote); }

int main(int argc, char **argv)
{
    memset(&room, 0, sizeof room);
    room.set.limit = 16;
    if (argc < 2 || ini_parse(argv[1], on_item, &room.set) || !room.set.seen) return 1;
    dyad_init();
    dyad_Stream *s = dyad_newStream();
    dyad_addListener(s, DYAD_EVENT_ACCEPT, on_accept, NULL);
    if (dyad_listenEx(s, room.set.host, room.set.port, 8)) return 2;
    if (room.set.up_host[0]) { dyad_Stream *u = dyad_newStream(); join(u); dyad_connect(u, room.set.up_host, room.set.up_port); }
    while (dyad_getStreamCount() > 0) dyad_update();
    dyad_shutdown();
    printf("%lu\n", room.lines);
    return 0;
}
