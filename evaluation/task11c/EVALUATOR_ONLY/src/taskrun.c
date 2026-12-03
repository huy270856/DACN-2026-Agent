/* taskrun: small dependency-driven step runner. */
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define MAX_STEPS 128
#define MAX_DEPS 12

typedef struct step {
    char name[48];
    char deps[MAX_DEPS][48];
    int ndeps;
    char *cmd;
    int state;              /* 0 new, 1 visiting, 2 done, 3 failed */
    unsigned print;
} step_t;

static step_t steps[MAX_STEPS];
static int nsteps;
static unsigned char job_mask[32];

static step_t *step_by_name(const char *name, size_t n)
{
    for (int i = 0; i < nsteps; i++)
        if (strlen(steps[i].name) == n && !memcmp(steps[i].name, name, n)) return &steps[i];
    return NULL;
}

static char *whole_text(const char *path, int *len)
{
    struct _stat64 st;
    char *buf = NULL;
    int fd = _open(path, _O_RDONLY | _O_BINARY), n, at = 0;
    if (fd < 0) return NULL;
    if (_fstat64(fd, &st) == 0 && st.st_size < (1 << 22) && (buf = malloc((size_t)st.st_size + 1)) != NULL) {
        while (at < st.st_size && (n = _read(fd, buf + at, (unsigned)(st.st_size - at))) > 0) at += n;
        buf[at] = 0;
        *len = at;
    }
    _close(fd);
    return buf;
}

/* "name: dep dep dep" -> step fields. Returns the number of names seen after the colon or -1. */
static int read_rule(const char *s, const char *end, step_t *st)
{
    int n = 0;
    while (s < end && *s != ':' && *s != ' ') {
        if (n == 47) return -1;
        st->name[n++] = *s++;
    }
    st->name[n] = 0;
    while (s < end && *s == ' ') s++;
    if (!n || s == end || *s++ != ':') return -1;
    st->ndeps = 0;
    for (;;) {
        while (s < end && (*s == ' ' || *s == '\t' || *s == '\r')) s++;
        if (s >= end || *s == '#') break;
        if (st->ndeps == MAX_DEPS) return -1;
        n = 0;
        while (s < end && *s != ' ' && *s != '\t' && *s != '\r') {
            if (n < 47) st->deps[st->ndeps][n++] = *s;
            s++;
        }
        st->deps[st->ndeps++][n] = 0;
    }
    return st->ndeps;
}

/* "1-4,7,9-12" -> bit set of 256 positions */
static int read_ranges(const char *s, unsigned char set[32])
{
    int count = 0;
    while (*s) {
        int lo = 0, hi, i;
        if (*s < '0' || *s > '9') return -1;
        while (*s >= '0' && *s <= '9') lo = lo * 10 + (*s++ - '0');
        hi = lo;
        if (*s == '-') {
            for (hi = 0, s++; *s >= '0' && *s <= '9'; s++) hi = hi * 10 + (*s - '0');
        }
        if (hi < lo || hi > 255) return -1;
        for (i = lo; i <= hi; i++) {
            if (!(set[i >> 3] >> (i & 7) & 1)) count++;
            set[i >> 3] |= (unsigned char)(1 << (i & 7));
        }
        if (*s == ',') s++;
        else if (*s) return -1;
    }
    return count;
}

/* one-at-a-time mix over name and command text */
static unsigned step_print(const step_t *st)
{
    const unsigned char *part[2] = { (const unsigned char *)st->name, (const unsigned char *)st->cmd };
    unsigned h = 0;
    for (int i = 0; i < 2; i++)
        for (const unsigned char *p = part[i]; *p; p++) {
            h += *p;
            h += h << 10;
            h ^= h >> 6;
        }
    h += h << 3;
    h ^= h >> 11;
    return h + (h << 15);
}

/* path globs with ?, * (inside one component) and ** (across components); iterative with two backtrack points */
static int path_fits(const char *pat, const char *path)
{
    const char *star = NULL, *star_at = NULL, *deep = NULL, *deep_at = NULL;
    for (;;) {
        if (pat[0] == '*' && pat[1] == '*') {
            pat += 2;
            if (*pat == '/') pat++;
            deep = pat; deep_at = path;
            star = NULL;
            continue;
        }
        if (*pat == '*') { star = ++pat; star_at = path; continue; }
        if (*path == 0 && *pat == 0) return 1;
        if (*path && (*pat == *path || (*pat == '?' && *path != '/'))) { pat++; path++; continue; }
        if (star && *star_at && *star_at != '/') { pat = star; path = ++star_at; continue; }
        if (deep && *deep_at) {
            star = NULL;
            pat = deep; path = ++deep_at;
            continue;
        }
        return 0;
    }
}

static int launch_step(const char *cmd, const char *cwd, DWORD limit_ms)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    char *line = _strdup(cmd);
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessA(NULL, line, NULL, NULL, FALSE, CREATE_NEW_PROCESS_GROUP, NULL, cwd, &si, &pi)) {
        free(line);
        return -(int)GetLastError();
    }
    if (WaitForSingleObject(pi.hProcess, limit_ms) == WAIT_TIMEOUT) {
        GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pi.dwProcessId);
        WaitForSingleObject(pi.hProcess, 2000);
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    free(line);
    return (int)code;
}

static int capture_step(const char *cmd, char *out, DWORD cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD got, at = 0, code = 255;
    char line[1024];
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = wr;
    lstrcpynA(line, cmd, sizeof line);
    BOOL ok = CreateProcessA(NULL, line, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (ok) {
        while (at + 1 < cap && ReadFile(rd, out + at, cap - 1 - at, &got, NULL) && got) at += got;
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    out[at] = 0;
    CloseHandle(rd);
    return (int)code;
}

static int launch_argv(char *const *args)
{
    intptr_t rc = _spawnvp(_P_WAIT, args[0], (const char *const *)args);
    return rc < 0 ? 127 : (int)rc;
}

static int note_done(const char *dir, const step_t *st, const char *output)
{
    char path[MAX_PATH], row[96];
    int fd, n;
    sprintf(path, "%s/%s.ok", dir, st->name);
    fd = _open(path, _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) return 0;
    n = sprintf(row, "%08x %d\n", st->print, (int)strlen(output));
    int ok = _write(fd, row, n) == n && _write(fd, output, (unsigned)strlen(output)) >= 0;
    _close(fd);
    return ok;
}

static int already_done(const char *dir, const step_t *st)
{
    char path[MAX_PATH];
    unsigned was = 0;
    int len;
    sprintf(path, "%s/%s.ok", dir, st->name);
    char *t = whole_text(path, &len);
    if (!t) return 0;
    for (int i = 0; i < 8 && i < len; i++) was = was << 4 | (unsigned)(t[i] <= '9' ? t[i] - '0' : t[i] - 'a' + 10);
    free(t);
    return was == st->print;
}

static int load_steps(char *text)
{
    step_t *cur = NULL;
    for (char *p = text; *p;) {
        char *end = strchr(p, '\n');
        if (!end) end = p + strlen(p);
        if (*p == '\t' && cur) {
            size_t n = (size_t)(end - p) - 1;
            cur->cmd = malloc(n + 1);
            memcpy(cur->cmd, p + 1, n);
            while (n && cur->cmd[n - 1] == '\r') n--;
            cur->cmd[n] = 0;
            cur->print = step_print(cur);
        } else if (*p != '#' && *p != '\r' && *p != '\n' && nsteps < MAX_STEPS) {
            cur = &steps[nsteps];
            if (read_rule(p, end, cur) >= 0) { cur->cmd = ""; nsteps++; } else cur = NULL;
        }
        p = *end ? end + 1 : end;
    }
    return nsteps;
}

static int split_words(char *s, char **argv, int cap)
{
    int n = 0;
    while (*s && n < cap - 1) {
        while (*s == ' ') *s++ = 0;
        if (!*s) break;
        argv[n++] = s;
        while (*s && *s != ' ') s++;
    }
    argv[n] = NULL;
    return n;
}

static int run_step(step_t *st, const char *dir, int slot)
{
    static char output[32768];
    if (st->state == 2) return 0;
    if (st->state) return 1;
    st->state = 1;
    for (int i = 0; i < st->ndeps; i++) {
        step_t *d = step_by_name(st->deps[i], strlen(st->deps[i]));
        if (d && run_step(d, dir, slot + i + 1)) { st->state = 3; return 1; }
    }
    int rc = 0;
    output[0] = 0;
    if (st->cmd[0] && !already_done(dir, st)) {
        printf("> %s\n", st->name);
        if (st->cmd[0] == '@') rc = capture_step(st->cmd + 1, output, sizeof output);
        else if (st->cmd[0] == '!') { char *copy = _strdup(st->cmd + 1), *args[32]; split_words(copy, args, 32); rc = launch_argv(args); free(copy); }
        else rc = launch_step(st->cmd, NULL, job_mask[(slot & 255) >> 3] >> (slot & 7) & 1 ? 600000 : 60000);
        if (rc == 0) note_done(dir, st, output);
    }
    st->state = rc ? 3 : 2;
    return rc != 0;
}

int main(int argc, char **argv)
{
    int len, bad = 0;
    if (argc < 4) { puts("taskrun STEPS STATE SELECT [LONGSLOTS]"); return 2; }
    char *text = whole_text(argv[1], &len);
    if (!text || load_steps(text) == 0) return 1;
    if (argc > 4 && read_ranges(argv[4], job_mask) < 0) return 2;
    for (int i = 0; i < nsteps; i++)
        if (path_fits(argv[3], steps[i].name)) bad += run_step(&steps[i], argv[2], i);
    free(text);
    return bad != 0;
}
