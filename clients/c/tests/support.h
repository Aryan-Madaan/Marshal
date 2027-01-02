/* The conformance servers and a scriptable stub, shared by the tests. */
#ifndef MARSHAL_TEST_SUPPORT_H
#define MARSHAL_TEST_SUPPORT_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

typedef struct {
    pid_t pid;
    int input; /* closing it stops the servers */
    char line[1024];
} servers;

static inline servers servers_start(void) {
    servers s;
    int in[2], out[2];
    const char *python = getenv("MARSHAL_PYTHON");
    if (!python || !*python) python = "python3";
    CHECK(pipe(in) == 0 && pipe(out) == 0);
    s.pid = fork();
    CHECK(s.pid >= 0);
    if (s.pid == 0) {
        dup2(in[0], 0);
        dup2(out[1], 1);
        close(in[0]), close(in[1]), close(out[0]), close(out[1]);
        execlp(python, python, CASES_DIR "/server.py", (char *)NULL);
        perror(python);
        _exit(127);
    }
    close(in[0]), close(out[1]);
    s.input = in[1];
    size_t n = 0;
    while (n + 1 < sizeof s.line && read(out[0], s.line + n, 1) == 1 && s.line[n] != '\n') n++;
    s.line[n] = '\0';
    close(out[0]);
    if (!n) {
        fprintf(stderr, "server.py did not start: set MARSHAL_PYTHON\n");
        exit(1);
    }
    return s;
}

static inline void servers_stop(servers *s) {
    close(s->input);
    waitpid(s->pid, NULL, 0);
}

/* ---- stub ---------------------------------------------------------------- */

typedef enum { STUB_KEEP, STUB_CLOSE, STUB_DROP } stub_step;

typedef struct stub {
    stub_step (*script)(struct stub *s, const char *path, int before, const char **body);
    const void *data;
    int listener;
    char url[64];
    pthread_mutex_t lock;
    int requests, connections;
    char first_head[2048];
    char last_path[64];
} stub;

typedef struct {
    stub *s;
    int fd;
} stub_connection;

static inline void *stub_serve(void *arg) {
    stub_connection c = *(stub_connection *)arg;
    free(arg);
    char in[65536];
    size_t have = 0;
    for (;;) {
        char *end = NULL;
        size_t total = 0;
        while (!end || have < total) {
            ssize_t n = read(c.fd, in + have, sizeof in - 1 - have);
            if (n <= 0) goto done;
            have += (size_t)n;
            in[have] = '\0';
            if (!end && (end = strstr(in, "\r\n\r\n"))) {
                const char *length = strstr(in, "Content-Length:");
                total = (size_t)(end + 4 - in) + (length ? strtoul(length + 15, NULL, 10) : 0);
            }
        }
        char path[64] = "";
        sscanf(in, "%*s %63s", path);
        pthread_mutex_lock(&c.s->lock);
        int before = c.s->requests++;
        if (!before) snprintf(c.s->first_head, sizeof c.s->first_head, "%.*s", (int)(end + 4 - in), in);
        memcpy(c.s->last_path, path, sizeof path);
        pthread_mutex_unlock(&c.s->lock);
        const char *body = "";
        stub_step step = c.s->script(c.s, path, before, &body);
        if (step == STUB_DROP) break;
        char out[8192];
        int n = snprintf(out, sizeof out, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: %s\r\n\r\n%s",
                         strlen(body), step == STUB_CLOSE ? "close" : "keep-alive", body);
        if (write(c.fd, out, (size_t)n) != n || step == STUB_CLOSE) break;
        memmove(in, in + total, have - total);
        have -= total;
    }
done:
    close(c.fd);
    return NULL;
}

static inline void *stub_accept(void *arg) {
    stub *s = (stub *)arg;
    for (;;) {
        int fd = accept(s->listener, NULL, NULL);
        if (fd < 0) return NULL;
        pthread_mutex_lock(&s->lock);
        s->connections++;
        pthread_mutex_unlock(&s->lock);
        stub_connection *c = (stub_connection *)malloc(sizeof *c);
        CHECK(c);
        c->s = s, c->fd = fd;
        pthread_t thread;
        CHECK(pthread_create(&thread, NULL, stub_serve, c) == 0);
        pthread_detach(thread);
    }
}

/* Lives until the process ends, as its threads do. */
static inline stub *stub_start(stub_step (*script)(stub *, const char *, int, const char **), const void *data) {
    stub *s = (stub *)calloc(1, sizeof *s);
    CHECK(s);
    s->script = script, s->data = data;
    CHECK(pthread_mutex_init(&s->lock, NULL) == 0);
    signal(SIGPIPE, SIG_IGN);
    s->listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof address;
    CHECK(s->listener >= 0 && bind(s->listener, (struct sockaddr *)&address, length) == 0);
    CHECK(listen(s->listener, 64) == 0 && getsockname(s->listener, (struct sockaddr *)&address, &length) == 0);
    snprintf(s->url, sizeof s->url, "http://127.0.0.1:%d", ntohs(address.sin_port));
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, stub_accept, s) == 0);
    pthread_detach(thread);
    return s;
}

#endif
