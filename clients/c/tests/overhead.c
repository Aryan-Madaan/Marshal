/* What the client adds over a bare request to the same stub. */
#define _POSIX_C_SOURCE 200809L

#include <curl/curl.h>
#include <netinet/tcp.h>
#include <time.h>

#include "marshal.h"
#include "support.h"

#define ALLOW "{\"decision\":\"allow\",\"reason\":\"ok\"}"
#define N 5000

static stub_step script(stub *s, const char *path, int before, const char **body) {
    (void)path, (void)before;
    *body = ALLOW;
    return s->data ? STUB_KEEP : STUB_CLOSE;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}

static int order(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

static double median(double *times) {
    qsort(times, N, sizeof *times, order);
    return times[N / 2];
}

static size_t discard(char *data, size_t size, size_t n, void *ctx) {
    (void)data, (void)ctx;
    return size * n;
}

int main(void) {
    static double times[N];
    CHECK(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK);
    for (int keep = 0; keep < 2; keep++) {
        stub *s = stub_start(script, keep ? "keep" : NULL);
        int port = atoi(strrchr(s->url, ':') + 1);
        const char *body = "{\"principal\":\"test/a\",\"tool\":\"search\",\"arguments\":{\"q\":\"parcels\"}}";
        char request[512];
        int length = snprintf(request, sizeof request,
                              "POST /v1/tools/authorize HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer t\r\n"
                              "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                              port, strlen(body), body);
        struct sockaddr_in address;
        memset(&address, 0, sizeof address);
        address.sin_family = AF_INET;
        address.sin_port = htons((uint16_t)port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int fd = -1, one = 1;
        for (int i = 0; i < N; i++) {
            double start = now();
            if (fd < 0) {
                fd = socket(AF_INET, SOCK_STREAM, 0);
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                CHECK(connect(fd, (struct sockaddr *)&address, sizeof address) == 0);
            }
            CHECK(write(fd, request, (size_t)length) == length);
            char reply[1024];
            size_t have = 0;
            do {
                ssize_t n = read(fd, reply + have, sizeof reply - 1 - have);
                CHECK(n > 0);
                have += (size_t)n;
                reply[have] = '\0';
            } while (!strstr(reply, ALLOW));
            if (!keep) close(fd), fd = -1;
            times[i] = now() - start;
        }
        if (fd >= 0) close(fd);
        double socket_time = median(times);

        /* The same through libcurl alone, to show which part is curl's. */
        char url[128];
        snprintf(url, sizeof url, "%s/v1/tools/authorize", s->url);
        CURL *curl = curl_easy_init();
        struct curl_slist *headers = curl_slist_append(NULL, "Authorization: Bearer t");
        headers = curl_slist_append(headers, "Expect:");
        curl_easy_setopt(curl, CURLOPT_URL, url);
        curl_easy_setopt(curl, CURLOPT_PROXY, "");
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard);
        for (int i = 0; i < N; i++) {
            double start = now();
            CHECK(curl_easy_perform(curl) == CURLE_OK);
            times[i] = now() - start;
        }
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        double curl_time = median(times);

        marshal_options options = {0};
        options.base_url = s->url, options.token = "t";
        marshal_client *client;
        CHECK(marshal_client_new(&options, &client) == MARSHAL_OK);
        marshal_call call = {0};
        call.principal = "test/a", call.tool = "search", call.arguments_json = "{\"q\":\"parcels\"}";
        for (int i = 0; i < N; i++) {
            double start = now();
            CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
            times[i] = now() - start;
        }
        marshal_client_free(client);
        double ours = median(times);
        printf("%s: socket %.1f us, plain libcurl %.1f us, client %.1f us, added over libcurl %.1f us\n",
               keep ? "kept connection (behind a proxy)" : "new connection each time (marshal serve)", socket_time,
               curl_time, ours, ours - curl_time);
    }
    curl_global_cleanup();
    return 0;
}
