/* The transport over libcurl. */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <curl/curl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "internal.h"

#if LIBCURL_VERSION_NUM < 0x073e00
#error "Marshal needs libcurl 7.62 or newer"
#endif

#define IDLE_HANDLES 16

typedef struct {
    char *base;
    char *proxy;
    char *ca_file;
    long timeout_ms;
    struct curl_slist *headers; /* holds the token */
    pthread_mutex_t lock;
    CURL *idle[IDLE_HANDLES]; /* each keeps its own open connection */
    size_t idle_len;
} http;

static void http_destroy(void *ctx) {
    http *h = ctx;
    for (size_t i = 0; i < h->idle_len; i++) curl_easy_cleanup(h->idle[i]);
    if (h->headers) {
        char *line = h->headers->data;
        size_t n = strlen(line);
        volatile char *p = line;
        for (size_t i = 0; i < n; i++) p[i] = 0;
#ifdef MARSHAL_TEST_HOOKS
        if (marshal_wiped_hook) marshal_wiped_hook(line, n);
#endif
        curl_slist_free_all(h->headers);
    }
    pthread_mutex_destroy(&h->lock);
    free(h->base);
    free(h->proxy);
    free(h->ca_file);
    free(h);
}

static CURL *take(http *h) {
    CURL *curl = NULL;
    pthread_mutex_lock(&h->lock);
    if (h->idle_len) curl = h->idle[--h->idle_len];
    pthread_mutex_unlock(&h->lock);
    return curl ? curl : curl_easy_init();
}

static void give_back(http *h, CURL *curl) {
    pthread_mutex_lock(&h->lock);
    if (h->idle_len < IDLE_HANDLES) {
        h->idle[h->idle_len++] = curl;
        curl = NULL;
    }
    pthread_mutex_unlock(&h->lock);
    if (curl) curl_easy_cleanup(curl);
}

static size_t receive(char *data, size_t size, size_t count, void *response) {
    size_t n = size * count;
    return marshal_response_append(response, data, n) == MARSHAL_OK ? n : 0;
}

/* libcurl sends a request again by itself when a kept connection turns out to be
 * dead. For a report the body is therefore handed over through a reader that
 * cannot rewind: the second attempt fails instead of being sent. */
typedef struct {
    const char *data;
    size_t left;
} once;

static size_t send_once(char *out, size_t size, size_t count, void *ctx) {
    once *body = ctx;
    size_t n = size * count < body->left ? size * count : body->left;
    memcpy(out, body->data, n);
    body->data += n;
    body->left -= n;
    return n;
}

static int no_rewind(void *ctx, curl_off_t offset, int origin) {
    (void)ctx, (void)offset, (void)origin;
    return CURL_SEEKFUNC_FAIL;
}

static int progress(void *request, curl_off_t a, curl_off_t b, curl_off_t c, curl_off_t d) {
    (void)a, (void)b, (void)c, (void)d;
    const marshal_request *r = request;
    return r->cancelled(r->cancel_ctx) != 0;
}

static marshal_status http_post(void *ctx, const marshal_request *request, marshal_response *response) {
    http *h = ctx;
    if (request->cancelled && request->cancelled(request->cancel_ctx)) {
        snprintf(response->detail, sizeof response->detail, "cancelled");
        return MARSHAL_UNAVAILABLE;
    }
    size_t n = strlen(h->base) + strlen(request->path) + 1;
    char *url = malloc(n);
    CURL *curl = url ? take(h) : NULL;
    if (!curl) {
        free(url);
        return MARSHAL_NO_MEMORY;
    }
    snprintf(url, n, "%s%s", h->base, request->path);

    once body = {request->body, request->body_len};
    curl_easy_reset(curl); /* keeps the connection */
    CURLcode code = curl_easy_setopt(curl, CURLOPT_URL, url);
#define SET(option, value) \
    if (code == CURLE_OK) code = curl_easy_setopt(curl, option, value)
#if LIBCURL_VERSION_NUM >= 0x075500
    SET(CURLOPT_PROTOCOLS_STR, "http,https");
#else
    SET(CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    SET(CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1);
    SET(CURLOPT_HTTPHEADER, h->headers);
    SET(CURLOPT_POSTFIELDSIZE, (long)request->body_len);
    if (request->may_resend) {
        SET(CURLOPT_POSTFIELDS, request->body);
    } else {
        SET(CURLOPT_POST, 1L);
        SET(CURLOPT_READFUNCTION, send_once);
        SET(CURLOPT_READDATA, (void *)&body);
        SET(CURLOPT_SEEKFUNCTION, no_rewind);
    }
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_TIMEOUT_MS, h->timeout_ms);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_PROXY, h->proxy ? h->proxy : ""); /* "" also ignores the environment */
    SET(CURLOPT_NOPROXY, "");
    SET(CURLOPT_WRITEFUNCTION, receive);
    SET(CURLOPT_WRITEDATA, (void *)response);
    SET(CURLOPT_USERAGENT, "marshal-c");
    /* One kept connection per handle, so a lost decision is asked again once at most. */
    SET(CURLOPT_MAXCONNECTS, 1L);
#if LIBCURL_VERSION_NUM >= 0x074100
    SET(CURLOPT_MAXAGE_CONN, 1L); /* the server closes idle connections after 2 seconds */
#endif
    if (h->ca_file) SET(CURLOPT_CAINFO, h->ca_file);
    if (request->cancelled) {
        SET(CURLOPT_XFERINFOFUNCTION, progress);
        SET(CURLOPT_XFERINFODATA, (void *)request);
        SET(CURLOPT_NOPROGRESS, 0L);
    }
#undef SET
    if (code == CURLE_OK) code = curl_easy_perform(curl);
    if (code == CURLE_OK) code = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_status);
    if (code != CURLE_OK) snprintf(response->detail, sizeof response->detail, "%s", curl_easy_strerror(code));
    give_back(h, curl);
    free(url);
    return code == CURLE_OK ? MARSHAL_OK : MARSHAL_UNAVAILABLE;
}

static int loopback(const char *host) {
    unsigned char address[16];
    static const unsigned char one[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    if (strcasecmp(host, "localhost") == 0) return 1;
    if (inet_pton(AF_INET, host, address) == 1) return address[0] == 127;
    size_t n = strlen(host);
    char inner[64];
    if (n < 3 || n >= sizeof inner || host[0] != '[' || host[n - 1] != ']') return 0;
    memcpy(inner, host + 1, n - 2);
    inner[n - 2] = '\0';
    return inet_pton(AF_INET6, inner, address) == 1 && memcmp(address, one, sizeof one) == 0;
}

/* Judged with libcurl's own parser, so what is checked is what is connected to. */
static marshal_status check_address(const marshal_options *o) {
    const char *base = o->base_url;
    if (!base || strchr(base, '?') || strchr(base, '#')) return MARSHAL_INVALID;
    CURLU *url = curl_url();
    if (!url) return MARSHAL_NO_MEMORY;
    marshal_status status = MARSHAL_INVALID;
    char *scheme = NULL, *host = NULL, *user = NULL, *password = NULL;
    if (curl_url_set(url, CURLUPART_URL, base, 0) == CURLUE_OK &&
        curl_url_get(url, CURLUPART_SCHEME, &scheme, 0) == CURLUE_OK &&
        curl_url_get(url, CURLUPART_HOST, &host, 0) == CURLUE_OK && *host &&
        curl_url_get(url, CURLUPART_USER, &user, 0) != CURLUE_OK &&
        curl_url_get(url, CURLUPART_PASSWORD, &password, 0) != CURLUE_OK) {
        if (strcmp(scheme, "https") == 0) status = MARSHAL_OK;
        /* A proxy would carry the token unencrypted off this machine. */
        else if (strcmp(scheme, "http") == 0 && (o->allow_insecure_http || (loopback(host) && !o->proxy)))
            status = MARSHAL_OK;
    }
    curl_free(scheme);
    curl_free(host);
    curl_free(user);
    curl_free(password);
    curl_url_cleanup(url);
    return status;
}

static char *copy_n(const char *text, size_t n) {
    char *out = malloc(n + 1);
    if (out) {
        memcpy(out, text, n);
        out[n] = '\0';
    }
    return out;
}

static struct curl_slist *headers_for(const char *token) {
    static const char prefix[] = "Authorization: Bearer ";
    size_t n = sizeof prefix + strlen(token);
    char *line = malloc(n);
    if (!line) return NULL;
    snprintf(line, n, "%s%s", prefix, token);
    struct curl_slist *list = curl_slist_append(NULL, line); /* copies it */
    marshal_wipe_free(line, n);
    /* An empty Expect stops libcurl waiting a second for "100 Continue". */
    if (list && !curl_slist_append(list, "Content-Type: application/json")) goto failed;
    if (list && !curl_slist_append(list, "Expect:")) goto failed;
    return list;
failed:
    curl_slist_free_all(list);
    return NULL;
}

marshal_status marshal_curl_transport(const marshal_options *o, marshal_transport *out) {
    if (curl_version_info(CURLVERSION_NOW)->version_num < 0x073e00) return MARSHAL_INVALID;
    if (!o->token || !*o->token || o->timeout_ms < 0) return MARSHAL_INVALID;
    for (const char *p = o->token; *p; p++)
        if ((unsigned char)*p <= 0x20 || (unsigned char)*p >= 0x7f) return MARSHAL_INVALID;
    marshal_status status = check_address(o);
    if (status != MARSHAL_OK) return status;

    http *h = calloc(1, sizeof *h);
    if (!h) return MARSHAL_NO_MEMORY;
    if (pthread_mutex_init(&h->lock, NULL) != 0) {
        free(h);
        return MARSHAL_NO_MEMORY;
    }
    size_t n = strlen(o->base_url);
    while (n && o->base_url[n - 1] == '/') n--;
    h->base = copy_n(o->base_url, n);
    h->proxy = o->proxy ? copy_n(o->proxy, strlen(o->proxy)) : NULL;
    h->ca_file = o->ca_file ? copy_n(o->ca_file, strlen(o->ca_file)) : NULL;
    h->timeout_ms = o->timeout_ms ? o->timeout_ms : 5000;
    h->headers = headers_for(o->token);
    if (!h->base || !h->headers || (o->proxy && !h->proxy) || (o->ca_file && !h->ca_file)) {
        http_destroy(h);
        return MARSHAL_NO_MEMORY;
    }
    *out = (marshal_transport){h, http_post, http_destroy};
    return MARSHAL_OK;
}
