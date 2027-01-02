/* The decisions: what is sent, and what a reply means. Transport is elsewhere. */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "internal.h"
#include "json.h"

struct marshal_client {
    marshal_transport transport;
    char *token; /* only to keep it out of anything handed back; may be NULL */
    void (*on_report_error)(void *ctx, const marshal_reply *reply);
    void *report_ctx;
};

#ifdef MARSHAL_TEST_HOOKS
void (*marshal_wiped_hook)(const char *secret, size_t len);
#endif

void marshal_wipe_free(char *secret, size_t len) {
    if (!secret) return;
    volatile char *p = secret;
    for (size_t i = 0; i < len; i++) p[i] = 0;
#ifdef MARSHAL_TEST_HOOKS
    if (marshal_wiped_hook) marshal_wiped_hook(secret, len);
#endif
    free(secret);
}

static char *copy(const char *text) {
    size_t n = strlen(text) + 1;
    char *out = malloc(n);
    if (out) memcpy(out, text, n);
    return out;
}

/* ---- replies ---- */

const char *marshal_status_name(marshal_status status) {
    static const char *const names[] = {"ok",      "refused",    "pending",     "unavailable",
                                        "invalid", "no memory",  "tool failed", "result withheld"};
    return (unsigned)status < sizeof names / sizeof *names ? names[status] : "unknown";
}

marshal_status marshal_reply_clear(marshal_reply *reply) {
    if (!reply) return MARSHAL_OK;
    for (size_t i = 0; i < reply->fallbacks_len; i++) free(reply->fallbacks[i]);
    free(reply->fallbacks);
    free(reply->reason);
    free(reply->approval_id);
    free(reply->model);
    free(reply->result_json);
    memset(reply, 0, sizeof *reply);
    return MARSHAL_OK;
}

/* Sets the status and, if there is none yet, the reason. */
static marshal_status fail(marshal_reply *reply, marshal_status status, const char *reason) {
    reply->status = status;
    if (!reply->reason && reason) reply->reason = copy(reason);
    return status;
}

/* A server or proxy could echo the token back; it must not reach the caller. */
static void redact(const marshal_client *client, char *text) {
    if (!client->token || !text) return;
    size_t n = strlen(client->token);
    for (char *at = text; (at = strstr(at, client->token)) != NULL; at += n) memset(at, '*', n);
}

/* ---- building requests ---- */

typedef struct {
    char *data;
    size_t len, cap;
    marshal_status status;
} builder;

static void put(builder *b, const char *text, size_t n) {
    if (b->status != MARSHAL_OK) return;
    if (n > JSON_MAX_BYTES || b->len + n > 2 * JSON_MAX_BYTES) {
        b->status = MARSHAL_INVALID;
        return;
    }
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < b->len + n + 1) cap *= 2;
        char *data = realloc(b->data, cap);
        if (!data) {
            b->status = MARSHAL_NO_MEMORY;
            return;
        }
        b->data = data;
        b->cap = cap;
    }
    memcpy(b->data + b->len, text, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void puts_(builder *b, const char *text) { put(b, text, strlen(text)); }

static void put_string(builder *b, const char *text) {
    if (!text) {
        b->status = b->status == MARSHAL_OK ? MARSHAL_INVALID : b->status;
        return;
    }
    size_t start = b->len;
    puts_(b, "\"");
    for (const char *p = text; *p && b->status == MARSHAL_OK; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            char escaped[2] = {'\\', (char)c};
            put(b, escaped, 2);
        } else if (c < 0x20) {
            char escaped[8];
            snprintf(escaped, sizeof escaped, "\\u%04x", c);
            puts_(b, escaped);
        } else {
            put(b, p, 1);
        }
    }
    puts_(b, "\"");
    json_span whole; /* refuses text that is not UTF-8 */
    if (b->status == MARSHAL_OK && !json_parse(b->data + start, b->len - start, &whole)) b->status = MARSHAL_INVALID;
}

static void field(builder *b, const char *name) {
    puts_(b, b->len ? ",\"" : "{\"");
    puts_(b, name);
    puts_(b, "\":");
}

static void string_field(builder *b, const char *name, const char *value) {
    field(b, name);
    put_string(b, value);
}

/* The caller's JSON goes in exactly as written, once it is known to be one value
 * (and, where an object is wanted, an object), so it can't add fields of its own. */
static void json_field(builder *b, const char *name, const char *json, int object) {
    json_span value;
    if (!json || !json_parse(json, strlen(json), &value) || (object && value.p[0] != '{')) {
        b->status = b->status == MARSHAL_OK ? MARSHAL_INVALID : b->status;
        return;
    }
    field(b, name);
    put(b, value.p, value.n);
}

static void scope(builder *b, const char *principal, const char *const *on_behalf_of, size_t n, const char *run_id) {
    string_field(b, "principal", principal);
    if (n && on_behalf_of) {
        field(b, "on_behalf_of");
        for (size_t i = 0; i < n && b->status == MARSHAL_OK; i++) {
            puts_(b, i ? "," : "[");
            put_string(b, on_behalf_of[i]);
        }
        puts_(b, "]");
    } else if (n) {
        b->status = MARSHAL_INVALID;
    }
    if (run_id) string_field(b, "run_id", run_id);
}

static void tool_fields(builder *b, const marshal_call *call) {
    scope(b, call->principal, call->on_behalf_of, call->on_behalf_of_len, call->run_id);
    string_field(b, "tool", call->tool);
    json_field(b, "arguments", call->arguments_json, 1);
    if (call->context_json) json_field(b, "context", call->context_json, 1);
}

/* Printed from integers: printf's decimal point follows the locale. */
static void report_fields(builder *b, int success, double latency_ms, const char *error_type) {
    field(b, "success");
    puts_(b, success ? "true" : "false");
    if (latency_ms >= 0 && latency_ms <= 1e12) {
        unsigned long long micros = (unsigned long long)(latency_ms * 1000.0);
        char text[48];
        snprintf(text, sizeof text, "%llu.%03llu", micros / 1000, micros % 1000);
        field(b, "latency_ms");
        puts_(b, text);
    }
    if (error_type) {
        /* A type name and nothing else, so a message can't slip into the audit trail. */
        size_t n = strspn(error_type, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-");
        string_field(b, "error", n > 0 && n <= 128 && !error_type[n] ? error_type : "Error");
    }
}

/* ---- sending ---- */

/* Sends a finished body. On MARSHAL_OK, response holds a 200 reply. */
static marshal_status send_body(marshal_client *client, const char *path, builder *b, int may_resend,
                                const marshal_call *call, marshal_response *response, marshal_reply *reply) {
    puts_(b, "}");
    if (b->status != MARSHAL_OK) {
        marshal_status status = b->status;
        free(b->data);
        return fail(reply, status,
                    status == MARSHAL_INVALID ? "a field is missing, too large, not UTF-8 or not the JSON expected"
                                              : "out of memory");
    }
    marshal_request request = {path, b->data, b->len, may_resend, call ? call->cancelled : NULL,
                               call ? call->cancel_ctx : NULL};
    marshal_status status = client->transport.post(client->transport.ctx, &request, response);
    free(b->data);
    if (status != MARSHAL_OK) {
        response->detail[sizeof response->detail - 1] = '\0';
        status = fail(reply, status == MARSHAL_NO_MEMORY ? status : MARSHAL_UNAVAILABLE,
                      response->detail[0] ? response->detail : "no reply from Marshal");
        redact(client, reply->reason);
        return status;
    }
    if (response->http_status != 200) {
        char text[48];
        snprintf(text, sizeof text, "HTTP %ld", response->http_status);
        return fail(reply, MARSHAL_UNAVAILABLE, text);
    }
    if (response->body_len > MARSHAL_MAX_REPLY_BYTES) return fail(reply, MARSHAL_UNAVAILABLE, "reply over 1 MiB");
    return MARSHAL_OK;
}

static marshal_status record(marshal_client *client, const char *path, builder *b, const marshal_call *call,
                             marshal_reply *reply) {
    marshal_response response = {0};
    marshal_status status = send_body(client, path, b, 0, call, &response, reply);
    free(response.body);
    if (status == MARSHAL_OK) reply->status = MARSHAL_OK;
    return status;
}

/* ---- reading replies ---- */

enum key { DECISION, REASON, APPROVAL_ID, MODEL, FALLBACKS, RESULT, KEYS };

/* Finds the known members. A repeated one makes the reply ambiguous: refused. */
static int members(const marshal_response *response, json_span found[KEYS]) {
    static const char *const names[KEYS] = {"decision", "reason", "approval_id", "model", "fallbacks", "result"};
    json_span object, key, value;
    if (!response->body || !json_parse(response->body, response->body_len, &object) || object.p[0] != '{') return 0;
    size_t pos = 0;
    while (json_next(object, &pos, &key, &value)) {
        char *name = json_string(key); /* NULL for a name holding a NUL: none of ours */
        for (int i = 0; name && i < KEYS; i++) {
            if (strcmp(name, names[i]) != 0) continue;
            if (found[i].p) {
                free(name);
                return 0;
            }
            found[i] = value;
        }
        free(name);
    }
    return 1;
}

static int read_fallbacks(json_span list, marshal_reply *reply) {
    if (!list.p) return 1;
    if (list.p[0] != '[') return 0;
    json_span item;
    size_t pos = 0, count = 0;
    while (json_next(list, &pos, NULL, &item)) count++;
    if (!count) return 1;
    reply->fallbacks = calloc(count, sizeof *reply->fallbacks);
    if (!reply->fallbacks) return 0;
    pos = 0;
    while (reply->fallbacks_len < count && json_next(list, &pos, NULL, &item)) {
        char *name = json_string(item);
        if (!name) return 0;
        reply->fallbacks[reply->fallbacks_len++] = name;
    }
    return 1;
}

enum wanted { AUTHORIZE, CHECK_RESULT, RESOLVE };

static marshal_status interpret(const marshal_response *response, enum wanted wanted, marshal_reply *reply) {
    json_span found[KEYS] = {{0}};
    if (!members(response, found)) return fail(reply, MARSHAL_UNAVAILABLE, "reply is not a JSON object");
    char *decision = found[DECISION].p ? json_string(found[DECISION]) : NULL;
    if (found[REASON].p) reply->reason = json_string(found[REASON]);
    int allow = decision && strcmp(decision, "allow") == 0;
    int deny = decision && strcmp(decision, "deny") == 0;
    int pending = decision && strcmp(decision, "pending") == 0;
    free(decision);

    if (deny) return fail(reply, MARSHAL_REFUSED, "refused");
    if (pending && wanted == AUTHORIZE) {
        if (found[APPROVAL_ID].p) reply->approval_id = json_string(found[APPROVAL_ID]);
        if (!reply->approval_id) return fail(reply, MARSHAL_UNAVAILABLE, "a pending reply without an approval_id");
        return fail(reply, MARSHAL_PENDING, "waiting for approval");
    }
    if (!allow) {
        free(reply->reason);
        reply->reason = NULL;
        return fail(reply, MARSHAL_UNAVAILABLE, "a reply without a known decision");
    }

    if (wanted == RESOLVE) {
        if (found[MODEL].p) reply->model = json_string(found[MODEL]);
        if (!reply->model || !*reply->model || !read_fallbacks(found[FALLBACKS], reply)) {
            free(reply->model);
            reply->model = NULL;
            return fail(reply, MARSHAL_UNAVAILABLE, "an allow reply without a usable model");
        }
    }
    if (wanted == CHECK_RESULT) {
        if (!found[RESULT].p) return fail(reply, MARSHAL_UNAVAILABLE, "an allow reply without a result");
        reply->result_json = malloc(found[RESULT].n + 1);
        if (!reply->result_json) return fail(reply, MARSHAL_NO_MEMORY, "out of memory");
        memcpy(reply->result_json, found[RESULT].p, found[RESULT].n);
        reply->result_json[found[RESULT].n] = '\0';
    }
    reply->status = MARSHAL_OK;
    return MARSHAL_OK;
}

static marshal_status ask(marshal_client *client, const char *path, builder *b, const marshal_call *call,
                          enum wanted wanted, marshal_reply *reply) {
    marshal_response response = {0};
    marshal_status status = send_body(client, path, b, 1, call, &response, reply);
    if (status == MARSHAL_OK) status = interpret(&response, wanted, reply);
    free(response.body);
    redact(client, reply->reason);
    redact(client, reply->approval_id);
    redact(client, reply->model);
    return status;
}

marshal_status marshal_response_append(marshal_response *response, const void *data, size_t len) {
    if (!response || (!data && len)) return MARSHAL_INVALID;
    if (len > MARSHAL_MAX_REPLY_BYTES - response->body_len) return MARSHAL_UNAVAILABLE;
    if (!len) return MARSHAL_OK;
    char *body = realloc(response->body, response->body_len + len);
    if (!body) return MARSHAL_NO_MEMORY;
    memcpy(body + response->body_len, data, len);
    response->body = body;
    response->body_len += len;
    return MARSHAL_OK;
}

/* ---- the calls ---- */

/* Each public call starts from an empty reply, the caller's or a local one. */
#define REPLY(reply)                                 \
    marshal_reply local_ = {0};                      \
    int own_ = !(reply);                             \
    if (own_) (reply) = &local_;                     \
    else memset((reply), 0, sizeof *(reply))
#define DONE(reply, status)              \
    do {                                 \
        marshal_status done_ = (status); \
        if (own_) marshal_reply_clear(reply); \
        return done_;                    \
    } while (0)

marshal_status marshal_authorize(marshal_client *client, const marshal_call *call, marshal_reply *reply) {
    REPLY(reply);
    if (!client || !call) DONE(reply, fail(reply, MARSHAL_INVALID, "no client or call"));
    builder b = {0};
    tool_fields(&b, call);
    DONE(reply, ask(client, "/v1/tools/authorize", &b, call, AUTHORIZE, reply));
}

marshal_status marshal_check_result(marshal_client *client, const marshal_call *call, const char *result_json,
                                    marshal_reply *reply) {
    REPLY(reply);
    if (!client || !call) DONE(reply, fail(reply, MARSHAL_INVALID, "no client or call"));
    builder b = {0};
    tool_fields(&b, call);
    json_field(&b, "result", result_json, 0);
    DONE(reply, ask(client, "/v1/tools/result", &b, call, CHECK_RESULT, reply));
}

marshal_status marshal_report_tool(marshal_client *client, const marshal_call *call, int success, double latency_ms,
                                   const char *error_type, marshal_reply *reply) {
    REPLY(reply);
    if (!client || !call) DONE(reply, fail(reply, MARSHAL_INVALID, "no client or call"));
    builder b = {0};
    tool_fields(&b, call);
    report_fields(&b, success, latency_ms, error_type);
    DONE(reply, record(client, "/v1/tools/outcome", &b, call, reply));
}

marshal_status marshal_resolve_model(marshal_client *client, const marshal_model_request *request,
                                     marshal_reply *reply) {
    REPLY(reply);
    if (!client || !request) DONE(reply, fail(reply, MARSHAL_INVALID, "no client or request"));
    builder b = {0};
    scope(&b, request->principal, request->on_behalf_of, request->on_behalf_of_len, request->run_id);
    string_field(&b, "logical_name", request->logical_name);
    if (request->context_json) json_field(&b, "context", request->context_json, 1);
    DONE(reply, ask(client, "/v1/models/resolve", &b, NULL, RESOLVE, reply));
}

marshal_status marshal_report_usage(marshal_client *client, const marshal_model_call *call,
                                    unsigned long prompt_tokens, unsigned long completion_tokens,
                                    marshal_reply *reply) {
    REPLY(reply);
    if (!client || !call) DONE(reply, fail(reply, MARSHAL_INVALID, "no client or call"));
    builder b = {0};
    scope(&b, call->principal, call->on_behalf_of, call->on_behalf_of_len, call->run_id);
    string_field(&b, "model", call->model);
    char text[32];
    snprintf(text, sizeof text, "%lu", prompt_tokens);
    field(&b, "prompt_tokens");
    puts_(&b, text);
    snprintf(text, sizeof text, "%lu", completion_tokens);
    field(&b, "completion_tokens");
    puts_(&b, text);
    DONE(reply, record(client, "/v1/models/usage", &b, NULL, reply));
}

marshal_status marshal_report_model(marshal_client *client, const marshal_model_call *call, int success,
                                    double latency_ms, const char *error_type, marshal_reply *reply) {
    REPLY(reply);
    if (!client || !call) DONE(reply, fail(reply, MARSHAL_INVALID, "no client or call"));
    builder b = {0};
    scope(&b, call->principal, call->on_behalf_of, call->on_behalf_of_len, call->run_id);
    string_field(&b, "model", call->model);
    report_fields(&b, success, latency_ms, error_type);
    DONE(reply, record(client, "/v1/models/outcome", &b, NULL, reply));
}

static double milliseconds(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

marshal_status marshal_guard(marshal_client *client, const marshal_call *call, marshal_tool tool, void *ctx,
                             char **result_json, marshal_reply *reply) {
    REPLY(reply);
    if (result_json) *result_json = NULL;
    if (!client || !call || !tool || !result_json) DONE(reply, fail(reply, MARSHAL_INVALID, "a NULL argument"));
    marshal_status status = marshal_authorize(client, call, reply);
    if (status != MARSHAL_OK) DONE(reply, status);
    marshal_reply_clear(reply);

    char *raw = NULL;
    const char *error_type = NULL;
    double started = milliseconds();
    int failed = tool(ctx, call->arguments_json, &raw, &error_type);
    double latency = milliseconds() - started;

    marshal_reply report;
    if (marshal_report_tool(client, call, !failed, latency, failed ? (error_type ? error_type : "Error") : NULL,
                            &report) != MARSHAL_OK &&
        client->on_report_error)
        client->on_report_error(client->report_ctx, &report);
    marshal_reply_clear(&report);

    if (failed) {
        free(raw);
        DONE(reply, fail(reply, MARSHAL_TOOL_FAILED, "the tool failed"));
    }
    status = marshal_check_result(client, call, raw ? raw : "null", reply);
    free(raw);
    if (status != MARSHAL_OK) {
        /* Whatever went wrong, the caller must learn that the tool has run. */
        const char *why = reply->reason ? reply->reason : marshal_status_name(status);
        size_t n = strlen(why) + 64;
        char *reason = malloc(n);
        if (reason) snprintf(reason, n, "the tool already ran, but its result is withheld: %s", why);
        free(reply->reason);
        reply->reason = reason;
        reply->status = MARSHAL_WITHHELD;
        DONE(reply, MARSHAL_WITHHELD);
    }
    *result_json = reply->result_json;
    reply->result_json = NULL;
    DONE(reply, MARSHAL_OK);
}

/* ---- setup ---- */

marshal_status marshal_client_new_with_transport(const marshal_transport *transport, marshal_client **out) {
    if (!out) return MARSHAL_INVALID;
    *out = NULL;
    if (!transport || !transport->post) return MARSHAL_INVALID;
    marshal_client *client = calloc(1, sizeof *client);
    if (!client) return MARSHAL_NO_MEMORY;
    client->transport = *transport;
    *out = client;
    return MARSHAL_OK;
}

marshal_status marshal_client_new(const marshal_options *options, marshal_client **out) {
    if (!out) return MARSHAL_INVALID;
    *out = NULL;
    if (!options) return MARSHAL_INVALID;
    marshal_transport transport;
    marshal_status status = marshal_curl_transport(options, &transport);
    if (status != MARSHAL_OK) return status;
    status = marshal_client_new_with_transport(&transport, out);
    if (status == MARSHAL_OK) {
        (*out)->token = copy(options->token);
        (*out)->on_report_error = options->on_report_error;
        (*out)->report_ctx = options->report_ctx;
        if ((*out)->token) return MARSHAL_OK;
        marshal_client_free(*out);
        *out = NULL;
        return MARSHAL_NO_MEMORY;
    }
    transport.destroy(transport.ctx);
    return status;
}

marshal_status marshal_client_free(marshal_client *client) {
    if (!client) return MARSHAL_OK;
    if (client->transport.destroy) client->transport.destroy(client->transport.ctx);
    if (client->token) marshal_wipe_free(client->token, strlen(client->token));
    free(client);
    return MARSHAL_OK;
}
