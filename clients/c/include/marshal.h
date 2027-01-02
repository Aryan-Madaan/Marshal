/* Official C client for Marshal: https://github.com/Aryan-Madaan/Marshal (Apache 2.0, see LICENSE).
 *
 * The client holds no rules of its own. It asks `marshal-ai serve` for a decision
 * and obeys it. Only MARSHAL_OK means go; every other status means stop.
 * Most programs only need marshal_guard().
 *
 * Threads: call curl_global_init() once before any thread starts. One
 * marshal_client may then be used from any number of threads at once; free it
 * only when none is using it. A marshal_reply belongs to one thread at a time.
 *
 * Memory: strings you pass in are only read during the call. Strings handed
 * back are yours: release a reply with marshal_reply_clear() and any other
 * string with free().
 */
#ifndef MARSHAL_H
#define MARSHAL_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MARSHAL_MAX_REPLY_BYTES (1024 * 1024)

typedef enum {
    MARSHAL_OK = 0,      /* allowed, or the report was recorded */
    MARSHAL_REFUSED,     /* a policy said no */
    MARSHAL_PENDING,     /* a person has to approve it: see approval_id */
    MARSHAL_UNAVAILABLE, /* no usable answer: Marshal is down, slow or not Marshal */
    MARSHAL_INVALID,     /* you passed something that can't be sent; nothing was */
    MARSHAL_NO_MEMORY,
    MARSHAL_TOOL_FAILED, /* guard: the function ran and returned an error */
    MARSHAL_WITHHELD     /* guard: the function RAN, but its result may not be used */
} marshal_status;

/* What came with a status. Functions overwrite it, so clear it between calls.
 * Every function also accepts NULL where it takes a reply. */
typedef struct {
    marshal_status status;
    char *reason;      /* Marshal's reason, or what went wrong. Never the token. */
    char *approval_id; /* MARSHAL_PENDING */
    char *model;       /* marshal_resolve_model */
    char **fallbacks;  /* marshal_resolve_model */
    size_t fallbacks_len;
    char *result_json; /* marshal_check_result: give the agent only this */
} marshal_reply;

typedef struct {
    const char *base_url; /* http:// is accepted for this machine only */
    const char *token;    /* from `marshal-ai serve-token`; copied, wiped on free */
    long timeout_ms;      /* total per request; 0 means 5000 */
    int allow_insecure_http;
    const char *proxy;   /* NULL: no proxy, whatever the environment says */
    const char *ca_file; /* NULL: the system's trusted roots */
    /* Told about a report that failed inside marshal_guard(). */
    void (*on_report_error)(void *ctx, const marshal_reply *reply);
    void *report_ctx;
} marshal_options;

/* A tool call. Set principal, tool and arguments_json; the rest may stay zero. */
typedef struct {
    const char *principal;
    const char *tool;
    const char *arguments_json; /* a JSON object, sent exactly as written */
    const char *const *on_behalf_of;
    size_t on_behalf_of_len;
    const char *context_json; /* a JSON object, or NULL */
    const char *run_id;
    /* Return non-zero to abandon a request. Checked about once a second. */
    int (*cancelled)(void *ctx);
    void *cancel_ctx;
} marshal_call;

typedef struct {
    const char *principal;
    const char *logical_name;
    const char *const *on_behalf_of;
    size_t on_behalf_of_len;
    const char *context_json;
    const char *run_id;
} marshal_model_request;

typedef struct {
    const char *principal;
    const char *model;
    const char *const *on_behalf_of;
    size_t on_behalf_of_len;
    const char *run_id;
} marshal_model_call;

typedef struct marshal_client marshal_client;

/* ---- transport: replace it to test your code without a server ---- */

typedef struct {
    const char *path; /* starts with /v1/ */
    const char *body; /* JSON */
    size_t body_len;
    int may_resend; /* 0 for reports: they must reach the server at most once */
    int (*cancelled)(void *ctx);
    void *cancel_ctx;
} marshal_request;

typedef struct {
    long http_status;
    char *body; /* filled with marshal_response_append() */
    size_t body_len;
    char detail[160]; /* why there is no answer; must not hold the token */
} marshal_response;

typedef struct {
    void *ctx;
    /* MARSHAL_OK when a reply arrived, whatever its status. Never follow redirects. */
    marshal_status (*post)(void *ctx, const marshal_request *request, marshal_response *response);
    void (*destroy)(void *ctx); /* may be NULL */
} marshal_transport;

/* Fails past MARSHAL_MAX_REPLY_BYTES. */
marshal_status marshal_response_append(marshal_response *response, const void *data, size_t len);

/* ---- client ---- */

marshal_status marshal_client_new(const marshal_options *options, marshal_client **out);
/* Takes the transport over: its destroy runs when the client is freed. */
marshal_status marshal_client_new_with_transport(const marshal_transport *transport, marshal_client **out);
marshal_status marshal_client_free(marshal_client *client); /* NULL is fine */

marshal_status marshal_authorize(marshal_client *client, const marshal_call *call, marshal_reply *reply);
marshal_status marshal_check_result(marshal_client *client, const marshal_call *call, const char *result_json,
                                    marshal_reply *reply);
/* latency_ms < 0 and error_type NULL are left out. error_type is a type name, never a message. */
marshal_status marshal_report_tool(marshal_client *client, const marshal_call *call, int success, double latency_ms,
                                   const char *error_type, marshal_reply *reply);
marshal_status marshal_resolve_model(marshal_client *client, const marshal_model_request *request,
                                     marshal_reply *reply);
marshal_status marshal_report_usage(marshal_client *client, const marshal_model_call *call,
                                    unsigned long prompt_tokens, unsigned long completion_tokens,
                                    marshal_reply *reply);
marshal_status marshal_report_model(marshal_client *client, const marshal_model_call *call, int success,
                                    double latency_ms, const char *error_type, marshal_reply *reply);

/* A tool. Use arguments_json: it is what was authorized. Return 0 for success
 * and put a malloc'd JSON value in *result_json (NULL means null); the library
 * frees it. On failure, optionally name the error's type in *error_type. */
typedef int (*marshal_tool)(void *ctx, const char *arguments_json, char **result_json, const char **error_type);

/* Asks, runs the tool only on "allow", reports the outcome, checks the result.
 * On MARSHAL_OK, *result_json is the result as Marshal let it through; free() it.
 * Otherwise it is NULL. */
marshal_status marshal_guard(marshal_client *client, const marshal_call *call, marshal_tool tool, void *ctx,
                             char **result_json, marshal_reply *reply);

marshal_status marshal_reply_clear(marshal_reply *reply); /* NULL is fine */
const char *marshal_status_name(marshal_status status);

#ifdef __cplusplus
}
#endif
#endif
