/* Every case in clients/conformance/cases.json, and the faults those don't reach. */
#define _POSIX_C_SOURCE 200809L

#include <curl/curl.h>
#include <stdatomic.h>
#include <time.h>

#include "internal.h"
#include "json.h"
#include "support.h"

/* ---- reading cases.json with the library's own parser -------------------- */

static json_span get(json_span object, const char *name) {
    json_span key, value, none = {0};
    size_t pos = 0;
    while (object.p && object.p[0] == '{' && json_next(object, &pos, &key, &value)) {
        char *found = json_string(key);
        int match = found && strcmp(found, name) == 0;
        free(found);
        if (match) return value;
    }
    return none;
}

static char *raw(json_span value) {
    if (!value.p) return NULL;
    char *text = malloc(value.n + 1);
    CHECK(text);
    memcpy(text, value.p, value.n);
    text[value.n] = '\0';
    return text;
}

static char *str(json_span object, const char *name) {
    json_span value = get(object, name);
    return value.p ? json_string(value) : NULL;
}

static int is(json_span value, const char *literal) {
    return value.p && value.n == strlen(literal) && memcmp(value.p, literal, value.n) == 0;
}

static int same_text(const char *a, const char *b) { return a && b && strcmp(a, b) == 0; }

/* Equality of JSON values, whatever the spacing, escaping and key order. */
static int equal(json_span a, json_span b) {
    if (!a.p || !b.p || (a.p[0] != b.p[0])) return 0;
    if (a.p[0] == '"') {
        char *x = json_string(a), *y = json_string(b);
        int out = same_text(x, y);
        free(x), free(y);
        return out;
    }
    if (a.p[0] != '{' && a.p[0] != '[') return a.n == b.n && memcmp(a.p, b.p, a.n) == 0;
    json_span ka, va, kb, vb;
    size_t i = 0, j = 0, count = 0;
    while (json_next(a, &i, &ka, &va)) {
        if (a.p[0] == '{') {
            char *name = json_string(ka);
            int out = name && equal(va, get(b, name));
            free(name);
            if (!out) return 0;
        } else if (!json_next(b, &j, &kb, &vb) || !equal(va, vb)) {
            return 0;
        }
        count++;
    }
    for (j = 0; json_next(b, &j, &kb, &vb);) count--;
    return count == 0;
}

static char *read_file(const char *path) {
    FILE *f = fopen(path, "rb");
    CHECK(f);
    char *text = calloc(1, JSON_MAX_BYTES);
    CHECK(text && fread(text, 1, JSON_MAX_BYTES - 1, f) > 0);
    fclose(f);
    return text;
}

static json_span parse(const char *text) {
    json_span value;
    CHECK(json_parse(text, strlen(text), &value));
    return value;
}

/* A string array, as the C calls take it. */
typedef struct {
    char *items[8];
    size_t n;
} list;

static list strings(json_span array) {
    list out = {{0}, 0};
    json_span item;
    size_t pos = 0;
    while (array.p && out.n < 8 && json_next(array, &pos, NULL, &item)) out.items[out.n++] = json_string(item);
    return out;
}

static void list_free(list *l) {
    for (size_t i = 0; i < l->n; i++) free(l->items[i]);
}

static marshal_client *client_for(const char *url, const char *token, long timeout_ms) {
    marshal_options options = {0};
    options.base_url = url;
    options.token = token;
    options.timeout_ms = timeout_ms;
    marshal_client *client;
    CHECK(marshal_client_new(&options, &client) == MARSHAL_OK);
    return client;
}

static const char *outcome(marshal_status status) {
    return status == MARSHAL_OK ? "allow" : status == MARSHAL_REFUSED ? "deny"
         : status == MARSHAL_PENDING ? "pending" : status == MARSHAL_UNAVAILABLE ? "unavailable" : "?";
}

/* ---- conformance --------------------------------------------------------- */

static marshal_status run_case(marshal_client *client, const char *method, json_span args, json_span overrides,
                               marshal_reply *reply) {
#define PICK(name) (get(overrides, name).p ? get(overrides, name) : get(args, name))
    char *principal = str(args, "principal"), *tool = str(args, "tool"), *model = str(args, "model");
    char *logical = str(args, "logical_name"), *run_id = str(args, "run_id"), *error = str(args, "error");
    char *arguments = raw(PICK("arguments")), *context = raw(get(args, "context")), *result = raw(get(args, "result"));
    list delegates = strings(get(args, "on_behalf_of"));
    marshal_call call = {0};
    call.principal = principal, call.tool = tool, call.arguments_json = arguments, call.context_json = context;
    call.on_behalf_of = (const char *const *)delegates.items, call.on_behalf_of_len = delegates.n;
    call.run_id = run_id;
    marshal_model_call used = {principal, model, NULL, 0, NULL};
    marshal_status status = MARSHAL_INVALID;

    if (strcmp(method, "authorize") == 0) {
        status = marshal_authorize(client, &call, reply);
    } else if (strcmp(method, "checkResult") == 0) {
        status = marshal_check_result(client, &call, result, reply);
    } else if (strcmp(method, "resolveModel") == 0) {
        marshal_model_request request = {principal, logical, NULL, 0, NULL, NULL};
        status = marshal_resolve_model(client, &request, reply);
    } else if (strcmp(method, "reportUsage") == 0) {
        char *in = raw(get(args, "prompt_tokens")), *out = raw(get(args, "completion_tokens"));
        status = marshal_report_usage(client, &used, strtoul(in, NULL, 10), strtoul(out, NULL, 10), reply);
        free(in), free(out);
    } else if (strcmp(method, "reportModel") == 0) {
        char *latency = raw(get(args, "latency_ms"));
        status = marshal_report_model(client, &used, is(get(args, "success"), "true"), strtod(latency, NULL), error,
                                      reply);
        free(latency);
    } else {
        CHECK(!"a method this test does not know");
    }
    free(principal), free(tool), free(model), free(logical), free(run_id), free(error);
    free(arguments), free(context), free(result);
    list_free(&delegates);
    return status;
#undef PICK
}

static void test_calls(json_span cases, const char *url, const char *token) {
    marshal_client *client = client_for(url, token, 0);
    json_span calls = get(cases, "calls"), c;
    size_t pos = 0, count = 0;
    while (json_next(calls, &pos, NULL, &c)) {
        json_span expect = get(c, "expect"), none = {0};
        char *method = str(c, "call"), *want = str(expect, "outcome"), *name = str(c, "name");
        marshal_reply reply = {0};
        marshal_status status = run_case(client, method, get(c, "args"), none, &reply);
        int report = strncmp(method, "report", 6) == 0;
        const char *got = report && status == MARSHAL_OK ? "recorded" : outcome(status);
        CHECK(name && want);
        if (!same_text(got, want))
            fprintf(stderr, "%s: wanted %s, got %s (%s)\n", name, want, got, reply.reason ? reply.reason : "");
        CHECK(same_text(got, want) && reply.status == status);
        char *has = str(expect, "has");
        if (has) CHECK(strcmp(has, "approval_id") == 0 && reply.approval_id && *reply.approval_id);
        if (get(expect, "result").p) CHECK(equal(get(expect, "result"), parse(reply.result_json)));
        if (get(expect, "model").p) {
            char *model = str(expect, "model");
            list fallbacks = strings(get(expect, "fallbacks"));
            CHECK(same_text(model, reply.model) && fallbacks.n == reply.fallbacks_len);
            for (size_t i = 0; i < fallbacks.n; i++) CHECK(same_text(fallbacks.items[i], reply.fallbacks[i]));
            list_free(&fallbacks);
            free(model);
        }
        if (get(c, "repeat").p) {
            marshal_reply again = {0};
            run_case(client, method, get(c, "args"), get(c, "repeat"), &again);
            CHECK(same_text(reply.approval_id, again.approval_id));
            marshal_reply_clear(&again);
        }
        marshal_reply_clear(&reply);
        free(method), free(want), free(name), free(has);
        count++;
    }
    CHECK(count >= 12);
    marshal_client_free(client);
}

typedef struct {
    int runs, fails;
    const char *returns, *expected_arguments;
} fake_tool;

static int run_tool(void *ctx, const char *arguments, char **result, const char **error_type) {
    fake_tool *t = ctx;
    t->runs++;
    if (t->expected_arguments) CHECK(strcmp(arguments, t->expected_arguments) == 0);
    if (t->fails) {
        *error_type = "OwnError";
        return 1;
    }
    *result = t->returns ? strdup(t->returns) : NULL;
    return 0;
}

static void test_guard(json_span cases, const char *url, const char *token) {
    json_span guard = get(cases, "guard"), c;
    size_t pos = 0, count = 0;
    while (json_next(guard, &pos, NULL, &c)) {
        json_span args = get(c, "args"), expect = get(c, "expect");
        char *base = str(c, "base"), *principal = str(args, "principal"), *tool = str(args, "tool");
        char *arguments = raw(get(args, "arguments")), *returns = raw(get(c, "function_returns"));
        char *error = str(expect, "error"), *runs = raw(get(expect, "runs"));
        marshal_client *client = client_for(base ? base : url, token, 0);
        marshal_call call = {0};
        call.principal = principal, call.tool = tool, call.arguments_json = arguments;
        fake_tool fake = {0, is(get(c, "function_fails"), "true"), returns, arguments};
        marshal_reply reply = {0};
        char *result = NULL;
        marshal_status status = marshal_guard(client, &call, run_tool, &fake, &result, &reply);
        CHECK(fake.runs == atoi(runs));
        marshal_status want = !error ? MARSHAL_OK
                            : strcmp(error, "refused") == 0 ? MARSHAL_REFUSED
                            : strcmp(error, "pending") == 0 ? MARSHAL_PENDING
                            : strcmp(error, "unavailable") == 0 ? MARSHAL_UNAVAILABLE
                            : MARSHAL_TOOL_FAILED;
        CHECK(status == want);
        if (status == MARSHAL_OK) CHECK(result && equal(parse(result), get(expect, "returns")));
        else CHECK(!result);
        free(result);
        marshal_reply_clear(&reply);
        marshal_client_free(client);
        free(base), free(principal), free(tool), free(arguments), free(returns), free(error), free(runs);
        count++;
    }
    CHECK(count >= 5);
}

static size_t collect(char *data, size_t size, size_t n, void *out) {
    strncat(out, data, size * n < 31 ? size * n : 31);
    return size * n;
}

static void test_faults(json_span cases, const char *fault_url, const char *token) {
    json_span paths = get(get(cases, "faults"), "paths"), p;
    size_t pos = 0, count = 0;
    while (json_next(paths, &pos, NULL, &p)) {
        char *path = json_string(p), url[256];
        snprintf(url, sizeof url, "%s%s", fault_url, path);
        marshal_client *client = client_for(url, token, 2000);
        marshal_call call = {0};
        call.principal = "test/f", call.tool = "search", call.arguments_json = "{}";
        marshal_model_request request = {"test/f", "chat", NULL, 0, NULL, NULL};
        fake_tool fake = {0, 0, "1", NULL};
        char *result = NULL;
        CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_UNAVAILABLE);
        CHECK(marshal_check_result(client, &call, "1", NULL) == MARSHAL_UNAVAILABLE);
        CHECK(marshal_resolve_model(client, &request, NULL) == MARSHAL_UNAVAILABLE);
        CHECK(marshal_guard(client, &call, run_tool, &fake, &result, NULL) == MARSHAL_UNAVAILABLE);
        CHECK(fake.runs == 0 && !result);
        marshal_client_free(client);
        free(path);
        count++;
    }
    CHECK(count >= 14);
    char url[256], followed[32] = "";
    snprintf(url, sizeof url, "%s/redirected", fault_url);
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)followed);
    CHECK(curl_easy_perform(curl) == CURLE_OK && strcmp(followed, "0") == 0);
    curl_easy_cleanup(curl);
}

static void test_construction(json_span cases) {
    json_span construction = get(cases, "construction");
    const char *keys[] = {"accepted", "refused"};
    for (int k = 0; k < 2; k++) {
        json_span item;
        size_t pos = 0, i = 0;
        while (json_next(get(construction, keys[k]), &pos, NULL, &item)) {
            /* "" is a legal case; json_string gives it back as an empty string. */
            char *address = json_string(item);
            CHECK(address);
            marshal_options options = {0};
            options.base_url = address, options.token = "t";
            marshal_client *client;
            marshal_status status = marshal_client_new(&options, &client);
            if (status != (k ? MARSHAL_INVALID : MARSHAL_OK)) fprintf(stderr, "address %s\n", address);
            CHECK(status == (k ? MARSHAL_INVALID : MARSHAL_OK));
            marshal_client_free(client);
            if (k && i < 2) {
                options.allow_insecure_http = 1;
                CHECK(marshal_client_new(&options, &client) == MARSHAL_OK);
                marshal_client_free(client);
            }
            free(address);
            i++;
        }
        CHECK(i >= 4);
    }
}

/* ---- what the cases don't reach ------------------------------------------ */

#define ALLOW "{\"decision\":\"allow\",\"reason\":\"ok\",\"result\":1,\"model\":\"m\"}"

static stub_step always(stub *s, const char *path, int before, const char **body) {
    (void)path, (void)before;
    *body = s->data;
    return STUB_CLOSE;
}

static stub_step no_reports(stub *s, const char *path, int before, const char **body) {
    (void)s, (void)before;
    *body = ALLOW;
    return strcmp(path, "/v1/tools/outcome") == 0 ? STUB_DROP : STUB_CLOSE;
}

static stub_step bad_result(stub *s, const char *path, int before, const char **body) {
    (void)before;
    *body = strcmp(path, "/v1/tools/result") == 0 ? s->data : ALLOW;
    return STUB_CLOSE;
}

/* The second request arrives on the kept connection and gets no reply. */
static stub_step lose_second(stub *s, const char *path, int before, const char **body) {
    (void)s, (void)path;
    *body = ALLOW;
    return before == 1 ? STUB_DROP : STUB_KEEP;
}

static marshal_call a_call(void) {
    marshal_call call = {0};
    call.principal = "test/a", call.tool = "t", call.arguments_json = "{}";
    return call;
}

static void count_report(void *ctx, const marshal_reply *reply) {
    CHECK(reply->status == MARSHAL_UNAVAILABLE && reply->reason);
    ++*(int *)ctx;
}

static void test_reports_and_results(void) {
    stub *s = stub_start(no_reports, NULL);
    int heard = 0;
    marshal_options options = {0};
    options.base_url = s->url, options.token = "made-up-test-token";
    options.on_report_error = count_report, options.report_ctx = &heard;
    marshal_client *client;
    CHECK(marshal_client_new(&options, &client) == MARSHAL_OK);
    marshal_call call = a_call();
    fake_tool fake = {0, 0, "5", NULL};
    char *result = NULL;
    CHECK(marshal_guard(client, &call, run_tool, &fake, &result, NULL) == MARSHAL_OK);
    CHECK(fake.runs == 1 && heard == 1 && strcmp(result, "1") == 0 && s->requests == 3);
    free(result);
    marshal_client_free(client);

    /* Refused, no result, and a result that is not JSON: withheld, and it says the tool ran. */
    const char *replies[] = {"{\"decision\":\"deny\",\"reason\":\"secret in it\"}", "{\"decision\":\"allow\"}", ALLOW};
    const char *returns[] = {"5", "5", "not JSON"};
    for (int i = 0; i < 3; i++) {
        s = stub_start(bad_result, replies[i]);
        client = client_for(s->url, "t", 0);
        marshal_reply reply = {0};
        fake = (fake_tool){0, 0, returns[i], NULL};
        CHECK(marshal_guard(client, &call, run_tool, &fake, &result, &reply) == MARSHAL_WITHHELD);
        CHECK(fake.runs == 1 && !result && strstr(reply.reason, "already ran"));
        marshal_reply_clear(&reply);
        marshal_client_free(client);
    }
}

static void test_strict_replies(void) {
    static const char *const replies[] = {
        "{\"decision\":\"deny\",\"decision\":\"allow\"}",
        "{\"decision\":\"allow\",\"decision\":\"deny\"}",
        "{\"decision\":\"allow\",\"decisio\\u006e\":\"deny\"}",
        "[\"allow\"]",
        "{\"decision\":\"allow\"}x",
        "{\"decision\":\"allow\\u0000\"}",
        "{\"decision\":\"allow\",\"n\":NaN}",
        "{\"decision\":\"allow\",}",
        "{\"Decision\":\"allow\"}",
        "{\"nested\":{\"decision\":\"allow\"}}",
        "{\"decision\":\"pending\"}",
    };
    marshal_call call = a_call();
    for (size_t i = 0; i < sizeof replies / sizeof *replies; i++) {
        stub *s = stub_start(always, replies[i]);
        marshal_client *client = client_for(s->url, "t", 0);
        marshal_status status = marshal_authorize(client, &call, NULL);
        if (status != MARSHAL_UNAVAILABLE) fprintf(stderr, "reply %s\n", replies[i]);
        CHECK(status == MARSHAL_UNAVAILABLE);
        marshal_client_free(client);
    }
    static const char *const models[] = {"{\"decision\":\"allow\",\"model\":\"\"}",
                                         "{\"decision\":\"allow\",\"model\":7}",
                                         "{\"decision\":\"allow\",\"model\":\"m\",\"fallbacks\":[1]}"};
    marshal_model_request request = {"test/a", "chat", NULL, 0, NULL, NULL};
    for (size_t i = 0; i < 3; i++) {
        stub *s = stub_start(always, models[i]);
        marshal_client *client = client_for(s->url, "t", 0);
        CHECK(marshal_resolve_model(client, &request, NULL) == MARSHAL_UNAVAILABLE);
        marshal_client_free(client);
    }
}

static void test_no_resend(void) {
    marshal_call call = a_call();
    marshal_model_call used = {"test/a", "m", NULL, 0, NULL};
    stub *s = stub_start(lose_second, NULL);
    marshal_client *client = client_for(s->url, "t", 0);
    /* A report uses the kept connection too, and is not sent again when lost there. */
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
    CHECK(marshal_report_usage(client, &used, 1, 1, NULL) == MARSHAL_UNAVAILABLE);
    CHECK(s->requests == 2);
    CHECK(marshal_report_usage(client, &used, 1, 1, NULL) == MARSHAL_OK);
    int connections = s->connections;
    CHECK(marshal_report_usage(client, &used, 1, 1, NULL) == MARSHAL_OK);
    CHECK(s->requests == 4 && s->connections == connections); /* reports reuse connections */
    marshal_client_free(client);

    /* A decision lost on a kept connection is asked once more, never twice. */
    s = stub_start(lose_second, NULL);
    client = client_for(s->url, "t", 0);
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
    CHECK(s->requests == 3 && s->connections == 2);
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
    CHECK(s->requests == 4 && s->connections == 2); /* reused */
    marshal_client_free(client);
}

static void test_no_resend_of_a_large_report(void) {
    static char arguments[40000];
    memset(arguments, 'x', sizeof arguments - 1);
    memcpy(arguments, "{\"q\":\"", 6);
    memcpy(arguments + sizeof arguments - 3, "\"}", 3);
    marshal_call call = a_call();
    stub *s = stub_start(lose_second, NULL);
    marshal_client *client = client_for(s->url, "t", 0);
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
    call.arguments_json = arguments;
    CHECK(marshal_report_tool(client, &call, 1, 1, NULL, NULL) == MARSHAL_UNAVAILABLE);
    CHECK(s->requests == 2);
    CHECK(marshal_report_tool(client, &call, 1, 1, NULL, NULL) == MARSHAL_OK && s->requests == 3);
    marshal_client_free(client);
}

/* ---- the token ----------------------------------------------------------- */

static int wiped;

static void saw_wipe(const char *secret, size_t len) {
    for (size_t i = 0; i < len; i++) CHECK(secret[i] == 0);
    wiped++;
}

static void test_token(void) {
    static const char token[] = "made-up-token-that-must-not-show";
    /* The server echoes the token back where text reaches the caller. */
    stub *s = stub_start(always, "{\"decision\":\"deny\",\"reason\":\"you sent made-up-token-that-must-not-show\"}");
    marshal_client *client = client_for(s->url, token, 0);
    marshal_call call = a_call();
    marshal_reply reply = {0};
    CHECK(marshal_authorize(client, &call, &reply) == MARSHAL_REFUSED);
    CHECK(reply.reason && !strstr(reply.reason, token) && strstr(reply.reason, "you sent ***"));
    char header[128];
    snprintf(header, sizeof header, "Authorization: Bearer %s\r\n", token);
    CHECK(strstr(s->first_head, header));
    marshal_reply_clear(&reply);
    marshal_wiped_hook = saw_wipe;
    marshal_client_free(client);
    marshal_wiped_hook = NULL;
    CHECK(wiped == 2); /* the header line and the redaction copy */

    const char *bad[] = {"", "two words", "line\r\nX-Injected: 1", "caf\xc3\xa9"};
    for (size_t i = 0; i < 4; i++) {
        marshal_options options = {0};
        options.base_url = "http://localhost:1", options.token = bad[i];
        CHECK(marshal_client_new(&options, &client) == MARSHAL_INVALID && !client);
    }
}

/* ---- inputs, transport, proxies, cancel, threads -------------------------- */

typedef struct {
    char body[4096];
    int posts;
} capture;

static marshal_status capture_post(void *ctx, const marshal_request *request, marshal_response *response) {
    capture *c = ctx;
    c->posts++;
    snprintf(c->body, sizeof c->body, "%s", request->body);
    response->http_status = 200;
    return marshal_response_append(response, ALLOW, strlen(ALLOW));
}

static void test_inputs(void) {
    capture seen = {{0}, 0};
    marshal_transport transport = {&seen, capture_post, NULL};
    marshal_client *client;
    CHECK(marshal_client_new_with_transport(&transport, &client) == MARSHAL_OK);
    marshal_call call = a_call();
    call.arguments_json = " {\"big\":123456789012345678901234567890,\"f\":0.1000,\"t\":\"\\u00e9 \xf0\x9f\x98\x80\"} ";
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
    CHECK(strcmp(seen.body, "{\"principal\":\"test/a\",\"tool\":\"t\",\"arguments\":{\"big\":123456789012345678901234567890,"
                            "\"f\":0.1000,\"t\":\"\\u00e9 \xf0\x9f\x98\x80\"}}") == 0);
    call.principal = "a\"\\\n\x01z";
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
    CHECK(strncmp(seen.body, "{\"principal\":\"a\\\"\\\\\\u000a\\u0001z\",", 30) == 0);

    CHECK(marshal_report_tool(client, &call, 0, 12.5, "not a type: a message", NULL) == MARSHAL_OK);
    CHECK(strstr(seen.body, "\"success\":false,\"latency_ms\":12.500,\"error\":\"Error\""));

    /* Nothing that could add a field of its own, or isn't JSON, is sent. */
    static const char *const bad[] = {"{},\"principal\":\"x\"", "{}}", "[1]", "1", "", "{\"a\":01}", "{\"a\":\"\xff\"}",
                                      "{\"a\":\"\\ud800\"}", "{'a':1}", NULL};
    int before = seen.posts;
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        marshal_call broken = a_call();
        broken.arguments_json = bad[i];
        fake_tool fake = {0, 0, "1", NULL};
        char *result = NULL;
        CHECK(marshal_guard(client, &broken, run_tool, &fake, &result, NULL) == MARSHAL_INVALID && !fake.runs);
    }
    call = a_call();
    call.principal = "caf\xe9";
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_INVALID);
    call.principal = NULL;
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_INVALID);
    char deep[200];
    memset(deep, '[', 99), memset(deep + 99, ']', 99), deep[198] = '\0';
    call = a_call();
    CHECK(marshal_check_result(client, &call, deep, NULL) == MARSHAL_INVALID);
    CHECK(seen.posts == before);
    marshal_client_free(client);

    marshal_response response = {0};
    char *big = calloc(1, MARSHAL_MAX_REPLY_BYTES);
    CHECK(marshal_response_append(&response, big, MARSHAL_MAX_REPLY_BYTES) == MARSHAL_OK);
    CHECK(marshal_response_append(&response, big, 1) == MARSHAL_UNAVAILABLE);
    free(big), free(response.body);
}

static void test_proxy(void) {
    /* A proxy from the environment would send this nowhere. */
    setenv("http_proxy", "http://127.0.0.1:1", 1);
    setenv("ALL_PROXY", "http://127.0.0.1:1", 1);
    stub *s = stub_start(always, ALLOW);
    marshal_client *client = client_for(s->url, "t", 0);
    marshal_call call = a_call();
    CHECK(marshal_authorize(client, &call, NULL) == MARSHAL_OK);
    marshal_client_free(client);
    unsetenv("http_proxy"), unsetenv("ALL_PROXY");

    marshal_options options = {0};
    options.base_url = s->url, options.token = "t", options.proxy = "http://proxy.example:3128";
    CHECK(marshal_client_new(&options, &client) == MARSHAL_INVALID);
    options.base_url = "https://marshal.example";
    CHECK(marshal_client_new(&options, &client) == MARSHAL_OK);
    marshal_client_free(client);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int after_300ms(void *started) { return now() - *(double *)started > 0.3; }

static void test_cancel(const char *fault_url, const char *token) {
    char url[256];
    snprintf(url, sizeof url, "%s/slow", fault_url);
    marshal_client *client = client_for(url, token, 10000);
    marshal_call call = a_call();
    double started = now();
    call.cancelled = after_300ms, call.cancel_ctx = &started;
    fake_tool fake = {0, 0, "1", NULL};
    char *result = NULL;
    CHECK(marshal_guard(client, &call, run_tool, &fake, &result, NULL) == MARSHAL_UNAVAILABLE);
    CHECK(!fake.runs && now() - started < 3);
    marshal_client_free(client);
}

typedef struct {
    marshal_client *client;
    int number;
} worker;

static void *work(void *arg) {
    worker *w = arg;
    char principal[32], arguments[64];
    snprintf(principal, sizeof principal, "test/c%d", w->number);
    for (int i = 0; i < 10; i++) {
        snprintf(arguments, sizeof arguments, "{\"q\":\"%d-%d\"}", w->number, i);
        marshal_call call = a_call();
        call.principal = principal, call.tool = "search", call.arguments_json = arguments;
        fake_tool fake = {0, 0, arguments, arguments};
        char *result = NULL;
        CHECK(marshal_guard(w->client, &call, run_tool, &fake, &result, NULL) == MARSHAL_OK);
        CHECK(fake.runs == 1 && equal(parse(result), parse(arguments)));
        free(result);
    }
    return NULL;
}

static atomic_int refused_reports;

static void refused_report(void *ctx, const marshal_reply *reply) {
    (void)ctx;
    fprintf(stderr, "report refused: %s\n", reply->reason ? reply->reason : "");
    atomic_fetch_add(&refused_reports, 1);
}

static void test_threads(const char *url, const char *token) {
    marshal_options options = {0};
    options.base_url = url, options.token = token, options.on_report_error = refused_report;
    marshal_client *client;
    CHECK(marshal_client_new(&options, &client) == MARSHAL_OK);
    pthread_t threads[24];
    worker workers[24];
    for (int i = 0; i < 24; i++) {
        workers[i] = (worker){client, i};
        CHECK(pthread_create(&threads[i], NULL, work, &workers[i]) == 0);
    }
    for (int i = 0; i < 24; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    /* A failed tool's report carries an error type. */
    marshal_call call = a_call();
    call.tool = "search", call.run_id = "run-1";
    fake_tool fake = {0, 1, NULL, NULL};
    char *result = NULL;
    CHECK(marshal_guard(client, &call, run_tool, &fake, &result, NULL) == MARSHAL_TOOL_FAILED);
    CHECK(atomic_load(&refused_reports) == 0);
    marshal_client_free(client);
}

int main(void) {
    CHECK(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK);
    servers s = servers_start();
    char *text = read_file(CASES_DIR "/cases.json");
    json_span cases = parse(text), info = parse(s.line);
    char *url = str(info, "url"), *token = str(info, "token"), *fault_url = str(info, "fault_url");

    test_calls(cases, url, token);
    test_guard(cases, url, token);
    test_faults(cases, fault_url, token);
    test_construction(cases);
    test_reports_and_results();
    test_strict_replies();
    test_no_resend();
    test_no_resend_of_a_large_report();
    test_token();
    test_inputs();
    test_proxy();
    test_cancel(fault_url, token);
    test_threads(url, token);

    free(url), free(token), free(fault_url), free(text);
    servers_stop(&s);
    curl_global_cleanup();
    puts("C client: all tests passed");
    return 0;
}
