/* Hostile replies and arguments. With libFuzzer if the compiler has it
 * (-DMARSHAL_LIBFUZZER=ON); otherwise: fuzz_json [seconds] [seed]. */
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "internal.h"
#include "json.h"

typedef struct {
    const uint8_t *data;
    size_t size;
} input;

static marshal_status replay(void *ctx, const marshal_request *request, marshal_response *response) {
    const input *in = ctx;
    json_span sent;
    /* Whatever was passed in, what would go on the wire is one JSON value. */
    if (!json_parse(request->body, request->body_len, &sent) && request->body_len <= JSON_MAX_BYTES) abort();
    response->http_status = 200;
    return marshal_response_append(response, in->data, in->size);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    input in = {data, size};
    marshal_transport transport = {&in, replay, NULL};
    marshal_client *client;
    if (marshal_client_new_with_transport(&transport, &client) != MARSHAL_OK) abort();
    marshal_call call = {0};
    call.principal = "a", call.tool = "t", call.arguments_json = "{}";
    marshal_model_request model = {"a", "chat", NULL, 0, NULL, NULL};
    marshal_reply reply = {0};
    marshal_authorize(client, &call, &reply);
    marshal_reply_clear(&reply);
    if (marshal_check_result(client, &call, "null", &reply) == MARSHAL_OK) {
        json_span value; /* what is handed back is JSON too */
        if (!json_parse(reply.result_json, strlen(reply.result_json), &value)) abort();
    }
    marshal_reply_clear(&reply);
    marshal_resolve_model(client, &model, &reply);
    marshal_reply_clear(&reply);
    /* The same bytes as the caller's text. */
    char *text = malloc(size + 1);
    if (!text) abort();
    memcpy(text, data, size);
    text[size] = '\0';
    call.arguments_json = text, call.principal = text, call.context_json = text;
    marshal_authorize(client, &call, NULL);
    marshal_check_result(client, &call, text, NULL);
    free(text);
    marshal_client_free(client);
    return 0;
}

#ifndef MARSHAL_LIBFUZZER
static const char *const seeds[] = {
    "{\"decision\":\"allow\",\"reason\":\"ok\",\"result\":{\"n\":[1,-2.5e+3,true,false,null]}}",
    "{\"decision\":\"pending\",\"approval_id\":\"ap-1\",\"reason\":\"\\u20b9 \\ud83d\\ude00 \\\"\\\\\\n\"}",
    "{\"decision\":\"allow\",\"model\":\"small\",\"fallbacks\":[\"tiny\",\"\xc3\xa9\xe2\x82\xb9\xf0\x9f\x98\x80\"]}",
    "{\"decision\":\"deny\",\"result\":[[[[[[{}]]]]]],\"x\":\"\"}",
};
static const char *const words[] = {"{", "}", "[", "]", "\"", ":", ",", "\\u", "d800", "\\", "allow", "decision",
                                    "result", "model", "fallbacks", "null", "1e9", "-", ".", "\xf0", "\x80", ""};

static uint64_t state;
static size_t below(size_t n) {
    state ^= state << 13, state ^= state >> 7, state ^= state << 17;
    return n ? (size_t)(state % n) : 0;
}

int main(int argc, char **argv) {
    double seconds = argc > 1 ? atof(argv[1]) : 60;
    state = argc > 2 ? strtoull(argv[2], NULL, 10) : (uint64_t)time(NULL);
    state |= 1;
    printf("fuzz_json: seed %llu, %.0f s\n", (unsigned long long)state, seconds);
    static uint8_t buffer[4096];
    size_t size = 0;
    unsigned long long runs = 0;
    for (time_t stop = time(NULL) + (time_t)seconds; time(NULL) < stop;) {
        for (int batch = 0; batch < 256; batch++, runs++) {
            if (!size || !below(8)) {
                const char *seed = seeds[below(sizeof seeds / sizeof *seeds)];
                size = strlen(seed);
                memcpy(buffer, seed, size);
            }
            for (size_t changes = 1 + below(4); changes; changes--) {
                size_t at = below(size + 1);
                switch (below(5)) {
                case 0:
                    if (size) buffer[below(size)] ^= (uint8_t)(1u << below(8));
                    break;
                case 1:
                    if (size) buffer[below(size)] = (uint8_t)below(256);
                    break;
                case 2: {
                    const char *word = words[below(sizeof words / sizeof *words)];
                    size_t n = strlen(word);
                    if (size + n > sizeof buffer) break;
                    memmove(buffer + at + n, buffer + at, size - at);
                    memcpy(buffer + at, word, n);
                    size += n;
                    break;
                }
                case 3: {
                    size_t n = below(size - at + 1);
                    memmove(buffer + at, buffer + at + n, size - at - n);
                    size -= n;
                    break;
                }
                default: { /* repeat a piece, which is how nesting gets deep */
                    size_t n = below(size - at + 1);
                    if (size + n > sizeof buffer) break;
                    memmove(buffer + at + n, buffer + at, size - at);
                    size += n;
                }
                }
            }
            /* An exact-size copy, so reading one byte too far is caught. */
            uint8_t *copy = malloc(size ? size : 1);
            if (!copy) abort();
            memcpy(copy, buffer, size);
            LLVMFuzzerTestOneInput(copy, size);
            free(copy);
        }
    }
    printf("fuzz_json: %llu inputs, no failures\n", runs);
    return 0;
}
#endif
