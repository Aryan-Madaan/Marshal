/* A small strict JSON reader: validates, then walks. It builds no tree. */
#ifndef MARSHAL_JSON_H
#define MARSHAL_JSON_H

#include <stddef.h>

#define JSON_MAX_BYTES (1024 * 1024)
#define JSON_MAX_DEPTH 64

/* A value inside a document that json_parse() accepted. */
typedef struct {
    const char *p;
    size_t n;
} json_span;

/* 1 if text is exactly one JSON value: valid UTF-8, no lone surrogates, within
 * the limits. *value is that value without the surrounding space. */
int json_parse(const char *text, size_t len, json_span *value);

/* Walks an object or array. Start with *pos = 0; returns 0 when done. key is
 * set for objects only (the string as written, quotes included). */
int json_next(json_span container, size_t *pos, json_span *key, json_span *value);

/* A string's text, decoded and NUL-terminated; free() it. NULL if the value is
 * not a string, holds a NUL, or memory runs out. */
char *json_string(json_span value);

#endif
