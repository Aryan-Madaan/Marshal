#include "json.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    const unsigned char *p, *end;
} reader;

static void space(reader *r) {
    while (r->p < r->end && (*r->p == ' ' || *r->p == '\t' || *r->p == '\n' || *r->p == '\r')) r->p++;
}

static int eat(reader *r, char c) {
    if (r->p >= r->end || *r->p != (unsigned char)c) return 0;
    r->p++;
    return 1;
}

static int hex4(reader *r, unsigned *out) {
    unsigned value = 0;
    if (r->end - r->p < 4) return 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = *r->p++;
        unsigned digit;
        if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a') + 10;
        else if (c >= 'A' && c <= 'F') digit = (unsigned)(c - 'A') + 10;
        else return 0;
        value = value * 16 + digit;
    }
    *out = value;
    return 1;
}

/* One code point of a string's body, or -1 if it is malformed. */
static long code_point(reader *r) {
    if (r->p >= r->end) return -1;
    unsigned char c = *r->p++;
    if (c < 0x20) return -1;
    if (c == '\\') {
        if (r->p >= r->end) return -1;
        unsigned high, low;
        switch (*r->p++) {
        case '"': return '"';
        case '\\': return '\\';
        case '/': return '/';
        case 'b': return '\b';
        case 'f': return '\f';
        case 'n': return '\n';
        case 'r': return '\r';
        case 't': return '\t';
        case 'u': break;
        default: return -1;
        }
        if (!hex4(r, &high)) return -1;
        if (high >= 0xDC00 && high <= 0xDFFF) return -1;
        if (high < 0xD800 || high > 0xDBFF) return (long)high;
        if (!eat(r, '\\') || !eat(r, 'u') || !hex4(r, &low) || low < 0xDC00 || low > 0xDFFF) return -1;
        return 0x10000L + (long)((high - 0xD800) << 10) + (long)(low - 0xDC00);
    }
    if (c < 0x80) return c;
    int more;
    long value, least;
    if (c >= 0xC2 && c <= 0xDF) more = 1, value = c & 0x1F, least = 0x80;
    else if (c >= 0xE0 && c <= 0xEF) more = 2, value = c & 0x0F, least = 0x800;
    else if (c >= 0xF0 && c <= 0xF4) more = 3, value = c & 0x07, least = 0x10000;
    else return -1;
    while (more--) {
        if (r->p >= r->end || (*r->p & 0xC0) != 0x80) return -1;
        value = (value << 6) | (*r->p++ & 0x3F);
    }
    if (value < least || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) return -1;
    return value;
}

static int string(reader *r) {
    if (!eat(r, '"')) return 0;
    while (r->p < r->end && *r->p != '"') {
        if (code_point(r) < 0) return 0;
    }
    return eat(r, '"');
}

static int digits(reader *r) {
    const unsigned char *start = r->p;
    while (r->p < r->end && *r->p >= '0' && *r->p <= '9') r->p++;
    return r->p > start;
}

static int number(reader *r) {
    eat(r, '-');
    if (!eat(r, '0') && !digits(r)) return 0;
    if (eat(r, '.') && !digits(r)) return 0;
    if (eat(r, 'e') || eat(r, 'E')) {
        if (!eat(r, '+')) eat(r, '-');
        if (!digits(r)) return 0;
    }
    return 1;
}

static int word(reader *r, const char *text) {
    size_t n = strlen(text);
    if ((size_t)(r->end - r->p) < n || memcmp(r->p, text, n) != 0) return 0;
    r->p += n;
    return 1;
}

/* Recursion is bounded by JSON_MAX_DEPTH. */
static int value(reader *r, int depth) {
    if (r->p >= r->end) return 0;
    unsigned char c = *r->p;
    if (c == '"') return string(r);
    if (c == 't') return word(r, "true");
    if (c == 'f') return word(r, "false");
    if (c == 'n') return word(r, "null");
    if (c != '{' && c != '[') return number(r);
    if (depth >= JSON_MAX_DEPTH) return 0;
    char close = c == '{' ? '}' : ']';
    r->p++;
    space(r);
    if (eat(r, close)) return 1;
    do {
        space(r);
        if (close == '}') {
            if (!string(r)) return 0;
            space(r);
            if (!eat(r, ':')) return 0;
            space(r);
        }
        if (!value(r, depth + 1)) return 0;
        space(r);
    } while (eat(r, ','));
    return eat(r, close);
}

int json_parse(const char *text, size_t len, json_span *out) {
    if (!text || len > JSON_MAX_BYTES) return 0;
    reader r = {(const unsigned char *)text, (const unsigned char *)text + len};
    space(&r);
    const unsigned char *start = r.p;
    if (!value(&r, 0)) return 0;
    out->p = (const char *)start;
    out->n = (size_t)(r.p - start);
    space(&r);
    return r.p == r.end;
}

int json_next(json_span container, size_t *pos, json_span *key, json_span *out) {
    if (container.n < 2 || (container.p[0] != '{' && container.p[0] != '[')) return 0;
    const unsigned char *base = (const unsigned char *)container.p;
    reader r = {base + (*pos ? *pos : 1), base + container.n - 1};
    space(&r);
    if (*pos && !eat(&r, ',')) return 0;
    space(&r);
    if (r.p >= r.end) return 0;
    if (container.p[0] == '{') {
        const unsigned char *start = r.p;
        if (!string(&r)) return 0;
        if (key) *key = (json_span){(const char *)start, (size_t)(r.p - start)};
        space(&r);
        if (!eat(&r, ':')) return 0;
        space(&r);
    }
    const unsigned char *start = r.p;
    if (!value(&r, 0)) return 0;
    *out = (json_span){(const char *)start, (size_t)(r.p - start)};
    *pos = (size_t)(r.p - base);
    return 1;
}

static char *put_utf8(char *to, long c) {
    if (c < 0x80) {
        *to++ = (char)c;
    } else if (c < 0x800) {
        *to++ = (char)(0xC0 | (c >> 6));
        *to++ = (char)(0x80 | (c & 0x3F));
    } else if (c < 0x10000) {
        *to++ = (char)(0xE0 | (c >> 12));
        *to++ = (char)(0x80 | ((c >> 6) & 0x3F));
        *to++ = (char)(0x80 | (c & 0x3F));
    } else {
        *to++ = (char)(0xF0 | (c >> 18));
        *to++ = (char)(0x80 | ((c >> 12) & 0x3F));
        *to++ = (char)(0x80 | ((c >> 6) & 0x3F));
        *to++ = (char)(0x80 | (c & 0x3F));
    }
    return to;
}

char *json_string(json_span v) {
    if (v.n < 2 || v.p[0] != '"') return NULL;
    /* Decoding never makes a string longer. */
    char *text = malloc(v.n - 1), *to = text;
    if (!text) return NULL;
    reader r = {(const unsigned char *)v.p + 1, (const unsigned char *)v.p + v.n - 1};
    while (r.p < r.end) {
        long c = code_point(&r);
        if (c <= 0) {
            free(text);
            return NULL;
        }
        to = put_utf8(to, c);
    }
    *to = '\0';
    return text;
}
