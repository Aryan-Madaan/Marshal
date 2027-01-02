#ifndef MARSHAL_INTERNAL_H
#define MARSHAL_INTERNAL_H

#include "marshal.h"

/* The libcurl transport. Returns MARSHAL_INVALID for a setup it refuses. */
marshal_status marshal_curl_transport(const marshal_options *options, marshal_transport *out);

/* Overwrites a secret in a way the compiler may not drop, then frees it. */
void marshal_wipe_free(char *secret, size_t len);

#ifdef MARSHAL_TEST_HOOKS
/* Sees a wiped secret just before it is freed. */
extern void (*marshal_wiped_hook)(const char *secret, size_t len);
#endif

#endif
