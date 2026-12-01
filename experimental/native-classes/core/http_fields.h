#ifndef RBTLS_HTTP_FIELDS_H
#define RBTLS_HTTP_FIELDS_H
#include <stddef.h>
typedef int (*RBTLSHeaderSink)(void *,const char *,size_t,const char *,size_t);
#define RBTLS_FIELDS_INVALID (-1)
#define RBTLS_FIELDS_NO_MEMORY (-2)
#define RBTLS_FIELDS_SINK_FAILED (-3)
/* Matched to the complete validated HA response header byte span (CRLF
 * after each field, no status line or blank terminator). First duplicate
 * wins (case-insensitively); skips Set-Cookie; trims only SP/HTAB. Does
 * not retain bytes beyond the synchronous call or save them globally.
 * Sink failures may emit a prefix; caller discards partial output. */
int RBTLSVisitHeaders(const char *,size_t,RBTLSHeaderSink,void *);
#endif
