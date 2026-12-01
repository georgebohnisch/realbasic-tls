#ifndef ORIGINAL_HTTPS_ADAPTER_H
#define ORIGINAL_HTTPS_ADAPTER_H
#include "ostls_async.h"
#define HA_LIMIT 65536UL
#define HA_HEADERS 8192UL
#define HA_REQUEST_BODY 65536UL
#define HA_REQUEST_HEADERS 2048UL
#define HA_CONTENT_TYPE 255UL
#define HA_CHUNK_LINE 1024UL
#define HA_CHUNK_TRAILERS 8192UL
#define HA_CHUNK_WIRE (HA_LIMIT + 262144UL)
#define HA_CHUNK_READ 2048UL
typedef enum { HA_IDLE, HA_CONNECT, HA_SEND, HA_READ, HA_DONE, HA_FAILED } HAPhase;
/* Internal transport contract, never selected by BASIC. create either returns
 * a usable handle (also on partial failure, to be destroyed by caller) or NULL.
 * check_open verifies authenticated profile and the original DNS name.
 * dispose must dispose the endpoint before relinquishing any provider lease. */
typedef struct {
    OSErr (*create)(OSTLSConnection **out, const OSTLSConfig *cfg);
    int (*check_open)(OSTLSConnection *tls, const char *name);
    void (*dispose)(OSTLSConnection *tls);
} HATransportPolicy;
typedef struct {
    OSTLSConnection *tls;
    const HATransportPolicy *policy;
    char verified_name[254];
    HAPhase phase;
    int error, http_status, is_head;
    OSTLSDiagnostics diagnostic;
    unsigned long started, timeout, sent, request_len, used, header_end, expected;
    int chunk_state, chunk_cr;
    unsigned long chunk_left, chunk_line_len, chunk_wire, chunk_trailer_bytes;
    unsigned char chunk_line[HA_CHUNK_LINE], chunk_read[HA_CHUNK_READ];
    char request[1536 + HA_REQUEST_HEADERS + HA_CONTENT_TYPE + HA_REQUEST_BODY];
    unsigned char response[HA_LIMIT + HA_HEADERS + 1];
} HAClient;
/* Initialize once before use; never initialize a live object. */
void HA_Init(HAClient *c);
/* tick60 is caller's monotonically advancing 32-bit 60Hz TickCount. */
int HA_Begin(HAClient *c, const char *host, const char *path, unsigned long tick60);
/* headers: allowlisted CRLF-terminated lines, not including final blank line.
 * Length counts wire bytes; bodies only accepted for POST, PUT and PATCH. */
int HA_BeginRequest(HAClient *c, const char *method, const char *host,
                    const char *path, const char *headers,
                    const char *content_type, const void *body,
                    unsigned long body_len, unsigned long tick60);
int HA_BeginRequestWithTransport(HAClient *c, const HATransportPolicy *policy,
                    const char *method, const char *host, const char *path,
                    const char *headers, const char *content_type,
                    const void *body, unsigned long body_len,
                    unsigned long tick60);
HAPhase HA_Poll(HAClient *c, unsigned long tick60);
void HA_Cancel(HAClient *c);
/* Body is available ONLY at HA_DONE. No redirects or credentials. */
const unsigned char *HA_ResponseHeaders(const HAClient *c, unsigned long *len);
const unsigned char *HA_Body(const HAClient *c, unsigned long *len);
#endif
