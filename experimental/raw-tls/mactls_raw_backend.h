#ifndef REALBASIC_TLS_MACTLS_RAW_BACKEND_H
#define REALBASIC_TLS_MACTLS_RAW_BACKEND_H

#include "raw_client.h"
#include "ostls_async.h"

/* Trusted native build plumbing, never caller-selectable at runtime.
 * The current pinned macTLS build does NOT meet this contract. */
enum {
 CTM_RAW_PROFILE = 1, CTM_STRICT_DNS = 2, CTM_TLS12_AND_AEAD = 4,
 CTM_NO_RESUMPTION = 8, CTM_APPROVED_ENTROPY = 16,
 CTM_REQUIRED_POLICY = 31,
 CTM_MACENTROPY_CANDIDATE = 32,
 CTM_MACENTROPY_POLICY = 47
};

typedef struct {
 unsigned policy;
 void *context;
 /* A successful acquire must keep Open Transport available until release.
  * Release occurs only after the owned connection has been disposed. */
 int (*acquire)(void *context);
 void (*release)(void *context);
 /* Make a specifically RAW_NO_ALPN connection. On failure, leave *out
  * NULL or return an owned partially constructed handle to be disposed.
  * Apply entropy, DNS identity and TLS policy before any wire activity. */
 OSErr (*new_raw)(void *context, OSTLSConnection **out, const OSTLSConfig *cfg);
 /* Recheck that Open means an authenticated, allowed, nonresumed raw
  * session with no ALPN selected and the requested DNS identity. */
 int (*check_open)(void *context, OSTLSConnection *conn,
                   const char *verified_name);
} CTMacTLSProvider;

/* Set up CTStream with this ops table and an immutable CTMacTLSProvider
 * which outlives the stream. An incomplete provider fails before I/O.
 * There is intentionally no permissive provider for unmodified macTLS. */
const CTEngine *CTM_Engine(void);

#endif
