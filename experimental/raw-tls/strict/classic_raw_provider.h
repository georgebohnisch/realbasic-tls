#ifndef RBTLS_CLASSIC_RAW_PROVIDER_H
#define RBTLS_CLASSIC_RAW_PROVIDER_H

#include "mactls_raw_backend.h"
#include "rbtls_strict_policy.h"

/* Internal experimental build API, never a REALbasic global. A missing
 * trusted source means the native provider remains unavailable. Register
 * once before any sockets; its context must outlive all transactions. */
int RBTLS_RegisterTrustedClassicSeed(RBTLSFillSeed,void *);
const CTMacTLSProvider *RBTLS_ClassicRawProvider(void);

#endif
