/* Opt-in for one separately reviewed candidate. Never a fallback. */
#ifndef RBTLS_MACENTROPY_TRANSPORT_H
#define RBTLS_MACENTROPY_TRANSPORT_H
#if !defined(REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE) || \
    !defined(REALBASIC_TLS_PRIVATE_NATIVE_SOCKET_BINDING) || \
    defined(REALBASIC_TLS_PRIVATE_NATIVE_LAB_WIRE)
#error Select the explicit paired macEntropy candidate, not the baseline or seed lab.
#endif
#include "classic_shared_provider.h"
#include "facade.h"

RFHTTP *RBTLS_MacEntropyNewHTTP(void);
RFRaw *RBTLS_MacEntropyNewRaw(void);
void RBTLS_MacEntropyStir(void);
#ifdef REALBASIC_TLS_PRIVATE_MACENTROPY_VM
int RBTLS_MacEntropyFixtureRawRoute(const char *,unsigned,const RFName *);
#endif
#endif
