#ifndef RBTLS_CLASSIC_SHARED_PROVIDER_H
#define RBTLS_CLASSIC_SHARED_PROVIDER_H

#if defined(REALBASIC_TLS_PAIRED_QEMU_FIXTURE_ROUTE) && \
    (!defined(REALBASIC_TLS_EXPERIMENTAL_PAIRED) || \
     !defined(REALBASIC_TLS_PAIRED_TEST_HOST) || \
     defined(REALBASIC_TLS_PAIRED_PUBLIC_CANDIDATE))
#error The fixed QEMU fixture route is private-only and requires TEST_HOST.
#endif

#ifdef REALBASIC_TLS_PAIRED_QEMU_FIXTURE_ROUTE
#define RBTLS_PAIRED_QEMU_FIXTURE_DNS "rbtls.local.test"
#endif

#include "classic_raw_provider.h"
#include "https_adapter.h"

#ifdef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
#if !defined(REALBASIC_TLS_EXPERIMENTAL_PAIRED) || defined(REALBASIC_TLS_PAIRED_LAB_SEED)
#error The macEntropy candidate needs paired transport and excludes lab seed registration.
#endif
#ifdef REALBASIC_TLS_PRIVATE_MACENTROPY_VM
#if !defined(REALBASIC_TLS_PAIRED_QEMU_FIXTURE_ROUTE) || !defined(REALBASIC_TLS_PAIRED_LAB_TRUST)
#error The private macEntropy VM candidate must use the isolated fixture route and trust.
#endif
#elif defined(REALBASIC_TLS_PAIRED_QEMU_FIXTURE_ROUTE) || defined(REALBASIC_TLS_PAIRED_LAB_TRUST)
#error The macEntropy candidate without the private VM opt-in cannot include fixture route or trust.
#endif
#endif

/* Private build-time HTTP policy. It shares the strict raw provider's
 * OT lease and seed registration, while requiring HTTP/1.1 profile. */
const HATransportPolicy *RBTLS_ClassicHTTPTransport(void);

#endif
