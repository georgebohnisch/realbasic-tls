#include "MacEntropyTransport.h"
#include "ostls_entropy.h"
#include <string.h>

static int configured(void *unused)
{
    (void)unused;
    return 1; /* Selection only: not a claim of approved entropy. */
}

RFHTTP *RBTLS_MacEntropyNewHTTP(void)
{
    return RF_HTTPNew(RBTLS_ClassicHTTPTransport(),configured,0);
}

RFRaw *RBTLS_MacEntropyNewRaw(void)
{
    return RF_RawNew(CTM_Engine(),(void *)RBTLS_ClassicRawProvider(),configured,0);
}

void RBTLS_MacEntropyStir(void)
{
    /* This is the stock source collection on the plugin's existing
     * application-thread Timer, not an interception of the event queue. */
    OSTLS_CollectEntropy();
}

#ifdef REALBASIC_TLS_PRIVATE_MACENTROPY_VM
int RBTLS_MacEntropyFixtureRawRoute(const char *address,unsigned port,const RFName *name)
{
    if(!name||name->malformed||!address)return CT_BAD_ARGUMENT;
    return port==24443u && !strcmp(address,"10.0.2.2") &&
           !strcmp(name->bytes,RBTLS_PAIRED_QEMU_FIXTURE_DNS) ? CT_OK : CT_BAD_ARGUMENT;
}
#endif
