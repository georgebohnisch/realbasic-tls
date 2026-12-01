/* Generated strict macTLS inputs are mandatory. The default requires an
 * independently trusted seed; the explicit candidate uses upstream macEntropy.
 * This paired target replaces (never co-links) the raw-only provider. */
#ifdef REALBASIC_TLS_EXPERIMENTAL_PAIRED
#ifdef REALBASIC_TLS_EXPERIMENTAL_LIVE_RAW
#error Select only the shared or the raw-only native provider.
#endif
#if defined(REALBASIC_TLS_RAW_FIXTURE) || defined(REALBASIC_TLS_HTTP_FIXTURE)
#error The live Classic provider cannot coexist with a fixture target.
#endif
#include <OpenTransport.h>
#include <string.h>
#include "classic_shared_provider.h"
#include "ot_context_owner.h"
#ifndef RBTLS_STRICT_STAGED
#error Compile the Classic raw provider only against the generated strict vendor overlay.
#endif

extern OSErr OSTLS_SetOTContext(void *);
extern void *OSTLS_GetOTContext(void);
extern void OSTLS_LibTerm(void);

typedef struct {
 RBTLSOTOwner owner;
 RBTLSFillSeed seed;
 void *seed_context;
} ClassicShared;

static ClassicShared state;

static int ot_init(void *opaque,void **out)
{
 OTClientContextPtr ctx=NULL;
 OSStatus rc;
 (void)opaque;
 *out=NULL;
 if(OSTLS_GetOTContext())return RBTLS_OT_BUSY;
 rc=InitOpenTransportInContext(kInitOTForExtensionMask,&ctx);
 *out=ctx;return (int)rc;
}

static int ot_attach(void *opaque,void *ctx)
{
 (void)opaque;
 if(OSTLS_GetOTContext())return RBTLS_OT_BUSY;
 return (int)OSTLS_SetOTContext(ctx);
}

static void ot_detach(void *opaque,void *ctx)
{
 (void)opaque;
 if(OSTLS_GetOTContext()==ctx)OSTLS_LibTerm();
}

static void ot_close(void *opaque,void *ctx)
{
 (void)opaque;
 CloseOpenTransportInContext((OTClientContextPtr)ctx);
}

static const RBTLSOTLifecycle lifecycle={ot_init,ot_attach,ot_detach,ot_close};

static int acquire(void *context)
{
 ClassicShared *s=(ClassicShared *)context;
#ifndef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
 if(!s->seed)return CT_ENGINE_UNAVAILABLE;
#endif
 if(s->owner.refs&&OSTLS_GetOTContext()!=s->owner.ctx)return CT_ENGINE_CONTRACT;
 return RBTLS_OTAcquire(&s->owner,&lifecycle,NULL);
}

static void release(void *context)
{
 ClassicShared *s=(ClassicShared *)context;
 (void)RBTLS_OTRelease(&s->owner,&lifecycle,NULL);
}

static OSErr new_profile(void *context,OSTLSConnection **out,const OSTLSConfig *cfg,int profile)
{
 ClassicShared *s=(ClassicShared *)context;
 OSErr rc;
 *out=NULL;
 if(
#ifndef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
    !s->seed||
#endif
    !s->owner.refs||OSTLS_GetOTContext()!=s->owner.ctx)
  return (OSErr)kOSTLSAsync_EntropyFail;
 rc=OSTLS_New(out,cfg);
 if(!rc && !*out)return (OSErr)CT_ENGINE_CONTRACT;
 if(!rc)rc=OSTLS_ConfigureStrict(*out,profile,s->seed,s->seed_context);
 /* The profile adapter disposes *out even on ConfigureStrict failure. */
 return rc;
}

static OSErr new_raw(void *context,OSTLSConnection **out,const OSTLSConfig *cfg)
{
 return new_profile(context,out,cfg,RBTLS_RAW);
}

static int check_open_profile(void *context,OSTLSConnection *conn,const char *name,int profile)
{
 ClassicShared *s=(ClassicShared *)context;
 return s->owner.refs&&OSTLS_GetOTContext()==s->owner.ctx&&
  OSTLS_CheckStrictOpen(conn,profile,name);
}

static int check_raw_open(void *context,OSTLSConnection *conn,const char *name)
{
 return check_open_profile(context,conn,name,RBTLS_RAW);
}

static OSErr new_http(OSTLSConnection **out,const OSTLSConfig *cfg)
{
 int rc;
#ifdef REALBASIC_TLS_PAIRED_QEMU_FIXTURE_ROUTE
 OSTLSConfig routed;
#endif
 *out=NULL;
#ifdef REALBASIC_TLS_PAIRED_QEMU_FIXTURE_ROUTE
 /* Bound the internal lift to one lab name and standard input port.
  * HA sets both to the URL host; only the TCP endpoint is overridden. */
 if(!cfg || !cfg->host || !cfg->server_name || cfg->port!=443 ||
    strcmp(cfg->host,RBTLS_PAIRED_QEMU_FIXTURE_DNS) ||
    strcmp(cfg->server_name,RBTLS_PAIRED_QEMU_FIXTURE_DNS) ||
    strcmp(REALBASIC_TLS_PAIRED_TEST_HOST,RBTLS_PAIRED_QEMU_FIXTURE_DNS))
  return (OSErr)CT_BAD_ARGUMENT;
 routed=*cfg;
 routed.host="10.0.2.2";
 routed.port=24444;
 cfg=&routed;
#endif
 rc=acquire(&state);
 if(rc)return (OSErr)rc;
 rc=new_profile(&state,out,cfg,RBTLS_HTTP11);
 if(rc||!*out) {
  if(*out)OSTLS_Dispose(*out);
  *out=NULL;
  release(&state);
  return (OSErr)(rc ? rc : CT_ENGINE_CONTRACT);
 }
 return 0;
}

static int check_http_open(OSTLSConnection *conn,const char *name)
{
 return check_open_profile(&state,conn,name,RBTLS_HTTP11);
}

static void dispose_http(OSTLSConnection *conn)
{
 OSTLS_Close(conn);
 OSTLS_Dispose(conn);
 release(&state);
}

static const HATransportPolicy http={new_http,check_http_open,dispose_http};

const HATransportPolicy *RBTLS_ClassicHTTPTransport(void)
{
 return &http;
}

static CTMacTLSProvider provider={
#ifdef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
 CTM_MACENTROPY_POLICY,
#else
 0,
#endif
 &state,acquire,release,new_raw,check_raw_open};

int RBTLS_RegisterTrustedClassicSeed(RBTLSFillSeed seed,void *context)
{
#ifdef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
 (void)seed;(void)context;
 return CT_ENGINE_UNAVAILABLE;
#else
 if(!seed)return CT_BAD_ARGUMENT;
 if(state.seed||state.owner.refs||state.owner.changing)return CT_BUSY;
 state.seed=seed;state.seed_context=context;
 provider.policy=CTM_REQUIRED_POLICY;
 return CT_OK;
#endif
}

const CTMacTLSProvider *RBTLS_ClassicRawProvider(void)
{
 return &provider;
}
#endif
