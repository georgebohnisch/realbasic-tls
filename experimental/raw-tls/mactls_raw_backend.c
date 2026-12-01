#include "mactls_raw_backend.h"
#include <stdlib.h>
#include <string.h>

#define CTM_PUMP_STEPS 4u

typedef struct {
 const CTMacTLSProvider *provider;
 OSTLSConnection *conn;
 char verified_name[254];
 int authenticated;
} CTMHandle;

static int cipher_allowed(UInt16 cipher)
{
 switch(cipher) {
 case 0x1301: case 0x1303:
 case 0xCCA9: case 0xCCA8: case 0xC02B: case 0xC02F: return 1;
 default: return 0;
 }
}

static void *create(void *context,const char *address,unsigned port,
                    const char *name,int *error)
{
 const CTMacTLSProvider *p=(const CTMacTLSProvider *)context;
 CTMHandle *h; OSTLSConfig cfg; OSErr rc; size_t n;
 *error=CT_ENGINE_UNAVAILABLE;
 if(!p||
#ifdef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
    p->policy!=CTM_MACENTROPY_POLICY||
#else
    (p->policy&CTM_REQUIRED_POLICY)!=CTM_REQUIRED_POLICY||
#endif
    !p->acquire||!p->release||!p->new_raw||!p->check_open)return NULL;
 if(!address||!*address||!name||!port||port>65535u) {
  *error=CT_BAD_ARGUMENT;return NULL;
 }
 n=strlen(name);
 if(!n||n>=sizeof(h->verified_name)) {*error=CT_BAD_ARGUMENT;return NULL;}
 h=(CTMHandle *)calloc(1,sizeof(*h));
 if(!h){*error=kOSTLSAsync_NoMemory;return NULL;}
 h->provider=p;
 memcpy(h->verified_name,name,n+1);
 *error=p->acquire(p->context);
 if(*error){free(h);return NULL;}
 memset(&cfg,0,sizeof(cfg));
 cfg.host=address;cfg.server_name=h->verified_name;cfg.port=(UInt16)port;
 rc=p->new_raw(p->context,&h->conn,&cfg);
 if(rc||!h->conn){
  if(h->conn)OSTLS_Dispose(h->conn);
  p->release(p->context);
  free(h);*error=rc ? rc : CT_ENGINE_CONTRACT;return NULL;
 }
 return h;
}

static int start(void *engine)
{
 CTMHandle *h=(CTMHandle *)engine;
 return OSTLS_Start(h->conn);
}

static CTEngineState poll(void *engine,int *error)
{
 CTMHandle *h=(CTMHandle *)engine;
 OSTLSEvent event=kOSTLSEventNone; OSTLSState state; OSErr rc;
 *error=CT_ENGINE_CONTRACT;
 if(!h->conn)return CT_ENGINE_FAILED;
 rc=OSTLS_Pump(h->conn,CTM_PUMP_STEPS,&event);
 state=OSTLS_GetState(h->conn);
 if(rc||event==kOSTLSEventFailed||state==kOSTLSStateFailed){
  *error=rc ? rc : OSTLS_GetLastError(h->conn);
  if(!*error)*error=CT_ENGINE_CONTRACT;
  return CT_ENGINE_FAILED;
 }
 if(state==kOSTLSStateClosed||event==kOSTLSEventClosed){
  if(!h->authenticated){
   *error=kOSTLSAsync_PeerClosed;return CT_ENGINE_FAILED;
  }
  *error=0;return CT_ENGINE_EOF_UNKNOWN;
 }
 if(state==kOSTLSStateOpen){
  if(!h->authenticated){
   if(OSTLS_GetResumed(h->conn)||!cipher_allowed(OSTLS_GetCipherSuite(h->conn))||
      !h->provider->check_open(h->provider->context,h->conn,h->verified_name))
    return CT_ENGINE_FAILED;
   h->authenticated=1;
  }
  *error=0;return CT_ENGINE_VERIFIED;
 }
 if(state==kOSTLSStateConnecting||state==kOSTLSStateHandshaking){
  *error=0;return CT_ENGINE_WAIT; /* TCP Connected is not authenticated */
 }
 return CT_ENGINE_FAILED;
}

static int move(CTMHandle *h,void *out,const void *in,size_t cap,size_t *actual,int writing)
{
 UInt32 n=0; OSErr rc; OSTLSState state;
 *actual=0;
 if(!h->conn||!h->authenticated)return CT_NOT_CONNECTED;
 state=OSTLS_GetState(h->conn);
 if(state!=kOSTLSStateOpen&&(writing||state!=kOSTLSStateClosed))
  return CT_NOT_CONNECTED;
 if(cap>CT_MAX_IO)cap=CT_MAX_IO;
 if(!cap)return CT_OK;
 if(writing)rc=OSTLS_Write(h->conn,in,(UInt32)cap,&n);
 else rc=OSTLS_Read(h->conn,out,(UInt32)cap,&n);
 if(rc||n>(UInt32)cap)return rc ? rc : CT_ENGINE_CONTRACT;
 *actual=(size_t)n;return CT_OK;
}

static int read_bytes(void *engine,void *data,size_t cap,size_t *actual)
{
 return move((CTMHandle *)engine,data,NULL,cap,actual,0);
}

static int write_bytes(void *engine,const void *data,size_t cap,size_t *actual)
{
 return move((CTMHandle *)engine,NULL,data,cap,actual,1);
}

static void abort_connection(void *engine)
{
 CTMHandle *h=(CTMHandle *)engine;
 if(h->conn){
  OSTLS_Dispose(h->conn);h->conn=NULL;
  h->provider->release(h->provider->context);
 }
 h->authenticated=0;
}

static void dispose(void *engine)
{
 abort_connection(engine);
 free(engine);
}

const CTEngine *CTM_Engine(void)
{
 static const CTEngine ops={
  CT_REQUIRED_ENGINE_FEATURES,create,start,poll,read_bytes,write_bytes,
  abort_connection,dispose
 };
 return &ops;
}
