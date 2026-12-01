/* Original public-endpoint-only experiment. No credentials, no bypass. */
#include <OpenTransport.h>
#include <Events.h>
#include <string.h>
#include <stdio.h>
#include "https_adapter.h"
#include "NativeBridge.h"
extern OSErr OSTLS_SetOTContext(void *ctx);
extern void OSTLS_LibTerm(void);
static OTClientContextPtr owned_context = NULL;
static HAClient client;
static int active;
static char status_text[768] = "Not started";
static int allowed(const char *h) {
 const char *hosts[] = {"www.google.com", "www.rfc-editor.org", "example.com",
 "expired.badssl.com", "wrong.host.badssl.com", "self-signed.badssl.com", "sha256.badssl.com"};
 unsigned int i;
 for(i=0;i<sizeof(hosts)/sizeof(hosts[0]);++i) if(!strcmp(h,hosts[i]))return 1;
 return 0;
}
static void close_context(void) {
 OSTLS_LibTerm();
 if(owned_context) { CloseOpenTransportInContext(owned_context); owned_context=NULL; }
}
int NB_OTProbe(void) {
 OTClientContextPtr probe=NULL; OSStatus err;
 err=InitOpenTransportInContext(kInitOTForExtensionMask,&probe);
 if(!err && probe) CloseOpenTransportInContext(probe);
 return (int)err;
}
static void finish(void) {
 sprintf(status_text,"phase=%d http=%d adapter=%d TLS=%d OT=%ld cipher=0x%04X state=%d fail_site=%d pumps=%lu",
 (int)client.phase,client.http_status,client.error,client.diagnostic.br_err,
 (long)client.diagnostic.ot_err,(unsigned int)client.diagnostic.cipher_suite,
 (int)client.diagnostic.state,client.diagnostic.hs_fail_site,(unsigned long)client.diagnostic.pump_calls);
 active=0;close_context();
}
int NB_BeginRequest(const char *method,const char *host,const char *path,
                    const char *headers,const char *content_type,
                    const void *body,unsigned long length) {
 OSStatus err; int code;
 if(active)return -1;
 HA_Init(&client);
 if(!method || !host || !path ||
#ifdef REALBASIC_TLS_FIXTURE_HOST
    (strcmp(host,REALBASIC_TLS_FIXTURE_HOST)!=0 &&
     (strcmp(method,"GET")!=0 || !allowed(host)))) {
#else
    (strcmp(method,"GET")!=0 || !allowed(host))) {
#endif
   strcpy(status_text,"Blocked: public GET smoke hosts or explicit private fixture only");
   return -2;
 }
 err=InitOpenTransportInContext(kInitOTForExtensionMask,&owned_context);
 if(err || !owned_context) { sprintf(status_text,"Owned Carbon OT context failed: %ld",(long)err);close_context();return -3; }
 err=OSTLS_SetOTContext(owned_context);
 if(err) { sprintf(status_text,"macTLS OT context rejected: %ld",(long)err);close_context();return -4; }
 active=1;code=HA_BeginRequest(&client,method,host,path,headers,content_type,body,
                              length,(unsigned long)TickCount());
 if(code) {finish();return code;}
 strcpy(status_text,"Pending native TLS");return 0;
}
int NB_Begin(const char *host,const char *path) {
 return NB_BeginRequest("GET",host,path,0,0,0,0);
}
int NB_Poll(void) {
 HAPhase phase;
 if(!active)return client.phase==HA_DONE ? 1 : -1;
 phase=HA_Poll(&client,(unsigned long)TickCount());
 if(phase==HA_DONE || phase==HA_FAILED) {finish();return phase==HA_DONE ? 1 : -1;}
 return 0;
}
int NB_Cancel(void) {
 if(!active)return 0;
 HA_Cancel(&client);finish();return 1;
}
int NB_Error(void) {return client.error;}
const char *NB_Headers(unsigned long *n) {return (const char*)HA_ResponseHeaders(&client,n);}
int NB_HTTPStatus(void) {return client.http_status;}
const char *NB_Status(void) {return status_text;}
const char *NB_Body(unsigned long *n) {return (const char*)HA_Body(&client,n);}
