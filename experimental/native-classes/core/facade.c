#include "facade.h"
#include <stdlib.h>
#include <string.h>

struct RFHTTP {
    HAClient client;
    const HATransportPolicy *transport;
    RFReady ready;
    void *context;
    int active;
    int error;
    char url[RF_HTTP_URL_LIMIT+1];
    size_t urlLength;
};

struct RFRaw {
    RTSocket socket;
    RFReady ready;
    void *context;
};

static void wipe(void *v,size_t n)
{
    volatile unsigned char *p=(volatile unsigned char *)v;
    while(n--) *p++=0;
}

RFHTTP *RF_HTTPNew(const HATransportPolicy *transport,RFReady ready,void *context)
{
    RFHTTP *h=(RFHTTP *)calloc(1,sizeof(*h));
    if(!h)return 0;
    HA_Init(&h->client);
    h->transport=transport;h->ready=ready;h->context=context;
    return h;
}

void RF_HTTPCancel(RFHTTP *h)
{
    if(!h)return;
    if(h->active)HA_Cancel(&h->client);
    wipe(&h->client,sizeof(h->client));
    HA_Init(&h->client);
    wipe(h->url,sizeof(h->url));h->urlLength=0;
    h->active=0;h->error=0;
}

void RF_HTTPFree(RFHTTP *h)
{
    if(!h)return;
    RF_HTTPCancel(h);wipe(h,sizeof(*h));free(h);
}

int RF_HTTPBegin(RFHTTP *h,const char *method,const char *host,const char *path,
                 const char *headers,const char *type,const void *body,
                 unsigned long length,unsigned long tick)
{
    int rc;
    if(!h)return RF_MEMORY;
    if(h->active)return CT_BUSY;
    RF_HTTPCancel(h);
    if(!h->transport||!h->ready||!h->ready(h->context))
        return h->error=CT_ENGINE_UNAVAILABLE;
    rc=HA_BeginRequestWithTransport(&h->client,h->transport,method,host,path,
                                    headers,type,body,length,tick);
    if(rc)return h->error=rc;
    h->active=1;return 0;
}

int RF_HTTPPump(RFHTTP *h,unsigned long tick)
{
    HAPhase phase;
    if(!h||!h->active)return RF_NONE;
    phase=HA_Poll(&h->client,tick);
    if(phase==HA_DONE||phase==HA_FAILED){
        h->active=0;h->error=h->client.error;
        return phase==HA_DONE?RF_HTTP_DONE:RF_HTTP_ERROR;
    }
    return RF_NONE;
}

int RF_HTTPActive(const RFHTTP *h){return h&&h->active;}
int RF_HTTPError(const RFHTTP *h){return h?h->error:RF_MEMORY;}
int RF_HTTPStatus(const RFHTTP *h)
{return h&&h->client.phase==HA_DONE?h->client.http_status:0;}

const unsigned char *RF_HTTPBody(const RFHTTP *h,unsigned long *n)
{
    if(n)*n=0;
    return h&&h->client.phase==HA_DONE?HA_Body(&h->client,n):0;
}
const unsigned char *RF_HTTPHeaders(const RFHTTP *h,unsigned long *n)
{
    if(n)*n=0;
    return h&&h->client.phase==HA_DONE?HA_ResponseHeaders(&h->client,n):0;
}

int RF_HTTPSetURL(RFHTTP *h,const char *url,size_t length)
{
    if(!h||!h->active||!url||!length||length>RF_HTTP_URL_LIMIT||memchr(url,0,length))
        return RF_BAD_STATE;
    memcpy(h->url,url,length);h->url[length]=0;h->urlLength=length;
    return 0;
}

RFHTTPResult *RF_HTTPSnapshot(const RFHTTP *h)
{
    RFHTTPResult *snapshot;
    const unsigned char *headers,*body;
    unsigned long hn,bn;
    unsigned char *next;
    size_t bytes;
    if(!h||!h->urlLength||h->client.phase!=HA_DONE)return 0;
    headers=RF_HTTPHeaders(h,&hn);body=RF_HTTPBody(h,&bn);
    if(!headers||!body||hn>HA_HEADERS||bn>HA_LIMIT)return 0;
    bytes=sizeof(*snapshot)+h->urlLength+1+(size_t)hn+(size_t)bn;
    snapshot=(RFHTTPResult *)malloc(bytes);
    if(!snapshot)return 0;
    next=(unsigned char *)(snapshot+1);
    snapshot->status=h->client.http_status;
    snapshot->urlLength=h->urlLength;snapshot->url=(const char *)next;
    memcpy(next,h->url,h->urlLength+1);next+=h->urlLength+1;
    snapshot->headersLength=(size_t)hn;snapshot->headers=next;
    memcpy(next,headers,(size_t)hn);next+=(size_t)hn;
    snapshot->bodyLength=(size_t)bn;snapshot->body=next;
    memcpy(next,body,(size_t)bn);
    return snapshot;
}

void RF_HTTPResultFree(RFHTTPResult *r)
{
    if(!r)return;
    wipe(r,sizeof(*r)+r->urlLength+1+r->headersLength+r->bodyLength);
    free(r);
}

int RF_NameSet(RFName *name,const char *bytes,size_t length)
{
    if(!name)return CT_BAD_ARGUMENT;
    if(length>=sizeof(name->bytes)||(!bytes&&length)||
       (length&&memchr(bytes,0,length))){
        name->bytes[0]=0;name->malformed=1;return CT_BAD_ARGUMENT;
    }
    if(length)memcpy(name->bytes,bytes,length);
    name->bytes[length]=0;name->malformed=0;return 0;
}

int RF_RawConnectName(RFRaw *r,const char *address,unsigned port,const RFName *name)
{
    if(!r)return RF_MEMORY;
    if(!name||name->malformed)return r->socket.last_error=CT_BAD_ARGUMENT;
    return RF_RawConnect(r,address,port,name->bytes);
}

RFRaw *RF_RawNew(const CTEngine *ops,void *engineContext,RFReady ready,void *context)
{
    RFRaw *r=(RFRaw *)calloc(1,sizeof(*r));
    if(!r)return 0;
    RT_Init(&r->socket,ops,engineContext);
    r->ready=ready;r->context=context;
    return r;
}

void RF_RawClose(RFRaw *r){if(r)RT_Close(&r->socket);}

void RF_RawFree(RFRaw *r)
{
    if(!r)return;
    RF_RawClose(r);wipe(r,sizeof(*r));free(r);
}

int RF_RawConnect(RFRaw *r,const char *address,unsigned port,const char *name)
{
    if(!r)return RF_MEMORY;
    if(r->socket.state==CT_CONNECTING||r->socket.state==CT_OPEN)
        return r->socket.last_error=CT_BUSY;
    if(!r->ready||!r->ready(r->context)){
        RT_Close(&r->socket);
        r->socket.state=CT_FAILED;
        return r->socket.last_error=CT_ENGINE_UNAVAILABLE;
    }
    return RT_Connect(&r->socket,address,port,name);
}

int RF_RawPump(RFRaw *r){return r?RT_Poll(&r->socket):RT_NONE;}
int RF_RawWrite(RFRaw *r,const void *data,size_t length)
{return r?RT_Write(&r->socket,data,length):RF_MEMORY;}
size_t RF_RawRead(RFRaw *r,void *data,size_t length)
{return r?RT_Read(&r->socket,data,length):0;}
size_t RF_RawAvailable(const RFRaw *r){return r?r->socket.read_count:0;}
size_t RF_RawPending(const RFRaw *r){return r?r->socket.write_count:0;}
CTState RF_RawState(const RFRaw *r){return r?r->socket.state:CT_FAILED;}
int RF_RawError(const RFRaw *r){return r?r->socket.last_error:RF_MEMORY;}
