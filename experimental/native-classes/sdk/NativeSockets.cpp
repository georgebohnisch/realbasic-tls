/* Private native binding. No TLS starts while the integration gates are open. */
#include "rb_plugin.h"
#include <Events.h>
extern "C" {
#include "facade.h"
#include "http_config.h"
#include "http_fields.h"
#include "scheduler.h"
#ifdef REALBASIC_TLS_PRIVATE_NATIVE_LAB_WIRE
#include "LabTransport.h"
#elif defined(REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE)
#include "MacEntropyTransport.h"
#endif
#if defined(REALBASIC_TLS_PRIVATE_NATIVE_LAB_WIRE) && defined(REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE)
#error Select a single source of entropy.
#endif
#include <string.h>
}

#ifndef REALBASIC_TLS_PRIVATE_NATIVE_SOCKET_BINDING
#error Select an isolated native-socket binding target.
#endif

namespace {
extern REALclassDefinition httpClass;
extern REALclassDefinition rawClass;
extern REALclassDefinition timerClass;
struct HTTPData { RFHTTP *core; RFHTTPConfig *config; };
struct RawData { RFRaw *core; char address[254]; RFName name; int port, error; };
struct Dispatch { REALobject target; Dispatch *previous; };
static Dispatch *dispatching;
enum { HttpJob=1,RawJob=2 };
static RFSchedule jobs;
static REALobject schedulerTimer;
static bool schedulerArmed,schedulerBusy,schedulerBroken;
static bool arm();
static void queueHTTPError(REALobject,int);
static void queueRawError(REALobject,int);

static REALevent httpEvents[] = {
    {"PageReceived(URL As String, HTTPStatus As Integer, Headers As Dictionary, Content As String)",0},
    {"Error(Code As Integer)",0}
};
static REALevent rawEvents[] = {
    {"Connected()",0}, {"DataAvailable()",0}, {"Error()",0}
};

static bool alreadyDispatching(REALobject target)
{
    for(Dispatch *p=dispatching;p;p=p->previous)
        if(p->target==target)return true;
    return false;
}

static void httpError(REALobject target,int code)
{
    if(alreadyDispatching(target))return;
    REALLockObject(target);
    typedef void (*Handler)(REALobject,int);
    Handler handler=(Handler)REALGetEventInstance((REALcontrolInstance)target,&httpEvents[1]);
    if(handler){
        Dispatch call={target,dispatching};dispatching=&call;
        handler(target,code);dispatching=call.previous;
    }
    REALUnlockObject(target);
}

/* Private exact Classic 5.5.5 SDK response Dictionary ABI. This is pinned
   to the registered lvalue witness and one tested runtime version. The
   receiver is already retained by the scheduler while this runs. */
typedef void (*HeaderSetter)(REALobject,REALobject,REALobject);
struct HeaderMap {
    REALobject fields;
    HeaderSetter set;
};
static HeaderSetter findHeaderSetter(REALobject fields)
{
    void *getter=REALLoadObjectMethod(fields,"Value(Key As Variant) As Variant");
    void *assigns=REALLoadObjectMethod(fields,"Value(Key As Variant, Assigns Value As Variant)");
    void *two=REALLoadObjectMethod(fields,"Value(Key As Variant, Value As Variant)");
    void *nonsense=REALLoadObjectMethod(fields,"Value() As Integer");
    return getter&&assigns&&assigns==two&&getter!=assigns&&!nonsense ?
        (HeaderSetter)assigns : 0;
}
static REALobject boxed(const char *bytes,size_t length)
{
    REALstring text=REALBuildString(bytes,(int)length);
    /* Classic represents an empty REALstring by a nil handle.
       Nonempty allocations must still succeed. */
    if(!text&&length)return 0;
    REALobject value=REALNewVariantString(text);
    if(text)REALUnlockString(text);
    return value;
}
static int addResponseHeader(void *ctx,const char *name,size_t n,
                             const char *bytes,size_t length)
{
    HeaderMap *map=static_cast<HeaderMap *>(ctx);
    REALobject key=boxed(name,n);
    if(!key)return 0;
    REALobject value=boxed(bytes,length);
    if(value)map->set(map->fields,key,value);
    if(value)REALUnlockObject(value);
    REALUnlockObject(key);
    return value!=0;
}
static int httpPage(REALobject target,const RFHTTPResult *result)
{
    if(alreadyDispatching(target))return RF_BAD_STATE;
    typedef void (*Page)(REALobject,REALstring,int,REALobject,REALstring);
    Page handler=(Page)REALGetEventInstance((REALcontrolInstance)target,&httpEvents[0]);
    if(!handler)return 0;

    HeaderMap map;
    map.fields=REALnewInstance("Dictionary");
    if(!map.fields)return RF_MEMORY;
    map.set=findHeaderSetter(map.fields);
    if(!map.set){REALUnlockObject(map.fields);return RF_BAD_STATE;}
    const int mapped=RBTLSVisitHeaders((const char *)result->headers,
                      result->headersLength,addResponseHeader,&map);
    if(mapped){
        REALUnlockObject(map.fields);
        return mapped==RBTLS_FIELDS_INVALID ? RF_BAD_STATE : RF_MEMORY;
    }
    REALstring url=REALBuildString(result->url,(int)result->urlLength);
    REALstring content=result->bodyLength ?
        REALBuildString((const char *)result->body,(int)result->bodyLength) : 0;
    /* Empty response is a valid BASIC String (nil), notably HEAD/204/304. */
    const bool ready=url&&(content||!result->bodyLength);
    if(ready){
        Dispatch call={target,dispatching};dispatching=&call;
        handler(target,url,result->status,map.fields,content);
        dispatching=call.previous;
    }
    if(content)REALUnlockString(content);
    if(url)REALUnlockString(url);
    REALUnlockObject(map.fields);
    return ready ? 0 : RF_MEMORY;
}

static void rawEvent(REALobject target,unsigned index)
{
    if(index>=sizeof(rawEvents)/sizeof(rawEvents[0])||alreadyDispatching(target))return;
    REALLockObject(target);
    typedef void (*Handler)(REALobject);
    Handler handler=(Handler)REALGetEventInstance((REALcontrolInstance)target,&rawEvents[index]);
    if(handler){
        Dispatch call={target,dispatching};dispatching=&call;
        handler(target);dispatching=call.previous;
    }
    REALUnlockObject(target);
}

static HTTPData *http(REALobject o)
{return static_cast<HTTPData *>(REALGetClassData(o,&httpClass));}
static RawData *raw(REALobject o)
{return static_cast<RawData *>(REALGetClassData(o,&rawClass));}
static void initHTTP(REALobject o)
{
    HTTPData *d=http(o);
    if(d){
#ifdef REALBASIC_TLS_PRIVATE_NATIVE_LAB_WIRE
        d->core=RBTLS_NativeLabNewHTTP();
#elif defined(REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE)
        d->core=RBTLS_MacEntropyNewHTTP();
#else
        d->core=RF_HTTPNew(0,0,0);
#endif
        d->config=RF_HTTPConfigNew();
    }
}
static void destroyHTTP(REALobject o,void *)
{
    RF_Detach(&jobs,o);
    HTTPData *d=http(o);
    if(d){RF_HTTPFree(d->core);RF_HTTPConfigFree(d->config);d->core=0;d->config=0;}
}
static void initRaw(REALobject o)
{
    RawData *d=raw(o);
    if(d){
        memset(d,0,sizeof(*d));
#ifdef REALBASIC_TLS_PRIVATE_NATIVE_LAB_WIRE
        d->core=RBTLS_NativeLabNewRaw();
#elif defined(REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE)
        d->core=RBTLS_MacEntropyNewRaw();
#else
        d->core=RF_RawNew(0,0,0,0);
#endif
    }
}
static void destroyRaw(REALobject o,void *)
{
    RF_Detach(&jobs,o);
    RawData *d=raw(o);
    if(d){RF_RawFree(d->core);memset(d,0,sizeof(*d));}
}

/* One SDK-owned Timer for this process, no persistent owner-object locks.
   Object destruction removes its weak queue records on the app thread. */
static bool arm()
{
    if(schedulerBroken)return false;
    if(schedulerArmed)return true;
    if(!schedulerTimer){
        REALobject fresh=REALnewInstance("RBTLSInternalPumpTimer");
        if(!fresh)return false;
        if(!REALSetPropValue(fresh,"Mode",0L)){
            /* The runtime could have activated the timer. Retain until exit. */
            schedulerTimer=fresh;schedulerBroken=true;
            return false;
        }
        if(!REALSetPropValue(fresh,"Period",20L)){
            REALUnlockObject(fresh);return false;
        }
        schedulerTimer=fresh;
    }
    if(!REALSetPropValue(schedulerTimer,"Mode",2L))return false;
    schedulerArmed=true;
    return true;
}

static void queueHTTPError(REALobject o,int code)
{
    if(!arm()||!RF_Queue(&jobs,o,HttpJob,code,0))httpError(o,code);
}
static void queueRawError(REALobject o,int code)
{
    if(!arm()||!RF_Queue(&jobs,o,RawJob,code,0))rawEvent(o,2);
}

static void timerAction(REALobject timer)
{
    RFJob job;
    if(timer!=schedulerTimer||schedulerBusy)return;
    schedulerBusy=true;
    /* One bounded job per tick. Do not call BASIC through core pumps. */
    if(RF_JobNext(&jobs,&job)){
#ifdef REALBASIC_TLS_UPSTREAM_MACENTROPY_CANDIDATE
        RBTLS_MacEntropyStir();
#endif
        REALobject owner=(REALobject)job.owner;
        REALLockObject(owner);
        int event=-1,code=job.error,keep=0;
        RFHTTPResult *page=0;
        if(job.kind==HttpJob&&!code){
            HTTPData *d=http(owner);
            if(d&&d->core){
                int outcome=RF_HTTPPump(d->core,(unsigned long)TickCount());
                if(outcome==RF_HTTP_ERROR)code=RF_HTTPError(d->core);
                else if(outcome==RF_HTTP_DONE){
                    page=RF_HTTPSnapshot(d->core);
                    if(!page)code=RF_MEMORY;
                }else keep=1;
            }
        }else if(job.kind==RawJob){
            RawData *d=raw(owner);
            if(!code&&d&&d->core){
                int outcome=RF_RawPump(d->core);
                if(outcome==RT_CONNECTED)event=0;
                else if(outcome==RT_DATA)event=1;
                else if(outcome==RT_ERROR)code=RF_RawError(d->core);
                CTState state=RF_RawState(d->core);
                keep=state==CT_CONNECTING||state==CT_OPEN;
            }
            if(code){if(d)d->error=code;event=2;}
        }
        /* Commit the queue transition before any reentrant BASIC. */
        RF_JobFinish(&jobs,&job,keep);
        if(job.kind==HttpJob){
            if(!code&&page)code=httpPage(owner,page);
            if(code)httpError(owner,code);
        }else if(job.kind==RawJob&&event>=0)rawEvent(owner,(unsigned)event);
        RF_HTTPResultFree(page);
        REALUnlockObject(owner); /* no receiver access after callback */
    }
    if(!RF_HasWork(&jobs)&&schedulerArmed&&REALSetPropValue(timer,"Mode",0L))
        schedulerArmed=false;
    schedulerBusy=false;
}

static bool nameBytes(REALstring value,char *out,unsigned capacity)
{
    long n=value?value->Length():0;
    const char *bytes=value?REALCString(value):"";
    if(n<0||(unsigned long)n>=capacity||!bytes||memchr(bytes,0,(size_t)n))return false;
    if(n)memcpy(out,bytes,(size_t)n);
    out[n]=0;return true;
}
static REALstring makeString(const char *value)
{return REALBuildString(value,(int)strlen(value));}

static REALstring address(REALobject o,long){RawData *d=raw(o);return makeString(d?d->address:"");}
static REALstring server(REALobject o,long){RawData *d=raw(o);return makeString(d?d->name.bytes:"");}
static int port(REALobject o,long){RawData *d=raw(o);return d?d->port:0;}
static void setAddress(REALobject o,long,REALstring s)
{
    RawData *d=raw(o);
    if(d&&!nameBytes(s,d->address,sizeof(d->address)))d->address[0]=0;
}
static void setServer(REALobject o,long,REALstring s)
{
    RawData *d=raw(o);
    long length=s?s->Length():0;
    const char *bytes=s?REALCString(s):"";
    if(d)(void)RF_NameSet(&d->name,bytes,length<0
                            ?sizeof(d->name.bytes):(size_t)length);
}
static void setPort(REALobject o,long,int value){RawData *d=raw(o);if(d)d->port=value;}

static void connect(REALobject o)
{
    RawData *d=raw(o);
    if(!d){queueRawError(o,RF_MEMORY);return;}
    if(d->port<1||d->port>65535||!d->address[0])d->error=CT_BAD_ARGUMENT;
    else if(RF_RawState(d->core)==CT_OPEN||RF_RawState(d->core)==CT_CONNECTING)
        d->error=CT_BUSY;
    else if(!arm()||!RF_Queue(&jobs,o,RawJob,0,1))d->error=CT_ENGINE_UNAVAILABLE;
    else {
#ifdef REALBASIC_TLS_PRIVATE_NATIVE_LAB_WIRE
        d->error=RBTLS_NativeLabRawRoute(d->address,(unsigned)d->port,&d->name);
        if(!d->error)
#elif defined(REALBASIC_TLS_PRIVATE_MACENTROPY_VM)
        d->error=RBTLS_MacEntropyFixtureRawRoute(d->address,(unsigned)d->port,&d->name);
        if(!d->error)
#endif
            d->error=RF_RawConnectName(d->core,d->address,(unsigned)d->port,&d->name);
        if(d->error)RF_StopPump(&jobs,o);
    }
    if(d->error)queueRawError(o,d->error);
}
static void close(REALobject o){RF_Detach(&jobs,o);RawData *d=raw(o);if(d)RF_RawClose(d->core);}
static void write(REALobject o,REALstring value)
{
    RawData *d=raw(o);
    long n=value?value->Length():0;
    const char *bytes=value?REALCString(value):"";
    if(!d){queueRawError(o,RF_MEMORY);return;}
    d->error=(n<0||!bytes)?CT_BAD_ARGUMENT:RF_RawWrite(d->core,bytes,(size_t)n);
    if(d->error)queueRawError(o,d->error);
}
static REALstring read(REALobject o,int count)
{
    RawData *d=raw(o);char bytes[RT_QUEUE_CAP];
    size_t n=0;
    if(d&&count>0)n=RF_RawRead(d->core,bytes,(size_t)count);
    return REALBuildString(bytes,(int)n);
}
static REALstring readAll(REALobject o){return read(o,RT_QUEUE_CAP);}
static int available(REALobject o){RawData *d=raw(o);return d?(int)RF_RawAvailable(d->core):0;}
static int pending(REALobject o){RawData *d=raw(o);return d?(int)RF_RawPending(d->core):0;}
static Boolean connected(REALobject o){RawData *d=raw(o);return d&&RF_RawState(d->core)==CT_OPEN;}
static Boolean connecting(REALobject o){RawData *d=raw(o);return d&&RF_RawState(d->core)==CT_CONNECTING;}
static int lastError(REALobject o){RawData *d=raw(o);return d?d->error:RF_MEMORY;}

static bool view(REALstring s,const char **bytes,size_t *length)
{
    long n=s?s->Length():0;
    *bytes=s?REALCString(s):"";
    *length=n>=0?(size_t)n:0;
    return n>=0&&*bytes;
}

static void httpStart(REALobject o,const char *method,size_t methodLength,REALstring url)
{
    HTTPData *d=http(o);
    const char *urlBytes;
    size_t urlLength;
    int result=RF_MEMORY;
    if(d&&d->core&&d->config){
        if(!view(url,&urlBytes,&urlLength))result=-4;
        else if(RF_HTTPActive(d->core))result=CT_BUSY;
        else if(!arm()||!RF_Queue(&jobs,o,HttpJob,0,1))result=CT_ENGINE_UNAVAILABLE;
        else {
            result=RF_HTTPConfigBegin(d->config,d->core,method,methodLength,
                                      urlBytes,urlLength,(unsigned long)TickCount());
            if(result)RF_StopPump(&jobs,o);
        }
    }
    if(result)queueHTTPError(o,result);
}
static void httpGet(REALobject o,REALstring u){httpStart(o,"GET",3,u);}
static void httpPost(REALobject o,REALstring u){httpStart(o,"POST",4,u);}
static void httpHead(REALobject o,REALstring u){httpStart(o,"HEAD",4,u);}
static void httpPut(REALobject o,REALstring u){httpStart(o,"PUT",3,u);}
static void httpPatch(REALobject o,REALstring u){httpStart(o,"PATCH",5,u);}
static void httpDelete(REALobject o,REALstring u){httpStart(o,"DELETE",6,u);}
static void httpOptions(REALobject o,REALstring u){httpStart(o,"OPTIONS",7,u);}
static void request(REALobject o,REALstring method,REALstring url)
{
    const char *bytes;size_t n;
    char copy[7];
    if(!view(method,&bytes,&n)||n>sizeof(copy)){queueHTTPError(o,-5);return;}
    if(n)memcpy(copy,bytes,n);
    httpStart(o,copy,n,url);
}
static void httpCancel(REALobject o){RF_Detach(&jobs,o);HTTPData *d=http(o);if(d)RF_HTTPCancel(d->core);}
static void httpHeader(REALobject o,REALstring name,REALstring value)
{
    HTTPData *d=http(o);
    const char *bytes;size_t n,v;
    char nameCopy[64];
    int result;
    if(!view(name,&bytes,&n)||n>sizeof(nameCopy)){queueHTTPError(o,-6);return;}
    if(n)memcpy(nameCopy,bytes,n);
    if(!view(value,&bytes,&v)){queueHTTPError(o,-6);return;}
    result=d?RF_HTTPConfigHeader(d->config,nameCopy,n,bytes,v):RF_MEMORY;
    if(result)queueHTTPError(o,result);
}
static void httpClear(REALobject o){HTTPData *d=http(o);if(d)RF_HTTPConfigClearHeaders(d->config);}
static void httpBody(REALobject o,REALstring content,REALstring kind)
{
    HTTPData *d=http(o);
    const char *bytes;size_t n,v;
    char typeCopy[HA_CONTENT_TYPE];
    int result;
    if(!view(kind,&bytes,&n)||n>=sizeof(typeCopy)){queueHTTPError(o,-6);return;}
    if(n)memcpy(typeCopy,bytes,n);
    if(!view(content,&bytes,&v)){queueHTTPError(o,-6);return;}
    result=d?RF_HTTPConfigBody(d->config,bytes,v,typeCopy,n):RF_MEMORY;
    if(result)queueHTTPError(o,result);
}

#define METHOD(f,s) {(REALproc)f,REALnoImplementation,s}
#define PROPERTY(n,t,g,s) {0,n,t,0,(REALproc)g,(REALproc)s,0,REALnoImplementation,0,0}
static REALmethodDefinition httpMethods[] = {
    METHOD(initHTTP,"HTTPTLSSocket()"),
    METHOD(httpGet,"Get(URL As String)"), METHOD(httpPost,"Post(URL As String)"),
    METHOD(httpHead,"Head(URL As String)"), METHOD(httpPut,"Put(URL As String)"),
    METHOD(httpPatch,"Patch(URL As String)"), METHOD(httpDelete,"Delete(URL As String)"),
    METHOD(httpOptions,"Options(URL As String)"),
    METHOD(request,"SendRequest(Method As String, URL As String)"),
    METHOD(httpHeader,"SetRequestHeader(Name As String, Value As String)"),
    METHOD(httpClear,"ClearRequestHeaders()"),
    METHOD(httpBody,"SetPostContent(Content As String, ContentType As String)"),
    METHOD(httpCancel,"Cancel()")
};
static REALmethodDefinition rawMethods[] = {
    METHOD(initRaw,"TLSSocket()"), METHOD(connect,"Connect()"),
    METHOD(write,"Write(Data As String)"), METHOD(read,"Read(Bytes As Integer) As String"),
    METHOD(readAll,"ReadAll() As String"), METHOD(available,"BytesAvailable() As Integer"),
    METHOD(pending,"BytesLeftToSend() As Integer"), METHOD(connected,"IsConnected() As Boolean"),
    METHOD(connected,"SSLConnected() As Boolean"), METHOD(connecting,"SSLConnecting() As Boolean"),
    METHOD(lastError,"LastErrorCode() As Integer"), METHOD(close,"Close()"),
    METHOD(close,"Disconnect()")
};
static REALproperty rawProperties[] = {
    PROPERTY("Address","String",address,setAddress),
    PROPERTY("ServerName","String",server,setServer),
    PROPERTY("Port","Integer",port,setPort)
};

static REALeventInstance timerEvents[]={{"Action",(REALproc)timerAction}};
REALclassDefinition timerClass={
    kCurrentREALControlVersion,"RBTLSInternalPumpTimer","Timer",0,0,
    REALnoImplementation,REALnoImplementation,
    0,0,0,0,0,0,timerEvents,1,0,0,0,0,0
};
REALclassDefinition httpClass = {
    kCurrentREALControlVersion,"HTTPTLSSocket",0,sizeof(HTTPData),0,
    REALnoImplementation,(REALproc)destroyHTTP,0,0,
    httpMethods,sizeof(httpMethods)/sizeof(httpMethods[0]),
    httpEvents,sizeof(httpEvents)/sizeof(httpEvents[0]),0,0,0,0,0,0,0
};
REALclassDefinition rawClass = {
    kCurrentREALControlVersion,"TLSSocket",0,sizeof(RawData),0,
    REALnoImplementation,(REALproc)destroyRaw,
    rawProperties,sizeof(rawProperties)/sizeof(rawProperties[0]),
    rawMethods,sizeof(rawMethods)/sizeof(rawMethods[0]),
    rawEvents,sizeof(rawEvents)/sizeof(rawEvents[0]),0,0,0,0,0,0,0
};
} // namespace

extern "C" void PluginEntry(void)
{
#ifdef REALBASIC_TLS_PRIVATE_NATIVE_LAB_WIRE
    RBTLS_NativeLabInstall();
#endif
    REALRegisterClass(&timerClass);
    REALRegisterClass(&httpClass);
    REALRegisterClass(&rawClass);
}
