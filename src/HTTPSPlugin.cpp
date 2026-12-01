/* Original REALbasic Classic wrapper; vendor Classic resolver glue unchanged. */
#include "rb_plugin.h"
#include "NativeBridge.h"
static int blocking;
static int asynchronous;
static int complete;
static int size_of(const char *s) {int n=0;if(s)while(s[n])++n;return n;}
static REALstring Text(const char *s) {return REALBuildString(s,size_of(s));}
static REALstring HTTPSStatus(void) {return Text(NB_Status());}
static int OTProbe(void) {
 if(blocking || asynchronous)return -1;
 return NB_OTProbe();
}
static int CopyArg(REALstring value,char *out,long capacity) {
 const char *s;long i,n;
 if(!value)return 0;
 n=value->Length();if(n<1 || n>=capacity)return 0;
 s=REALCString(value);if(!s || size_of(s)!=n)return 0;
 for(i=0;i<n;++i)out[i]=s[i];out[n]=0;return 1;
}
static int Begin(REALstring h, REALstring p) {
 char host[254],path[1025];int rc;
 if(blocking || asynchronous)return -1;
 complete=0;
 if(!CopyArg(h,host,sizeof(host)) || !CopyArg(p,path,sizeof(path)))return -2;
 rc=NB_Begin(host,path);
 if(!rc)asynchronous=1;
 return rc;
}
static int OptionalArg(REALstring value,char *out,long capacity) {
 if(!value || value->Length()==0) {out[0]=0;return 1;}
 return CopyArg(value,out,capacity);
}
static int BeginRequest(REALstring m,REALstring h,REALstring p,
                        REALstring hdr,REALstring ct,REALstring body) {
 char method[8],host[254],path[1025],headers[2049],contentType[256];
 const char *bytes=0; long n; int rc;
 if(blocking || asynchronous)return -1;
 complete=0;
 if(!CopyArg(m,method,sizeof(method)) || !CopyArg(h,host,sizeof(host)) ||
    !CopyArg(p,path,sizeof(path)) || !OptionalArg(hdr,headers,sizeof(headers)) ||
    !OptionalArg(ct,contentType,sizeof(contentType)))return -2;
 n=body ? body->Length() : 0;
 if(n<0 || n>65536L)return -6;
 if(n) {
   bytes=REALCString(body);
   /* Verify text ABI byte count. Embedded NUL requires separate SDK proof. */
   if(!bytes || size_of(bytes)!=n)return -6;
 }
 rc=NB_BeginRequest(method,host,path,headers,contentType,bytes,(unsigned long)n);
 if(!rc)asynchronous=1;
 return rc;
}
static int Poll(void) {
 int rc;
 if(!asynchronous)return -1;
 rc=NB_Poll();
 if(rc){asynchronous=0;complete=(rc==1);}
 return rc; /* 0 pending, 1 complete, -1 failed */
}
static int Cancel(void) {
 if(!asynchronous)return 0;
 asynchronous=0;complete=0;
 return NB_Cancel();
}
static REALstring ReadBody(void) {
 const char *body;unsigned long bytes=0;
 body=NB_Body(&bytes);
 return body ? REALBuildString(body,(int)bytes) : Text("");
}
static REALstring AsyncBody(void) {return complete ? ReadBody() : Text("");}
static REALstring AsyncHeaders(void) {
 unsigned long n=0; const char *headers;
 if(!complete)return Text("");
 headers=NB_Headers(&n);
 return headers ? REALBuildString(headers,(int)n) : Text("");
}
static int LastError(void) {return NB_Error();}
static int AsyncHTTPStatus(void) {return complete ? NB_HTTPStatus() : 0;}
static REALstring HTTPSGet(REALstring h, REALstring p) {
 char host[254],path[1025];REALstring result;
 if(blocking || asynchronous)return Text("");
 complete=0;
 if(!CopyArg(h,host,sizeof(host)) || !CopyArg(p,path,sizeof(path)))return Text("");
 blocking=1;
 if(NB_Begin(host,path)==0)while(NB_Poll()==0)REALYieldToRB();
 result=ReadBody();blocking=0;return result;
}
/* Internal bridge for the REALbasic class recipe and maintainer smoke tests.
   REALbasic registers these as globals; applications should use the sockets. */
static REALmethodDefinition methods[] = {
 {(REALproc)HTTPSGet,REALnoImplementation,"TLSGet(host As String, path As String) As String"},
 {(REALproc)HTTPSStatus,REALnoImplementation,"TLSStatus() As String"},
 {(REALproc)OTProbe,REALnoImplementation,"TLSOTProbe() As Integer"},
 {(REALproc)Begin,REALnoImplementation,"TLSBegin(host As String, path As String) As Integer"},
 {(REALproc)BeginRequest,REALnoImplementation,"TLSBeginRequest(method As String, host As String, path As String, headers As String, contentType As String, body As String) As Integer"},
 {(REALproc)AsyncHeaders,REALnoImplementation,"TLSResponseHeaders() As String"},
 {(REALproc)LastError,REALnoImplementation,"TLSLastError() As Integer"},
 {(REALproc)Poll,REALnoImplementation,"TLSPoll() As Integer"},
 {(REALproc)Cancel,REALnoImplementation,"TLSCancel() As Integer"},
 {(REALproc)AsyncBody,REALnoImplementation,"TLSBody() As String"},
 {(REALproc)AsyncHTTPStatus,REALnoImplementation,"TLSHTTPStatus() As Integer"}
};
#ifdef REALBASIC_TLS_EXPERIMENTAL_PAIRED
void RBTLSRegisterHTTPS(void) {
#else
void PluginEntry(void) {
#endif
 for(unsigned i=0;i<sizeof(methods)/sizeof(methods[0]);++i)REALRegisterMethod(&methods[i]);
}
