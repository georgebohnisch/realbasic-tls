/* Original C89 HTTP over macTLS. One request per TLS connection.
 * Explicit Content-Length or bounded chunked framing for body-bearing replies;
 * HEAD and status-defined empty replies are header-terminated. No replay or redirects. */
#include "https_adapter.h"
#include <string.h>

static void release_tls(HAClient *c)
{
    OSTLSConnection *tls = c->tls;
    c->tls = 0;
    if (!tls) return;
    if (c->policy) c->policy->dispose(tls);
    else { OSTLS_Close(tls); OSTLS_Dispose(tls); }
}
static int fail(HAClient *c, int code)
{
    if (c->tls) OSTLS_GetDiagnostics(c->tls, &c->diagnostic);
    c->error = code; c->phase = HA_FAILED; release_tls(c); return code;
}
void HA_Init(HAClient *c) { memset(c, 0, sizeof(*c)); }
void HA_Cancel(HAClient *c) { if(c) fail(c, -1); }
static int alpha(unsigned char x)
{ return (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z'); }
static int digit(unsigned char x) { return x >= '0' && x <= '9'; }
static int host_ok(const char *s)
{
    unsigned long n, label; int letters;
    if (!s) return 0;
    n = 0; label = 0; letters = 0;
    while (s[n]) {
        unsigned char ch = (unsigned char)s[n];
        if (n >= 253) return 0;
        if (ch == '.') {
            if (!label || s[n-1] == '-') return 0;
            label = 0;
        } else {
            if (!alpha(ch) && !digit(ch) && ch != '-') return 0;
            if (!label && ch == '-') return 0;
            if (++label > 63) return 0;
            if (alpha(ch)) letters = 1;
        }
        ++n;
    }
    return letters && label && s[n-1] != '-';
}
static int path_ok(const char *p)
{
    unsigned long i; unsigned char ch;
    if (!p || p[0] != '/' || p[1] == '/') return 0;
    for(i=0; p[i]; ++i) {
        ch = (unsigned char)p[i];
        if (i >= 1024 || ch < 33 || ch > 126 || ch == '#' || ch == '\\') return 0;
        if (ch == '%') {
            unsigned char a=(unsigned char)p[i+1], b;
            if (!a) return 0;
            b=(unsigned char)p[i+2];
            if (!b || !((digit(a))||(a>='a'&&a<='f')||(a>='A'&&a<='F')) ||
                !((digit(b))||(b>='a'&&b<='f')||(b>='A'&&b<='F'))) return 0;
            i += 2;
        }
    }
    return i <= 1024;
}
static int eq(const unsigned char *a, unsigned long n, const char *b)
{
    unsigned long i; unsigned char ch;
    if(n != strlen(b)) return 0;
    for(i=0;i<n;++i) { ch=a[i]; if(ch>='A'&&ch<='Z') ch=(unsigned char)(ch+32); if(ch!=(unsigned char)b[i]) return 0; }
    return 1;
}
static int visible_value(const char *s, unsigned long cap)
{
    unsigned long n; unsigned char ch;
    if(!s) return 1;
    for(n=0; s[n]; ++n) {
        ch=(unsigned char)s[n];
        if(n>=cap || ch<32 || ch>126) return 0;
    }
    return 1;
}
static unsigned int header_bit(const unsigned char *name, unsigned long len)
{
    static const char *const permitted[] = {
        "accept","accept-language","if-match","if-none-match",
        "if-modified-since","if-unmodified-since"
    };
    unsigned int i;
    for(i=0;i<sizeof(permitted)/sizeof(permitted[0]);++i)
        if(eq(name,len,permitted[i])) return 1U<<i;
    return 0;
}
static int request_headers_ok(const char *headers)
{
    const unsigned char *s=(const unsigned char*)headers;
    unsigned long n,a,k; unsigned int mask,bit;
    if(!s) return 1;
    mask=0; n=0;
    while(s[n]) {
        a=n;
        while(n<HA_REQUEST_HEADERS && (alpha(s[n])||s[n]=='-')) ++n;
        if(n>=HA_REQUEST_HEADERS || s[n]!=':') return 0;
        bit=header_bit(s+a,n-a);
        if(!bit || (mask&bit)) return 0;
        mask|=bit; ++n;
        if(n>=HA_REQUEST_HEADERS || s[n]!=' ') return 0;
        ++n; k=n;
        while(n<HA_REQUEST_HEADERS && s[n]>=32 && s[n]<=126) ++n;
        if(n==k || n+1>=HA_REQUEST_HEADERS || s[n]!='\r' || s[n+1]!='\n') return 0;
        n+=2;
    }
    return 1;
}
static int append(HAClient *c, const void *p, unsigned long n)
{
    if(n>sizeof(c->request)-c->request_len) return 0;
    if(n) memcpy(c->request+c->request_len,p,n);
    c->request_len+=n;
    return 1;
}
static int text(HAClient *c, const char *p)
{
    return append(c,p,(unsigned long)strlen(p));
}
static int length_header(HAClient *c, unsigned long n)
{
    char buf[sizeof(unsigned long)*3];
    unsigned long i=sizeof(buf);
    do { buf[--i]=(char)('0'+n%10); n/=10; } while(n);
    return text(c,"Content-Length: ") && append(c,buf+i,sizeof(buf)-i) && text(c,"\r\n");
}
static int begin_request(HAClient *c, const HATransportPolicy *policy,
                    const char *method, const char *host, const char *path,
                    const char *hdr, const char *content_type,
                    const void *body, unsigned long body_len, unsigned long now)
{
    OSTLSConfig cfg; OSErr err; int entity;
    if(!c) return -2;
    if(c->tls) return -3;
    HA_Init(c);
#ifdef REALBASIC_TLS_EXPERIMENTAL_PAIRED
    /* The paired candidate may not accidentally use the old open path. */
    if(!policy) return fail(c,-23);
#endif
    if(policy && (!policy->create || !policy->check_open || !policy->dispose))
        return fail(c,-23);
    c->policy=policy;
    if(!method || !host_ok(host) || !path_ok(path)) return fail(c,-4);
    entity=!strcmp(method,"POST")||!strcmp(method,"PUT")||!strcmp(method,"PATCH");
    c->is_head=!strcmp(method,"HEAD");
    if(!entity && !c->is_head && strcmp(method,"GET") &&
       strcmp(method,"DELETE") && strcmp(method,"OPTIONS")) return fail(c,-5);
    if(body_len>HA_REQUEST_BODY || (body_len && !body) ||
       (!entity && (body_len || (content_type && *content_type))) ||
       !visible_value(content_type,HA_CONTENT_TYPE) ||
       !request_headers_ok(hdr)) return fail(c,-6);
    if(!text(c,method) || !text(c," ") || !text(c,path) ||
       !text(c," HTTP/1.1\r\nHost: ") || !text(c,host) ||
       !text(c,"\r\nAccept-Encoding: identity\r\nConnection: close\r\n") ||
       (entity && !length_header(c,body_len)) ||
       (entity && content_type && *content_type &&
           (!text(c,"Content-Type: ") || !text(c,content_type) || !text(c,"\r\n"))) ||
       (hdr && !text(c,hdr)) || !text(c,"\r\n") || !append(c,body,body_len)) return fail(c,-6);
    c->started=now; c->timeout=3600;
    memset(&cfg,0,sizeof(cfg)); cfg.host=host; cfg.server_name=host;
    cfg.port=443; cfg.connect_timeout_ticks=900; cfg.handshake_timeout_ticks=1800;
    if(policy) {
        memcpy(c->verified_name,host,strlen(host)+1);
        cfg.server_name=c->verified_name;
        err=policy->create(&c->tls,&cfg);
    } else err=OSTLS_New(&c->tls,&cfg);
    if(err||!c->tls) return fail(c,err ? err : -23);
    c->phase=HA_CONNECT;
    err=OSTLS_Start(c->tls); if(err) return fail(c,err);
    return 0;
}
int HA_BeginRequest(HAClient *c, const char *method, const char *host,
                    const char *path, const char *hdr, const char *content_type,
                    const void *body, unsigned long body_len, unsigned long now)
{
    return begin_request(c,0,method,host,path,hdr,content_type,body,body_len,now);
}
int HA_BeginRequestWithTransport(HAClient *c, const HATransportPolicy *policy,
                    const char *method, const char *host, const char *path,
                    const char *hdr, const char *content_type,
                    const void *body, unsigned long body_len, unsigned long now)
{
    if(!c) return -2;
    if(c->tls) return -3;
    if(!policy) { HA_Init(c); return fail(c,-23); }
    return begin_request(c,policy,method,host,path,hdr,content_type,body,body_len,now);
}
int HA_Begin(HAClient *c, const char *host, const char *path, unsigned long now)
{
    return HA_BeginRequest(c,"GET",host,path,0,0,0,0,now);
}
enum { HC_OFF, HC_SIZE, HC_DATA, HC_DATA_CR, HC_DATA_LF, HC_TRAILER, HC_END };
/* Strict CRLF syntax; duplicate CL is rejected, even when equal. */
static int headers(HAClient *c)
{
    unsigned long p,e,k,v,last,val,i; int have,te,empty,metadata;
    unsigned char *b=c->response;
    if(c->header_end < 16 || (memcmp(b,"HTTP/1.1 ",9)&&memcmp(b,"HTTP/1.0 ",9))) return -10;
    if(!digit(b[9])||!digit(b[10])||!digit(b[11])||b[12]!=' ') return -10;
    c->http_status=(b[9]-'0')*100+(b[10]-'0')*10+b[11]-'0';
    if(c->http_status<200||c->http_status>=600) return -11;
    empty=c->is_head||c->http_status==204||c->http_status==205||c->http_status==304;
    metadata=(c->is_head||c->http_status==304)&&c->http_status!=204&&c->http_status!=205;
    p=0; while(p+1<c->header_end && !(b[p]=='\r'&&b[p+1]=='\n')) ++p;
    if(p+1>=c->header_end) return -10;
    for(i=13;i<p;++i) if((b[i]<32&&b[i]!='\t')||b[i]==127) return -10;
    p+=2; have=0; te=0;
    while(p+2<c->header_end) {
        e=p; while(e+1<c->header_end && !(b[e]=='\r'&&b[e+1]=='\n')) ++e;
        if(e+1>=c->header_end) return -12;
        k=p; while(k<e && b[k]!=':') {
            if(!alpha(b[k])&&!digit(b[k])&&b[k]!='-'&&b[k]!='_') return -12;
            ++k;
        }
        if(k==p||k==e) return -12;
        v=k+1; while(v<e&&(b[v]==' '||b[v]=='\t')) ++v;
        last=e; while(last>v&&(b[last-1]==' '||b[last-1]=='\t')) --last;
        for(i=v;i<last;++i) if((b[i]<32&&b[i]!='\t')||b[i]==127) return -12;
        if(eq(b+p,k-p,"transfer-encoding")) {
            /* No parameters, coding chains, repeats, or HTTP/1.0 use. */
            if((empty && !metadata) || te || b[7]!='1' ||
               !eq(b+v,last-v,"chunked")) return -13;
            te=1;
        }
        if(!empty && eq(b+p,k-p,"content-encoding")&&!eq(b+v,last-v,"identity")) return -13;
        if(eq(b+p,k-p,"content-length")) {
            if(have||v==last) return -14;
            val=0;
            for(i=v;i<last;++i) {
                if(!digit(b[i])) return -14;
                /* Metadata may describe large representations; never allocate from it. */
                if(val>(HA_LIMIT-(b[i]-'0'))/10) val=HA_LIMIT+1;
                else val=val*10+(b[i]-'0');
            }
            c->expected=val; have=1;
        }
        p=e+2;
    }
    if(have && te) return -14;
    if(c->http_status==204 && have) return -14;
    if(c->http_status==205 && have && c->expected!=0) return -14;
    if(!empty && !have && !te) return -15;
    if(te && !empty) c->chunk_state=HC_SIZE;
    if(empty) c->expected=0;
    else if(c->expected>HA_LIMIT) return -14;
    return 0;
}
static int http_token(unsigned char x)
{
    return alpha(x)||digit(x)||(x && strchr("!#$%&'*+-.^`_|~",x)!=0);
}
static int http_ows(unsigned char x) { return x==' '||x=='\t'; }
static int hex_digit(unsigned char x)
{
    if(digit(x)) return x-'0';
    if(x>='a' && x<='f') return x-'a'+10;
    if(x>='A' && x<='F') return x-'A'+10;
    return -1;
}
/* RFC 9112 chunk-ext: syntactically validate unknown extensions, then ignore
 * them. Whitespace is permitted around delimiters, not after the final item. */
static int chunk_ext_ok(const unsigned char *s, unsigned long p, unsigned long n)
{
    unsigned long a,q; unsigned char x; int quote;
    while(p<n) {
        while(p<n && http_ows(s[p])) ++p;
        if(p==n || s[p++]!=';') return 0;
        while(p<n && http_ows(s[p])) ++p;
        a=p; while(p<n && http_token(s[p])) ++p;
        if(p==a) return 0;
        q=p; while(q<n && http_ows(s[q])) ++q;
        if(q==n || s[q]!='=') continue;
        p=q+1; while(p<n && http_ows(s[p])) ++p;
        if(p==n) return 0;
        if(s[p]!='"') {
            a=p; while(p<n && http_token(s[p])) ++p;
            if(p==a) return 0;
        } else {
            ++p; quote=0;
            while(p<n) {
                x=s[p++];
                if(x=='"') { quote=1; break; }
                if(x=='\\') { if(p==n) return 0; x=s[p++]; }
                if((x<32 && x!='\t') || x==127) return 0;
            }
            if(!quote) return 0;
        }
    }
    return 1;
}
static int trailer_ok(const unsigned char *s, unsigned long n)
{
    static const char *const forbidden[]={
        "content-length", "transfer-encoding", "trailer", "connection",
        "keep-alive", "upgrade", "host", "content-encoding", "content-type",
        "content-range", "authorization", "proxy-authorization",
        "www-authenticate", "proxy-authenticate"
    };
    unsigned long k,p; unsigned int i;
    k=0; while(k<n && http_token(s[k])) ++k;
    if(!k || k==n || s[k]!=':') return 0;
    for(i=0;i<sizeof(forbidden)/sizeof(forbidden[0]);++i)
        if(eq(s,k,forbidden[i])) return 0;
    for(p=k+1;p<n;++p) if((s[p]<32 && s[p]!='\t') || s[p]==127) return 0;
    return 1;
}
static int chunk_line_done(HAClient *c)
{
    unsigned long i,n,room,v; int d;
    n=c->chunk_line_len;
    if(c->chunk_state==HC_TRAILER) {
        if(!n) c->chunk_state=HC_END;
        else if(!trailer_ok(c->chunk_line,n)) return -24;
    } else {
        i=0; v=0; room=HA_LIMIT-c->expected;
        while(i<n && (d=hex_digit(c->chunk_line[i]))>=0) {
            if((unsigned long)d>room || v>(room-(unsigned long)d)/16) return -24;
            v=v*16+(unsigned long)d; ++i;
        }
        if(!i || !chunk_ext_ok(c->chunk_line,i,n)) return -24;
        c->chunk_left=v;
        c->chunk_state=v ? HC_DATA : HC_TRAILER;
    }
    c->chunk_line_len=0; c->chunk_cr=0;
    return 0;
}
/* Initial input may alias response immediately after header_end. Decoded
 * output cannot overtake consumed wire input, and memmove allows overlap. */
static int consume_chunks(HAClient *c, const unsigned char *wire, unsigned long len)
{
    unsigned long i,take; unsigned char x; int err;
    if(len>HA_CHUNK_WIRE-c->chunk_wire) return -24;
    c->chunk_wire+=len;
    i=0;
    while(i<len) {
        if(c->chunk_state==HC_END) return -17; /* unsolicited bytes; never reuse */
        if(c->chunk_state==HC_DATA) {
            take=len-i; if(take>c->chunk_left) take=c->chunk_left;
            memmove(c->response+c->header_end+c->expected,wire+i,(size_t)take);
            c->expected+=take; c->chunk_left-=take; i+=take;
            if(!c->chunk_left) c->chunk_state=HC_DATA_CR;
            continue;
        }
        x=wire[i++];
        if(c->chunk_state==HC_DATA_CR) {
            if(x!='\r') return -24;
            c->chunk_state=HC_DATA_LF;
        } else if(c->chunk_state==HC_DATA_LF) {
            if(x!='\n') return -24;
            c->chunk_state=HC_SIZE;
        } else {
            if(c->chunk_state==HC_TRAILER && ++c->chunk_trailer_bytes>HA_CHUNK_TRAILERS)
                return -24;
            if(c->chunk_cr) {
                if(x!='\n') return -24;
                err=chunk_line_done(c); if(err) return err;
            } else if(x=='\r') {
                c->chunk_cr=1;
            } else {
                if(x=='\n' || c->chunk_line_len==HA_CHUNK_LINE) return -24;
                c->chunk_line[c->chunk_line_len++]=x;
            }
        }
    }
    return 0;
}
static void complete(HAClient *c)
{
    c->response[c->header_end+c->expected]=0;
    OSTLS_GetDiagnostics(c->tls,&c->diagnostic);
    c->phase=HA_DONE; release_tls(c);
}
static int consume(HAClient *c)
{
    unsigned long i; int err;
    if(!c->header_end) {
        for(i=3;i<c->used && i<HA_HEADERS;++i) {
            if(!memcmp(c->response+i-3,"\r\n\r\n",4)) { c->header_end=i+1; break; }
        }
        if(!c->header_end) return c->used>=HA_HEADERS ? -16 : 0;
        err=headers(c); if(err) return err;
        if(c->chunk_state) {
            err=consume_chunks(c,c->response+c->header_end,c->used-c->header_end);
            if(!err && c->chunk_state==HC_END) complete(c);
            return err;
        }
    }
    if(c->used-c->header_end>c->expected) return -17;
    if(c->used-c->header_end==c->expected) complete(c);
    return 0;
}
HAPhase HA_Poll(HAClient *c, unsigned long now)
{
    OSTLSEvent ev; OSTLSState state; OSErr err; UInt32 n, cap; int parsed;
    unsigned char *read_at;
    if(!c||!c->tls) return c ? c->phase : HA_FAILED;
    /* Mask preserves 32-bit wrapping on LP64 host tests as on Classic PPC. */
    if(((now-c->started)&0xffffffffUL)>=c->timeout) { fail(c,-18); return c->phase; }
    err=OSTLS_Pump(c->tls,2,&ev); state=OSTLS_GetState(c->tls);
    if(err||state==kOSTLSStateFailed||ev==kOSTLSEventFailed) {
        fail(c,err ? err : OSTLS_GetLastError(c->tls)); return c->phase;
    }
    if(c->phase==HA_CONNECT && state==kOSTLSStateOpen) {
        if(c->policy && !c->policy->check_open(c->tls,c->verified_name)) {
            fail(c,-23); return c->phase;
        }
        c->phase=HA_SEND;
    } else if(c->policy && c->phase==HA_CONNECT &&
              (state==kOSTLSStateClosing || state==kOSTLSStateClosed)) {
        fail(c,-22); return c->phase;
    }
    if(c->phase==HA_SEND && state==kOSTLSStateOpen) {
        n=0; err=OSTLS_Write(c->tls,c->request+c->sent,(UInt32)(c->request_len-c->sent),&n);
        if(err||n>c->request_len-c->sent) { fail(c,err ? err : -19); return c->phase; }
        c->sent+=n; if(c->sent==c->request_len) c->phase=HA_READ;
    }
    if(state==kOSTLSStateOpen||state==kOSTLSStateClosing||state==kOSTLSStateClosed) {
        read_at=c->chunk_state ? c->chunk_read : c->response+c->used;
        cap=(UInt32)(c->chunk_state ? sizeof(c->chunk_read) : sizeof(c->response)-1-c->used);
        n=0; err=OSTLS_Read(c->tls,read_at,cap,&n);
        if(err||n>cap) { fail(c,err ? err : -20); return c->phase; }
        if(c->phase!=HA_READ && n) { fail(c,-21); return c->phase; }
        if(c->chunk_state) {
            parsed=consume_chunks(c,read_at,n);
            if(!parsed && c->chunk_state==HC_END) complete(c);
        } else {
            c->used+=n;
            parsed=consume(c);
        }
        if(parsed) fail(c,parsed);
        if(c->tls && !n && state==kOSTLSStateClosed) fail(c,-22);
    }
    return c->phase;
}
const unsigned char *HA_ResponseHeaders(const HAClient *c, unsigned long *len)
{
    unsigned long p;
    if(len) *len=0;
    if(!c||c->phase!=HA_DONE) return 0;
    p=0;
    while(p+1<c->header_end && !(c->response[p]=='\r'&&c->response[p+1]=='\n')) ++p;
    p+=2;
    if(len) *len=c->header_end-p-2;
    return c->response+p;
}
const unsigned char *HA_Body(const HAClient *c, unsigned long *len)
{
    if(len) *len=0;
    if(!c||c->phase!=HA_DONE) return 0;
    if(len) *len=c->expected;
    return c->response+c->header_end;
}
