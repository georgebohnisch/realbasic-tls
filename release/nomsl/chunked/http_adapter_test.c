/* No network: mock the pinned TLS API and drive the original HTTP adapter. */
#include "https_adapter.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct OSTLSConnection { int live; };
static OSTLSConnection mock;
static HAClient client;
static const char *reply;
static unsigned long rd, wr, wc, rc, connects, writes, reply_len, first_read;
static int closed, reject_tls, pause_read;
static char wire[sizeof(client.request)+1];

OSErr OSTLS_New(OSTLSConnection **out,const OSTLSConfig *cfg) {
    assert(!mock.live && cfg->port==443 && strcmp(cfg->host,cfg->server_name)==0);
    mock.live=1; *out=&mock; ++connects; return 0;
}
OSErr OSTLS_Start(OSTLSConnection *m) { assert(m->live); return 0; }
void OSTLS_Close(OSTLSConnection *m) { assert(m->live); }
void OSTLS_Dispose(OSTLSConnection *m) { assert(m->live); m->live=0; }
OSErr OSTLS_Pump(OSTLSConnection *m,UInt32 steps,OSTLSEvent *event) {
    assert(m->live && steps>0);
    *event=reject_tls ? kOSTLSEventFailed : kOSTLSEventNone;
    return 0;
}
OSTLSState OSTLS_GetState(OSTLSConnection *m) {
    assert(m->live);
    if(reject_tls) return kOSTLSStateFailed;
    return closed ? kOSTLSStateClosed : kOSTLSStateOpen;
}
OSErr OSTLS_GetLastError(OSTLSConnection *m) { assert(m->live); return -99; }
void OSTLS_GetDiagnostics(OSTLSConnection *m,OSTLSDiagnostics *d) {
    assert(m->live); d->br_err=reject_tls ? 54 : 0;
}
OSErr OSTLS_Write(OSTLSConnection *m,const void *b,UInt32 n,UInt32 *w) {
    assert(m->live); ++writes;
    if(n>wc) n=wc;
    assert(wr+n<sizeof(wire));
    memcpy(wire+wr,b,(size_t)n); wr+=n; wire[wr]=0; *w=n; return 0;
}
OSErr OSTLS_Read(OSTLSConnection *m,void *b,UInt32 n,UInt32 *r) {
    unsigned long avail; assert(m->live);
    *r=0;
    if(client.sent<client.request_len) return 0;
    if(pause_read && rd>0) { pause_read=0; return 0; }
    avail=reply_len-rd;
    if(rd==0 && first_read && n>first_read) n=first_read;
    else if(n>rc) n=rc;
    if(n>avail) n=avail;
    memcpy(b,reply+rd,(size_t)n); rd+=n; *r=n;
    if(!n) closed=1;
    return 0;
}
static void prep(const char *s) {
    assert(!mock.live);
    reply=s; reply_len=(unsigned long)strlen(s); first_read=0; rd=wr=0; wc=11;rc=7; closed=reject_tls=pause_read=0; wire[0]=0;
}
static HAPhase run(void) {
    unsigned long t; HAPhase p=HA_IDLE;
    for(t=1;t<3599;++t) {
        p=HA_Poll(&client,t);
        if(p==HA_DONE||p==HA_FAILED) return p;
    }
    assert(0); return p;
}
static void status(const char *method,const char *rsp,int expected,const char *body) {
    unsigned long n;
    const unsigned char *b;
    prep(rsp);
    assert(!HA_BeginRequest(&client,method,"example.invalid","/",0,0,0,0,0));
    assert(run()==HA_DONE && client.error==0 && client.http_status==expected);
    b=HA_Body(&client,&n);
    assert(b && n==strlen(body) && !memcmp(b,body,(size_t)n));
}
static void bad_request(const char *method,const char *host,const char *path,const char *headers,
                        const char *type,const void *body,unsigned long n) {
    unsigned long old=connects;
    assert(HA_BeginRequest(&client,method,host,path,headers,type,body,n,0)<0);
    assert(!mock.live && connects==old && client.phase==HA_FAILED);
}
static void bad_reply(const char *method,const char *rsp,int err) {
    unsigned long n=123;
    prep(rsp);
    assert(!HA_BeginRequest(&client,method,"example.invalid","/",0,0,0,0,0));
    assert(run()==HA_FAILED && client.error==err);
    assert(!HA_Body(&client,&n) && !n);
}

#define CHUNKED "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
static void expect_chunk_reply(unsigned long n, int code)
{
    unsigned long len;
    const unsigned char *b;
    wc=4096;
    assert(!HA_Begin(&client,"example.invalid","/",0));
    assert(run()==(code ? HA_FAILED : HA_DONE) && client.error==code);
    assert(!mock.live && client.http_status==200);
    b=HA_Body(&client,&len);
    assert(code ? !b && !len : b && len==n && b[len]==0);
}
static void chunk_tests(void)
{
    static const char response[]=
        "HTTP/1.1 200 OK\r\ntRaNsFeR-EnCoDiNg:\tChUnKeD \r\n"
        "Trailer: Content-Digest\r\nX-Start: yes\r\n\r\n"
        "A ; five= \"a\\\" b\"; next = hi\r\n0123456789\r\n"
        "0001;x\r\nZ\r\n000;final\r\nContent-Digest: sha-256=:xyz:\r\nX*Field: v\r\n\r\n";
    static const char binary[]=CHUNKED "3\r\nA\0B\r\n0\r\n\r\n";
    static char large[HA_CHUNK_WIRE+HA_HEADERS+16];
    static const char expected_headers[]=
        "tRaNsFeR-EnCoDiNg:\tChUnKeD \r\nTrailer: Content-Digest\r\nX-Start: yes\r\n";
    unsigned long i,j,n,start;
    const unsigned char *p;
    /* All single initial split points independently, then one-byte delivery. */
    for(i=1;i<sizeof(response);++i) {
        prep(response); first_read=i; rc=65536;
        expect_chunk_reply(11,0);
        assert(!memcmp(HA_Body(&client,0),"0123456789Z",11));
        p=HA_ResponseHeaders(&client,&n);
        assert(p && n==sizeof(expected_headers)-1 && !memcmp(p,expected_headers,n));
    }
    prep(response); rc=1; expect_chunk_reply(11,0);
    prep(response); rc=11; pause_read=1; expect_chunk_reply(11,0);
    /* Every strict prefix of a valid body is truncated, never successful EOF. */
    start=(unsigned long)(strstr(response,"\r\n\r\n")-response)+4;
    for(i=start;i<sizeof(response)-1;++i) {
        prep(response); reply_len=i;
        expect_chunk_reply(0,-22);
    }
    prep(binary); reply_len=sizeof(binary)-1; rc=65536;
    expect_chunk_reply(3,0); assert(!memcmp(HA_Body(&client,0),"A\0B",3));
    status("GET",CHUNKED "0\r\n\r\n",200,"");
    bad_reply("GET",CHUNKED "0\r\nX: y\r\n \r\n\r\n",-24);
    bad_reply("GET",CHUNKED "0\r\nContent-Length: 2\r\n\r\n",-24);
    bad_reply("GET",CHUNKED "0\r\nTransfer-Encoding: chunked\r\n\r\n",-24);
    bad_reply("GET",CHUNKED "+1\r\na\r\n0\r\n\r\n",-24);
    bad_reply("GET",CHUNKED "1\nabc",-24);
    bad_reply("GET",CHUNKED "1\rXabc",-24);
    bad_reply("GET",CHUNKED "1\r\naX\n0\r\n\r\n",-24);
    bad_reply("GET",CHUNKED "1\r\na\rX0\r\n\r\n",-24);
    bad_reply("GET",CHUNKED "10001\r\n",-24);
    bad_reply("GET",CHUNKED "FFFFFFFFFFFFFFFFFFFFFFFF\r\n",-24);
    bad_reply("GET",CHUNKED "0;x=\"abc\\\r\n\r\n",-24);
    bad_reply("GET",CHUNKED "0;=bad\r\n\r\n",-24);
    bad_reply("GET",CHUNKED "0;x=\r\n\r\n",-24);
    bad_reply("GET",CHUNKED "0;foo \r\n\r\n",-24);
    prep(CHUNKED "0\r\n\r\nextra"); rc=65536; expect_chunk_reply(0,-17);
    strcpy(large,CHUNKED "10000\r\n"); start=(unsigned long)strlen(large);
    memset(large+start,'a',HA_LIMIT);
    strcpy(large+start+HA_LIMIT,"\r\n0\r\n\r\n");
    prep(large); rc=179;
    expect_chunk_reply(HA_LIMIT,0);
    p=HA_Body(&client,0);
    for(i=0;i<HA_LIMIT;++i) assert(p[i]=='a');
    prep(large); rc=65536; expect_chunk_reply(HA_LIMIT,0); /* aliases initial wire */
    strcpy(large+start+HA_LIMIT,"\r\n1\r\nX\r\n0\r\n\r\n");
    prep(large); rc=179; expect_chunk_reply(0,-24);
    strcpy(large,CHUNKED "0;"); start=(unsigned long)strlen(large);
    memset(large+start,'x',HA_CHUNK_LINE-2);
    strcpy(large+start+HA_CHUNK_LINE-2,"\r\n\r\n");
    prep(large); rc=13; expect_chunk_reply(0,0);
    strcpy(large+start+HA_CHUNK_LINE-2,"x\r\n\r\n");
    prep(large); rc=13; expect_chunk_reply(0,-24);
    strcpy(large,CHUNKED "0\r\n"); start=(unsigned long)strlen(large);
    /* Trailer budget includes CRLF, including the final blank line. */
    for(i=0;i<8;++i) {
        large[start]='X'; large[start+1]=':';
        memset(large+start+2,'v',1018);
        memcpy(large+start+1020,"\r\n",2); start+=1022;
    }
    strcpy(large+start,"X:abcdefghij\r\n\r\n"); /* 8176 + 16 = 8192 */
    prep(large); rc=19; expect_chunk_reply(0,0);
    strcpy(large+start,"X:abcdefghijk\r\n\r\n");
    prep(large); rc=19; expect_chunk_reply(0,-24);
    strcpy(large,CHUNKED); start=(unsigned long)strlen(large);
    for(i=start,j=0;i+1010<=HA_CHUNK_WIRE+start-5;i+=1010,++j) {
        memcpy(large+i,"1;x=",4);
        memset(large+i+4,'a',1001);
        memcpy(large+i+1005,"\r\nz\r\n",5);
    }
    assert(j<HA_LIMIT && i<sizeof(large)-6);
    /* Exact wire budget with legal framing, then overflow it by one byte. */
    n=HA_CHUNK_WIRE-(i-start)-4; /* terminal line plus both CRLF pairs */
    assert(n>=4 && n<HA_CHUNK_LINE && i+n+6<sizeof(large));
    memcpy(large+i,"0;x=",4);
    memset(large+i+4,'a',n-4);
    strcpy(large+i+n,"\r\n\r\n");
    prep(large); rc=2048; expect_chunk_reply(j,0);
    strcpy(large+i+n,"a\r\n\r\n");
    prep(large); rc=2048; expect_chunk_reply(0,-24);
}
int main(void) {
    static const char *const methods[]={"GET","POST","HEAD","PUT","PATCH","DELETE","OPTIONS"};
    static const unsigned char payload[]={0x41,0,0xc3,0xa9};
    static const char *const bad_headers[]={
        "Host: bad.invalid\r\n","Content-Length: 1\r\n","Transfer-Encoding: chunked\r\n",
        "Accept-Encoding: gzip\r\n","Connection: keep-alive\r\n","Expect: 100-continue\r\n",
        "Authorization: Basic abc\r\n","Cookie: example=1\r\n","Proxy-Authorization: nope\r\n",
        "Content-Type: text/html\r\n","Accept: x\r\naccept: y\r\n","Accept: x\n",
        "Accept: x\r\n\r\n","Accept: x\r\n y\r\n","Accept : x\r\n","Accept: \r\n",
        "Accept: x\r\nHost: redirected.invalid\r\n","Accept: x\r\n\r\nPOST /other HTTP/1.1\r\n"
    };
    static char big[HA_REQUEST_BODY];
    unsigned int i; int entity; char line[80]; const char *header_end;
    unsigned long before, length;
    const unsigned char *response_headers;
    HA_Init(&client);
    for(i=0;i<sizeof(methods)/sizeof(methods[0]);++i) {
        prep("HTTP/1.1 204 No Content\r\n\r\n");
        entity=(i==1||i==3||i==4);
        assert(!HA_BeginRequest(&client,methods[i],"example.invalid","/test?q=1",
              "Accept: application/json\r\nIf-None-Match: \"xyz\"\r\n",
              entity?"application/octet-stream":0,entity?payload:0,entity?sizeof(payload):0,0));
        assert(run()==HA_DONE && client.http_status==204);
        strcpy(line,methods[i]); strcat(line," /test?q=1 HTTP/1.1\r\n");
        assert(!strncmp(wire,line,strlen(line)));
        assert(strstr(wire,"\r\nHost: example.invalid\r\n"));
        assert(strstr(wire,"\r\nAccept: application/json\r\n"));
        header_end=strstr(wire,"\r\n\r\n"); assert(header_end); header_end+=4;
        assert(wr-(unsigned long)(header_end-wire)==(entity?sizeof(payload):0));
        if(entity) {
            assert(strstr(wire,"\r\nContent-Length: 4\r\n"));
            assert(strstr(wire,"\r\nContent-Type: application/octet-stream\r\n"));
            assert(!memcmp(header_end,payload,sizeof(payload)));
        } else assert(!strstr(wire,"\r\nContent-Length:"));
    }
    prep("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"); wc=512;
    assert(!HA_BeginRequest(&client,"POST","example.invalid","/",0,0,big,sizeof(big),0));
    assert(run()==HA_DONE && strstr(wire,"\r\nContent-Length: 65536\r\n"));
    prep("HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\n\r\n");
    assert(!HA_BeginRequest(&client,"PUT","example.invalid","/",0,0,0,0,0));
    assert(run()==HA_DONE && client.http_status==411 && strstr(wire,"\r\nContent-Length: 0\r\n"));
    bad_request("TRACE","example.invalid","/",0,0,0,0);
    bad_request("CONNECT","example.invalid","/",0,0,0,0);
    bad_request("get","example.invalid","/",0,0,0,0);
    bad_request("GET\r\n","example.invalid","/",0,0,0,0);
    bad_request("GET","user@example.invalid","/",0,0,0,0);
    bad_request("GET","example.invalid","//other.invalid/",0,0,0,0);
    bad_request("GET","example.invalid","/x%zz",0,0,0,0);
    bad_request("GET","example.invalid","/x\r\ny",0,0,0,0);
    bad_request("HEAD","example.invalid","/",0,0,payload,sizeof(payload));
    bad_request("PATCH","example.invalid","/",0,"text/plain\r\nFoo: x",payload,sizeof(payload));
    bad_request("PATCH","example.invalid","/",0,0,0,1);
    bad_request("PATCH","example.invalid","/",0,0,big,sizeof(big)+1);
    for(i=0;i<sizeof(bad_headers)/sizeof(bad_headers[0]);++i)
        bad_request("GET","example.invalid","/",bad_headers[i],0,0,0);
    status("HEAD","HTTP/1.1 200 OK\r\n\r\n",200,"");
    status("HEAD","HTTP/1.1 404 Not Found\r\nContent-Length: 999999999999999999\r\nContent-Encoding: gzip\r\n\r\n",404,"");
    status("HEAD","HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",200,"");
    status("GET","HTTP/1.1 304 Not Modified\r\n\r\n",304,"");
    status("GET","HTTP/1.1 304 Not Modified\r\nContent-Length: 1\r\n\r\n",304,"");
    status("GET","HTTP/1.1 204 No Content\r\n\r\n",204,"");
    status("GET","HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n",205,"");
    before=connects;
    status("GET","HTTP/1.1 302 Found\r\nLocation: https://other.invalid/\r\nContent-Length: 0\r\n\r\n",302,"");
    response_headers=HA_ResponseHeaders(&client,&length);
    assert(response_headers && length==strlen("Location: https://other.invalid/\r\nContent-Length: 0\r\n"));
    assert(!memcmp(response_headers,"Location: https://other.invalid/\r\nContent-Length: 0\r\n",(size_t)length));
    assert(connects==before+1 && !strstr(wire,"other.invalid"));
    status("GET","HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nbad",404,"bad");
    status("DELETE","HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr",500,"err");
    bad_reply("GET","HTTP/1.1 200 OK\r\n\r\n",-15);
    bad_reply("GET","HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n",-14);
    bad_reply("GET","HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nx",-22);
    bad_reply("GET","HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",-14);
    chunk_tests();
    bad_reply("GET","HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",-13);
    bad_reply("GET","HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked;v=1\r\n\r\n",-13);
    bad_reply("GET","HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",-13);
    bad_reply("GET","HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",-14);
    bad_reply("GET","HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",-13);
    bad_reply("GET","HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",-14);
    bad_reply("HEAD","HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 12\r\n\r\n",-14);
    bad_reply("GET","HTTP/1.1 205 Reset Content\r\nContent-Length: 1\r\n\r\n",-14);
    bad_reply("GET","HTTP/1.1 103 Early Hints\r\n\r\n",-11);
    bad_reply("GET","HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Encoding: gzip\r\n\r\n",-13);
    prep("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); reject_tls=1;
    before=writes; assert(!HA_Begin(&client,"example.invalid","/",0));
    assert(run()==HA_FAILED && client.error==-99 && client.diagnostic.br_err==54 && writes==before);
    puts("HTTP request serialization, response framing and TLS failure contract passed (mock only)");
    return 0;
}
