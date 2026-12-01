#include "http_config.h"
#include <stdlib.h>
#include <string.h>

static const char *const names[]={
 "accept","accept-language","if-match","if-none-match",
 "if-modified-since","if-unmodified-since"
};
enum { HEADER_COUNT=sizeof(names)/sizeof(names[0]) };

struct RFHTTPConfig {
 char *values[HEADER_COUNT];
 size_t length[HEADER_COUNT];
 unsigned char *body;
 size_t bodyLen;
 char type[HA_CONTENT_TYPE+1];
};

static void wipe(void *v,size_t n)
{
 volatile unsigned char *p=(volatile unsigned char *)v;
 while(n--)*p++=0;
}

static unsigned char lower(unsigned char c)
{return c>='A'&&c<='Z'?(unsigned char)(c+('a'-'A')):c;}

static int matches(const char *a,size_t n,const char *b)
{
 size_t i;
 if(!a||strlen(b)!=n)return 0;
 for(i=0;i<n;++i)if(lower((unsigned char)a[i])!=(unsigned char)b[i])return 0;
 return 1;
}

static int visible(const char *s,size_t n)
{
 size_t i;
 if(!s&&n)return 0;
 for(i=0;i<n;++i)if((unsigned char)s[i]<32||(unsigned char)s[i]>126)return 0;
 return 1;
}

RFHTTPConfig *RF_HTTPConfigNew(void)
{return (RFHTTPConfig *)calloc(1,sizeof(RFHTTPConfig));}

void RF_HTTPConfigClearHeaders(RFHTTPConfig *c)
{
 unsigned i;
 if(!c)return;
 for(i=0;i<HEADER_COUNT;++i){
    if(c->values[i]){wipe(c->values[i],c->length[i]);free(c->values[i]);}
    c->values[i]=0;c->length[i]=0;
 }
}

void RF_HTTPConfigFree(RFHTTPConfig *c)
{
 if(!c)return;
 RF_HTTPConfigClearHeaders(c);
 if(c->body){wipe(c->body,c->bodyLen);free(c->body);}
 wipe(c,sizeof(*c));free(c);
}

int RF_HTTPConfigHeader(RFHTTPConfig *c,const char *name,size_t nameLen,
                        const char *value,size_t valueLen)
{
 unsigned i,j;
 size_t used=0;
 char *replacement;
 if(!c)return RF_MEMORY;
 if(!valueLen||valueLen>=HA_REQUEST_HEADERS||!visible(value,valueLen))return -6;
 for(i=0;i<HEADER_COUNT&&!matches(name,nameLen,names[i]);++i){}
 if(i==HEADER_COUNT)return -6;
 for(j=0;j<HEADER_COUNT;++j){
    size_t n=j==i?valueLen:c->length[j];
    if(n)used+=strlen(names[j])+4+n;
 }
 /* Underlying adapter reserves space for final CRLF + terminating NUL. */
 if(used>=HA_REQUEST_HEADERS)return -6;
 replacement=(char *)malloc(valueLen);
 if(!replacement)return RF_MEMORY;
 memcpy(replacement,value,valueLen);
 if(c->values[i]){wipe(c->values[i],c->length[i]);free(c->values[i]);}
 c->values[i]=replacement;c->length[i]=valueLen;
 return 0;
}

int RF_HTTPConfigBody(RFHTTPConfig *c,const void *data,size_t len,const char *type,size_t typeLen)
{
 unsigned char *next=0;
 if(!c)return RF_MEMORY;
 if(len>HA_REQUEST_BODY||(!data&&len)||typeLen>=HA_CONTENT_TYPE||!visible(type,typeLen))return -6;
 if(len){
    next=(unsigned char *)malloc(len);
    if(!next)return RF_MEMORY;
    memcpy(next,data,len);
 }
 if(c->body){wipe(c->body,c->bodyLen);free(c->body);}
 c->body=next;c->bodyLen=len;
 wipe(c->type,sizeof(c->type));
 if(typeLen)memcpy(c->type,type,typeLen);
 return 0;
}

static const char *methodName(const char *method,size_t n,int *entity)
{
 static const char *const methods[]={"GET","POST","HEAD","PUT","PATCH","DELETE","OPTIONS"};
 unsigned i;
 if(!method||n>7)return 0;
 for(i=0;i<sizeof(methods)/sizeof(methods[0]);++i){
    if(strlen(methods[i])==n&&!memcmp(method,methods[i],n)){
        *entity=i==1||i==3||i==4;
        return methods[i];
    }
 }
 return 0;
}

static int split(const char *url,size_t n,char *host,char *path)
{
 size_t i,k,tail;
 if(!url||n<9||n>RF_HTTP_URL_LIMIT||!matches(url,8,"https://")||
    memchr(url,0,n)||memchr(url,'#',n))return 0;
 for(i=8;i<n&&url[i]!='/'&&url[i]!='?';++i){}
 if(i==8||i-8>253||memchr(url+8,':',i-8)||memchr(url+8,'@',i-8))return 0;
 for(k=8;k<i;++k)host[k-8]=(char)lower((unsigned char)url[k]);
 host[i-8]=0;tail=n-i;
 if(i==n||url[i]=='?'){path[0]='/';k=1;}else k=0;
 if(tail+k>1024)return 0;
 if(tail)memcpy(path+k,url+i,tail);
 path[tail+k]=0;return 1;
}

int RF_HTTPConfigBegin(RFHTTPConfig *c,RFHTTP *core,const char *method,size_t methodLen,
                       const char *url,size_t urlLen,unsigned long tick)
{
 char host[254],path[1025],fields[HA_REQUEST_HEADERS];
 char *out=fields;
 const char *verb;
 unsigned i;
 int entity,rc;
 if(!c||!core)return RF_MEMORY;
 verb=methodName(method,methodLen,&entity);
 if(!verb)return -5;
 if(!split(url,urlLen,host,path))return -4;
 for(i=0;i<HEADER_COUNT;++i)if(c->length[i]){
    size_t n=strlen(names[i]);
    memcpy(out,names[i],n);out+=n;
    *out++=':';*out++=' ';
    memcpy(out,c->values[i],c->length[i]);out+=c->length[i];
    *out++='\r';*out++='\n';
 }
 *out=0;
 rc=RF_HTTPBegin(core,verb,host,path,fields,entity?c->type:0,
                 entity?c->body:0,entity?(unsigned long)c->bodyLen:0,tick);
 if(rc)return rc;
 rc=RF_HTTPSetURL(core,url,urlLen);
 if(rc)RF_HTTPCancel(core);
 return rc;
}
