#include "http_fields.h"
#include <stdlib.h>
#include <string.h>
#define MAX_FIELDS_BYTES 8192u
#define MAX_FIELDS (MAX_FIELDS_BYTES/4u)
typedef struct {
    const char *name;
    unsigned short p,n,v,m;
} Field;
static unsigned char lower_ascii(unsigned char c)
{return c>='A'&&c<='Z' ? (unsigned char)(c+('a'-'A')) : c;}
static int name_char(unsigned char raw)
{
    unsigned char c=lower_ascii(raw);
    return (c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_';
}
static int ascii_equal(const Field *a,const Field *b)
{return a->n==b->n&&!memcmp(a->name,b->name,a->n);}
static int name_order(const void *x,const void *y)
{
    const Field *a=(const Field *)x,*b=(const Field *)y;
    unsigned short n=a->n<b->n ? a->n:b->n;
    int cmp=memcmp(a->name,b->name,n);
    if(cmp)return cmp;
    if(a->n!=b->n)return a->n<b->n?-1:1;
    return a->p<b->p?-1:(a->p!=b->p);
}
static int field_order(const void *x,const void *y)
{
    const Field *a=(const Field *)x,*b=(const Field *)y;
    return a->p<b->p?-1:(a->p!=b->p);
}
int RBTLSVisitHeaders(const char *p,size_t size,RBTLSHeaderSink sink,void *ctx)
{
    char *names;
    Field *result;
    size_t i,j,k,value,last,end,n=0,used=0,kept=0;
    int code=0;
    if((size&&!p)||size>MAX_FIELDS_BYTES||!sink)return RBTLS_FIELDS_INVALID;
    if(!size)return 0;
    if(size<4u)return RBTLS_FIELDS_INVALID;
    names=(char *)malloc(size);
    result=(Field *)malloc((size/4u)*sizeof(*result));
    if(!names||!result){code=RBTLS_FIELDS_NO_MEMORY;goto done;}
    for(i=0;i<size;i=end+2){
        if(n>=MAX_FIELDS||n>=size/4u){code=RBTLS_FIELDS_INVALID;goto done;}
        for(j=i;j<size&&p[j]!=':';++j){
            if(!name_char((unsigned char)p[j])){code=RBTLS_FIELDS_INVALID;goto done;}
        }
        if(j==i||j==size){code=RBTLS_FIELDS_INVALID;goto done;}
        value=j+1;
        for(end=value;end<size&&p[end]!='\r';++end){
            unsigned char ch=(unsigned char)p[end];
            if((ch<32&&ch!='\t')||ch==127){code=RBTLS_FIELDS_INVALID;goto done;}
        }
        if(end+1>=size||p[end+1]!='\n'){code=RBTLS_FIELDS_INVALID;goto done;}
        while(value<end&&(p[value]==' '||p[value]=='\t'))++value;
        for(last=end;last>value&&(p[last-1]==' '||p[last-1]=='\t');--last){}
        result[n].name=names+used;
        result[n].p=(unsigned short)i; result[n].n=(unsigned short)(j-i);
        result[n].v=(unsigned short)value; result[n].m=(unsigned short)(last-value);
        for(k=i;k<j;++k)names[used++]=(char)lower_ascii((unsigned char)p[k]);
        if(j-i!=10||memcmp(result[n].name,"set-cookie",10))++n;
    }
    qsort(result,n,sizeof(*result),name_order);
    for(i=0;i<n;++i){
        if(!kept||!ascii_equal(&result[kept-1],&result[i]))result[kept++]=result[i];
    }
    qsort(result,kept,sizeof(*result),field_order);
    for(i=0;i<kept;++i){
        Field *f=&result[i];
        if(!sink(ctx,f->name,f->n,p+f->v,f->m)){code=RBTLS_FIELDS_SINK_FAILED;break;}
    }
done:
    free(result);free(names);return code;
}
