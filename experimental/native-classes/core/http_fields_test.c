#include "http_fields.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
typedef struct { const char **e; int left; int fail; } Bits;
static int map(void *ctx,const char *k,size_t kn,const char *v,size_t vn)
{
    Bits *c=(Bits *)ctx;
    if(c->fail)return 0;
    assert(c->left-- > 0);
    assert(strlen(c->e[0])==kn && !memcmp(k,c->e[0],kn));
    assert(strlen(c->e[1])==vn && !memcmp(v,c->e[1],vn));
    c->e+=2;
    return 1;
}
int main(void)
{
    static const char input[]="X-First: \tAa Bb \t\r\nSet-Cookie: cookie=one\r\nX-Empty: \r\nx-FIRST: overwrite\r\n x: malformed\r\n";
    static const char fixed[]="X-First: \tAa Bb \t\r\nSet-Cookie: cookie=one\r\nX-Empty: \r\nx-FIRST: overwrite\r\nNEXT: \377\r\n";
    static char max[8192];
    const char *wanted[]={"x-first","Aa Bb","x-empty","","next","\377"};
    size_t i; Bits h; h.e=wanted;h.left=3;h.fail=0;
    assert(RBTLSVisitHeaders(input,sizeof(input)-1,map,&h)==RBTLS_FIELDS_INVALID && h.left==3);
    assert(RBTLSVisitHeaders(fixed,sizeof(fixed)-1,map,&h)==0 && h.left==0);
    assert(RBTLSVisitHeaders(0,0,map,&h)==0);
    assert(RBTLSVisitHeaders("X: sentinel\r\n",8193,map,&h)==RBTLS_FIELDS_INVALID);
    assert(RBTLSVisitHeaders("X: bad\n",7,map,&h)==RBTLS_FIELDS_INVALID);
    assert(RBTLSVisitHeaders("X: bad\0crlf\r\n",13,map,&h)==RBTLS_FIELDS_INVALID);
    assert(RBTLSVisitHeaders("X",1,map,&h)==RBTLS_FIELDS_INVALID);
    for(i=0;i<sizeof(max);i+=4)memcpy(max+i,i&4 ? "a:\r\n":"A:\r\n",4);
    h.e=wanted;wanted[0]="a";wanted[1]="";h.left=1;
    assert(RBTLSVisitHeaders(max,sizeof(max),map,&h)==0 && h.left==0);
    h.fail=1;
    assert(RBTLSVisitHeaders("x:\r\n",4,map,&h)==RBTLS_FIELDS_SINK_FAILED);
    puts("PASS response header conversion boundaries and duplicate/cookie compatibility.");
    return 0;
}
