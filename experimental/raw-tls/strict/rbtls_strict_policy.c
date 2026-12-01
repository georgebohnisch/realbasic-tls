#include "rbtls_strict_policy.h"
#include <string.h>

static int letter(unsigned c)
{
 return (c>='A'&&c<='Z')||(c>='a'&&c<='z');
}

int RBTLS_StrictDNS(const char *s)
{
 unsigned i=0,label=0,letters=0;
 if(!s)return 0;
 for(;s[i];++i){
  unsigned c=(unsigned char)s[i];
  if(i>=253)return 0;
  if(c=='.'){
   if(!label||s[i-1]=='-')return 0;
   label=0;
  }else{
   if(!(letter(c)||(c>='0'&&c<='9')||c=='-')||
      (!label&&c=='-')||++label>63)return 0;
   letters|=letter(c);
  }
 }
 return letters && label && s[i-1]!='-';
}

int RBTLS_StrictSuite(unsigned version,unsigned suite)
{
 if(version==0x0304)return suite==0x1301||suite==0x1303;
 if(version!=0x0303)return 0;
 return suite==0xCCA9||suite==0xCCA8||suite==0xC02B||suite==0xC02F;
}

int RBTLS_StrictALPN(int profile,const char *selected)
{
 if(profile==RBTLS_RAW)return selected==NULL;
 if(profile!=RBTLS_HTTP11)return 0;
 return !selected||!strcmp(selected,"http/1.1");
}

static unsigned u16(const unsigned char *p) {return (p[0]<<8)|p[1];}

/* The TLS 1.3 strict build sends no early data or resumption extensions.
 * Recognize only the server_name acknowledgement, supported_groups,
 * and the optional ALPN selection requested by this profile. */
int RBTLS_StrictEncryptedExtensions(int profile,const unsigned char *p,size_t n)
{
 unsigned seen=0;
 if((profile!=RBTLS_HTTP11&&profile!=RBTLS_RAW)||!p||n<2||
    u16(p)!=n-2)return 0;
 p+=2;n-=2;
 while(n){
  unsigned type,len,flag;
  if(n<4)return 0;
  type=u16(p);len=u16(p+2);p+=4;n-=4;
  if(len>n)return 0;
  if(type==0){
   flag=1;if(len!=0)return 0;
  }else if(type==10){
   flag=2;
   if(len<4||u16(p)!=len-2||(u16(p)&1))return 0;
  }else if(type==16){
   flag=4;
   if(profile!=RBTLS_HTTP11||len!=11||u16(p)!=9||
      p[2]!=8||memcmp(p+3,"http/1.1",8))return 0;
  }else return 0;
  if(seen&flag)return 0;
  seen|=flag;p+=len;n-=len;
 }
 return 1;
}

void RBTLS_StrictWipe(void *buf,size_t n)
{
 volatile unsigned char *p=(volatile unsigned char *)buf;
 while(n--)*p++=0;
}

int RBTLS_StrictSeed(RBTLSFillSeed fill,void *context,unsigned char out[RBTLS_SEED_SIZE])
{
 unsigned i,nonzero=0;
 RBTLS_StrictWipe(out,RBTLS_SEED_SIZE);
 /* Success means that a separately reviewed provider supplies the full
  * requested length. Checking nonzero bytes is NOT an entropy estimate. */
 if(!fill||fill(context,out,RBTLS_SEED_SIZE)!=1){
  RBTLS_StrictWipe(out,RBTLS_SEED_SIZE);return 0;
 }
 for(i=0;i<RBTLS_SEED_SIZE;++i)nonzero|=out[i];
 return nonzero!=0;
}
