/* Unencrypted, artificial unit input, never handed to a live stack. */
#include "rbtls_ticket_discard.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static const unsigned char basic[]={
 4,0,0,14,
 0,0,0,60, 0,0,0,0,
 0, 0,1, 0xa1, 0,0
};
static const unsigned char with_extensions[]={
 4,0,0,28,
 0,0,0,0, 0,0,0,0,
 1,0x22, 0,2,0xa1,0xa2, 0,12,
 0,42,0,4,0,0,0,1, 0x74,0x74,0,0
};
static unsigned char big[16385];

int main(void)
{
 unsigned char buf[sizeof(basic)*9], mutation[sizeof(with_extensions)];
 size_t n,i;
 assert(RBTLS_TicketsDiscardable(basic,sizeof(basic)));
 assert(RBTLS_TicketsDiscardable(with_extensions,sizeof(with_extensions)));
 for(n=0;n<sizeof(basic);++n)
  assert(!RBTLS_TicketsDiscardable(basic,n));
 for(n=0;n<sizeof(with_extensions);++n)
  assert(!RBTLS_TicketsDiscardable(with_extensions,n));
 assert(!RBTLS_TicketsDiscardable(NULL,0));
 assert(!RBTLS_TicketsDiscardable(NULL,1));
 assert(!RBTLS_TicketsDiscardable(big,sizeof(big)));
 /* One maximum-body ticket; opaque value is not interpreted. */
 big[0]=4;big[2]=16;big[3]=0;
 big[13]=15;big[14]=243; /* 4096 - 13 = 4083 */
 assert(RBTLS_TicketsDiscardable(big,4100));
 big[3]=1;big[14]=244;
 assert(!RBTLS_TicketsDiscardable(big,4101));
 for(i=0;i<sizeof(buf);i+=sizeof(basic))
  memcpy(buf+i,basic,sizeof(basic));
 for(i=1;i<=8;++i)
  assert(RBTLS_TicketsDiscardable(buf,i*sizeof(basic)));
 assert(!RBTLS_TicketsDiscardable(buf,sizeof(buf)));
 assert(!RBTLS_TicketsDiscardable(buf,sizeof(basic)+1));
 buf[sizeof(basic)]=24; /* an unsupported post-handshake type */
 assert(!RBTLS_TicketsDiscardable(buf,2*sizeof(basic)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[0]=255;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[1]=1;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[4]=0x80;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[12]=0xff;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[15]=0;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[19]=13;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[23]=3;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[28]=0;mutation[29]=42;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 memcpy(mutation,with_extensions,sizeof(mutation));
 mutation[31]=1;
 assert(!RBTLS_TicketsDiscardable(mutation,sizeof(mutation)));
 puts("Bounded ticket discard parser passed (no resumption; complete record only)");
 return 0;
}
