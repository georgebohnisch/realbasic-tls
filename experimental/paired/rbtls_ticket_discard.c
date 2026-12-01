/* Original bounded, discard-only subset of RFC 8446 sections 4.6.1 and
 * 5.1. No ticket, nonce, keys, or extension values are retained. */
#include "rbtls_ticket_discard.h"

enum {
 RBTLS_RECORD_CAP=16384,
 RBTLS_TICKET_BODY_CAP=4096,
 RBTLS_TICKETS_PER_RECORD=8,
 RBTLS_TICKET_EXTENSIONS_CAP=32,
 RBTLS_NEW_SESSION_TICKET=4,
 RBTLS_EARLY_DATA=42
};

static unsigned u16(const unsigned char *p)
{
 return ((unsigned)p[0]<<8)|(unsigned)p[1];
}

static int ticket_body(const unsigned char *p,size_t n)
{
 unsigned ext_types[RBTLS_TICKET_EXTENSIONS_CAP], count=0, i;
 unsigned long lifetime;
 size_t length;
 unsigned type;
 /* lifetime + age_add + nonce length + ticket length and at least
  * one opaque byte + extensions length. */
 if(n<14)return 0;
 lifetime=((unsigned long)p[0]<<24)|((unsigned long)p[1]<<16)|
          ((unsigned long)p[2]<<8)|(unsigned long)p[3];
 if(lifetime>604800UL)return 0;
 length=p[8];
 p+=9;n-=9;
 if(length>n||n-length<2)return 0;
 p+=length;n-=length;
 length=u16(p);
 p+=2;n-=2;
 if(!length||length>n||n-length<2)return 0;
 p+=length;n-=length;
 length=u16(p);
 p+=2;n-=2;
 if(length!=n)return 0;
 while(n){
  if(n<4||count>=RBTLS_TICKET_EXTENSIONS_CAP)return 0;
  type=u16(p);length=u16(p+2);
  p+=4;n-=4;
  if(length>n||(type==RBTLS_EARLY_DATA&&length!=4))return 0;
  for(i=0;i<count;++i)if(ext_types[i]==type)return 0;
  ext_types[count++]=type;
  p+=length;n-=length;
 }
 return 1;
}

int RBTLS_TicketsDiscardable(const unsigned char *p,size_t n)
{
 unsigned count=0;
 size_t length;
 if(!p||!n||n>RBTLS_RECORD_CAP)return 0;
 while(n){
  if(n<4||count++>=RBTLS_TICKETS_PER_RECORD||
     p[0]!=RBTLS_NEW_SESSION_TICKET)return 0;
  length=((size_t)p[1]<<16)|((size_t)p[2]<<8)|(size_t)p[3];
  p+=4;n-=4;
  if(length>RBTLS_TICKET_BODY_CAP||length>n||
     !ticket_body(p,length))return 0;
  p+=length;n-=length;
 }
 return 1;
}
