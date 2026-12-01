#include "raw_client.h"
#include <string.h>

static int letter(unsigned c)
{return (c>='a'&&c<='z')||(c>='A'&&c<='Z');}
static int digit(unsigned c) {return c>='0'&&c<='9';}

static int dns_name(const char *s)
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
   if(!(letter(c)||digit(c)||c=='-')||(!label&&c=='-')||++label>63)return 0;
   if(letter(c))letters=1;
  }
 }
 return letters&&label&&s[i-1]!='-';
}
static int ipv4(const char *s)
{
 unsigned i=0,part=0,nd=0,count=1;
 if(!s)return 0;
 for(;s[i];++i){
  unsigned c=(unsigned char)s[i];
  if(c=='.'){
   if(!nd||++count>4)return 0;
   nd=0;part=0;
  }else{
   if(!digit(c)||++nd>3)return 0;
   if(nd>1&&s[i-1]=='0'&&part==0)return 0;
   part=part*10+c-'0';
   if(part>255)return 0;
  }
 }
 return count==4&&nd>0;
}
static int engine_ok(const CTEngine *o)
{
 return o&&(o->features&CT_REQUIRED_ENGINE_FEATURES)==CT_REQUIRED_ENGINE_FEATURES
  &&o->create&&o->start&&o->poll&&o->read&&o->write&&o->abort&&o->dispose;
}
void CT_Init(CTStream *s,const CTEngine *ops,void *context)
{
 memset(s,0,sizeof(*s));s->ops=ops;s->context=context;
}
int CT_Connect(CTStream *s,const char *address,unsigned port,const char *verify)
{
 int err=0,rc;
 if(!s)return CT_BAD_ARGUMENT;
 if(s->state!=CT_IDLE)return CT_BUSY;
 if(!port||port>65535||(!dns_name(address)&&!ipv4(address))){
  s->last_error=CT_BAD_ARGUMENT;return s->last_error;
 }
 if(!verify||!*verify)verify=address;
 if(!dns_name(verify)){s->last_error=CT_BAD_ARGUMENT;return s->last_error;}
 if(!engine_ok(s->ops)){s->last_error=CT_ENGINE_UNAVAILABLE;return s->last_error;}
 strcpy(s->address,address);strcpy(s->name,verify);
 s->handle=s->ops->create(s->context,s->address,port,s->name,&err);
 if(!s->handle){s->last_error=err?err:CT_ENGINE_CONTRACT;return s->last_error;}
 rc=s->ops->start(s->handle);
 if(rc){s->ops->abort(s->handle);s->ops->dispose(s->handle);s->handle=0;
  s->last_error=rc;return rc;}
 s->last_error=0;s->terminal_reported=0;s->state=CT_CONNECTING;return CT_OK;
}
static void fail(CTStream *s,int error)
{
 s->last_error=error?error:CT_ENGINE_CONTRACT;
 s->state=CT_FAILED;if(!s->terminal_reported)s->pending=CT_ERROR;
}
CTEvent CT_Poll(CTStream *s)
{
 CTEngineState st;CTEvent ev;int err=0;
 if(!s)return CT_NO_EVENT;
 if(s->pending){ev=s->pending;s->pending=CT_NO_EVENT;s->terminal_reported=1;return ev;}
 if(s->state!=CT_CONNECTING&&s->state!=CT_OPEN)return CT_NO_EVENT;
 st=s->ops->poll(s->handle,&err);
 if(st==CT_ENGINE_WAIT)return CT_NO_EVENT;
 if(st==CT_ENGINE_VERIFIED){
  if(s->state==CT_OPEN)return CT_NO_EVENT;
  s->state=CT_OPEN;return CT_CONNECTED;
 }
 if(st==CT_ENGINE_EOF_UNKNOWN&&s->state==CT_OPEN){
  s->state=CT_CLOSED_UNKNOWN;s->terminal_reported=1;return CT_UNVERIFIED_EOF;
 }
 fail(s,err);s->pending=CT_NO_EVENT;s->terminal_reported=1;return CT_ERROR;
}
static size_t bounded(size_t n) {return n>CT_MAX_IO?CT_MAX_IO:n;}
int CT_Read(CTStream *s,void *data,size_t cap,size_t *actual)
{
 int rc;
 if(!s||!actual||(!data&&cap))return CT_BAD_ARGUMENT;
 *actual=0;
 if(s->state!=CT_OPEN&&s->state!=CT_CLOSED_UNKNOWN)return CT_NOT_CONNECTED;
 cap=bounded(cap);if(!cap)return CT_OK;
 rc=s->ops->read(s->handle,data,cap,actual);
 if(rc||*actual>cap){*actual=0;fail(s,rc);return s->last_error;}
 return CT_OK;
}
int CT_Write(CTStream *s,const void *data,size_t cap,size_t *actual)
{
 int rc;
 if(!s||!actual||(!data&&cap))return CT_BAD_ARGUMENT;
 *actual=0;
 if(s->state!=CT_OPEN)return CT_NOT_CONNECTED;
 cap=bounded(cap);if(!cap)return CT_OK;
 rc=s->ops->write(s->handle,data,cap,actual);
 if(rc||*actual>cap){*actual=0;fail(s,rc);return s->last_error;}
 return CT_OK; /* caller keeps any suffix not accepted; no drain signal */
}
void CT_Close(CTStream *s)
{
 if(!s)return;
 if(s->handle){
  s->ops->abort(s->handle);s->ops->dispose(s->handle);s->handle=0;
 }
 s->state=CT_IDLE;s->pending=CT_NO_EVENT;s->terminal_reported=0;
}
