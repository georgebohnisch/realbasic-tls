#include "raw_socket.h"
#include <string.h>

static int failure(RTSocket *s,int err)
{
 s->last_error=err;return err;
}

/* Clear application buffers on abort/reconnect; use volatile stores so
 * an optimizing compiler does not remove the overwrite. */
static void wipe(unsigned char *p,size_t n)
{
 volatile unsigned char *w=p;
 while(n--)*w++=0;
}

void RT_Init(RTSocket *s,const CTEngine *ops,void *context)
{
 memset(s,0,sizeof(*s));
 CT_Init(&s->stream,ops,context);
}

void RT_Close(RTSocket *s)
{
 CT_Close(&s->stream);
 wipe(s->input,sizeof(s->input));wipe(s->output,sizeof(s->output));
 s->read_count=s->write_count=0;s->state=CT_IDLE;
}

int RT_Connect(RTSocket *s,const char *address,unsigned port,const char *name)
{
 int rc;
 if(s->state==CT_CONNECTING||s->state==CT_OPEN)return failure(s,CT_BUSY);
 RT_Close(s);
 rc=CT_Connect(&s->stream,address,port,name);
 if(rc){s->state=CT_FAILED;return failure(s,rc);}
 s->state=CT_CONNECTING;s->last_error=0;return CT_OK;
}

int RT_Write(RTSocket *s,const void *data,size_t len)
{
 if(s->state!=CT_OPEN)return failure(s,CT_NOT_CONNECTED);
 if(!data&&len)return failure(s,CT_BAD_ARGUMENT);
 if(len>RT_QUEUE_CAP-s->write_count)return failure(s,RT_BACKPRESSURE);
 if(len){memcpy(s->output+s->write_count,data,len);s->write_count+=len;}
 return CT_OK;
}

size_t RT_Read(RTSocket *s,void *buf,size_t len)
{
 if(!buf||!len)return 0;
 if(len>s->read_count)len=s->read_count;
 if(len){
  memcpy(buf,s->input,len);s->read_count-=len;
  memmove(s->input,s->input+len,s->read_count);
  wipe(s->input+s->read_count,len);
 }
 return len;
}

static int terminal(RTSocket *s,CTState state,int err)
{
 CT_Close(&s->stream);s->state=state;
 failure(s,err);
 /* Preserve already verified plaintext for the application to read. */
 wipe(s->output,sizeof(s->output));s->write_count=0;
 return RT_ERROR;
}

int RT_Poll(RTSocket *s)
{
 CTEvent e;int rc;size_t n=0;
 if(s->state!=CT_CONNECTING&&s->state!=CT_OPEN)return RT_NONE;
 e=CT_Poll(&s->stream);
 if(e==CT_CONNECTED){s->state=CT_OPEN;return RT_CONNECTED;}
 if(e==CT_ERROR)return terminal(s,CT_FAILED,s->stream.last_error);
 if(s->state==CT_CONNECTING)return RT_NONE;

 if(s->stream.state==CT_OPEN&&s->write_count){
  rc=CT_Write(&s->stream,s->output,s->write_count,&n);
  if(rc)return terminal(s,CT_FAILED,rc);
  s->write_count-=n;memmove(s->output,s->output+n,s->write_count);
  wipe(s->output+s->write_count,n);
 }

 /* On peer EOF the engine can still hold authenticated buffered data.
  * Preserve its order. Once drained, surface an error, not clean close. */
 if(s->read_count<RT_QUEUE_CAP){
  rc=CT_Read(&s->stream,s->input+s->read_count,RT_QUEUE_CAP-s->read_count,&n);
  if(rc)return terminal(s,CT_FAILED,rc);
  s->read_count+=n;
  if(n)return RT_DATA;
  if(s->stream.state==CT_CLOSED_UNKNOWN)
   return terminal(s,CT_CLOSED_UNKNOWN,RT_UNVERIFIED_EOF);
 }
 return RT_NONE;
}
