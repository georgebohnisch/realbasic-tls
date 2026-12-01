#ifndef REALBASIC_TLS_RAW_SOCKET_H
#define REALBASIC_TLS_RAW_SOCKET_H
#include "raw_client.h"

#define RT_QUEUE_CAP 4096u
enum { RT_UNVERIFIED_EOF=-7101, RT_BACKPRESSURE=-7102 };
enum { RT_NONE=0, RT_CONNECTED=1, RT_DATA=2, RT_ERROR=3 };

typedef struct {
 CTStream stream;
 unsigned char input[RT_QUEUE_CAP], output[RT_QUEUE_CAP];
 size_t read_count,write_count;
 CTState state;
 int last_error;
} RTSocket;

/* Init once, then Close before destruction. No blocking or event callbacks. */
void RT_Init(RTSocket *,const CTEngine *,void *);
int RT_Connect(RTSocket *,const char *,unsigned,const char *);
int RT_Poll(RTSocket *);
int RT_Write(RTSocket *,const void *,size_t);
size_t RT_Read(RTSocket *,void *,size_t);
void RT_Close(RTSocket *);

#endif
