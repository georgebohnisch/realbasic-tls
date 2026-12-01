#ifndef CLASSIC_HTTPS_RAW_CLIENT_H
#define CLASSIC_HTTPS_RAW_CLIENT_H
#include <stddef.h>

#define CT_MAX_IO 4096u
#define CT_REQUIRED_ENGINE_FEATURES 7u
enum { CT_ENGINE_RAW_NO_ALPN=1, CT_ENGINE_TLS12_FLOOR=2, CT_ENGINE_VERIFY_DNS=4 };
enum { CT_OK=0, CT_BAD_ARGUMENT=-7001, CT_BUSY=-7002,
 CT_ENGINE_UNAVAILABLE=-7003, CT_ENGINE_CONTRACT=-7004, CT_NOT_CONNECTED=-7005 };

typedef enum { CT_ENGINE_WAIT, CT_ENGINE_VERIFIED, CT_ENGINE_EOF_UNKNOWN,
               CT_ENGINE_FAILED } CTEngineState;
typedef enum { CT_IDLE, CT_CONNECTING, CT_OPEN, CT_CLOSED_UNKNOWN, CT_FAILED } CTState;
typedef enum { CT_NO_EVENT, CT_CONNECTED, CT_UNVERIFIED_EOF, CT_ERROR } CTEvent;

/* Adapter contract: create retains/verifies verified_name, connects to address:
 * port, requires TLS >=1.2, omits ALPN, cannot skip certificate verification.
 * CT_ENGINE_VERIFIED is set only after verified TLS handshake, not TCP open.
 * Each connection owns a separate engine handle; adapter may refcount a common
 * Open Transport provider. These capabilities are NOT in the current HTTP pin. */
typedef struct {
 unsigned features;
 void *(*create)(void *context,const char *address,unsigned port,
                 const char *verified_name,int *error);
 int (*start)(void *engine);
 CTEngineState (*poll)(void *engine,int *error);
 int (*read)(void *engine,void *data,size_t cap,size_t *actual);
 int (*write)(void *engine,const void *data,size_t cap,size_t *actual);
 void (*abort)(void *engine);
 void (*dispose)(void *engine);
} CTEngine;

typedef struct {
 const CTEngine *ops;
 void *context;
 void *handle;
 char address[254];
 char name[254];
 CTState state;
 CTEvent pending;
 int last_error;
 int terminal_reported;
} CTStream;

/* init once on an empty stream; ops/context must outlive it. */
void CT_Init(CTStream *s,const CTEngine *ops,void *context);
/* No default port. For DNS Address, omitted ServerName defaults to Address.
 * For IPv4 Address, require a separate DNS ServerName. IPv6 is not in MVP. */
int CT_Connect(CTStream *s,const char *address,unsigned port,const char *server_name);
CTEvent CT_Poll(CTStream *s);
int CT_Read(CTStream *s,void *data,size_t cap,size_t *actual);
int CT_Write(CTStream *s,const void *data,size_t cap,size_t *actual);
/* Local cancel/abort, not authenticated peer close or claimed close_notify. */
void CT_Close(CTStream *s);
#endif
