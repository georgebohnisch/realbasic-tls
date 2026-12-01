#ifndef RBTLS_NATIVE_FACADE_H
#define RBTLS_NATIVE_FACADE_H
#include "https_adapter.h"
#include "raw_socket.h"

/* App-thread-only. The runtime glue owns one opaque state per REALobject.
 * No callbacks occur in this core. The gate defaults to unavailable unless
 * an explicitly installed scheduler/entropy integration accepts a start. */
typedef struct RFHTTP RFHTTP;
typedef struct RFRaw RFRaw;
#define RF_HTTP_URL_LIMIT 1285u
typedef struct {
    char bytes[254];
    int malformed;
} RFName;

typedef struct {
    int status;
    size_t urlLength,headersLength,bodyLength;
    const char *url;
    const unsigned char *headers,*body;
} RFHTTPResult;
typedef int (*RFReady)(void *context);
enum { RF_NONE=0, RF_HTTP_DONE=1, RF_HTTP_ERROR=2 };
enum { RF_MEMORY=-7200, RF_BAD_STATE=-7201 };

RFHTTP *RF_HTTPNew(const HATransportPolicy *,RFReady,void *);
void RF_HTTPFree(RFHTTP *);
void RF_HTTPCancel(RFHTTP *);
int RF_HTTPBegin(RFHTTP *,const char *,const char *,const char *,
                 const char *,const char *,const void *,unsigned long,
                 unsigned long);
int RF_HTTPPump(RFHTTP *,unsigned long);
int RF_HTTPActive(const RFHTTP *);
int RF_HTTPError(const RFHTTP *);
int RF_HTTPStatus(const RFHTTP *);
/* Views valid only until begin/cancel/free. Copy to BASIC-owned values
 * before callback and never retain these pointers across reentry. */
const unsigned char *RF_HTTPHeaders(const RFHTTP *,unsigned long *);
const unsigned char *RF_HTTPBody(const RFHTTP *,unsigned long *);

/* Attach the original bytes after a parsed successful begin. Snapshot owns
 * independent storage until explicitly freed; it can outlive its socket. */
int RF_HTTPSetURL(RFHTTP *,const char *,size_t);
RFHTTPResult *RF_HTTPSnapshot(const RFHTTP *);
void RF_HTTPResultFree(RFHTTPResult *);

/* A zero-initialized optional name denotes intentional DNS fallback.
 * A failed set is remembered and cannot be reinterpreted as omission. */
int RF_NameSet(RFName *,const char *,size_t);
int RF_RawConnectName(RFRaw *,const char *,unsigned,const RFName *);

RFRaw *RF_RawNew(const CTEngine *,void *,RFReady,void *);
void RF_RawFree(RFRaw *);
int RF_RawConnect(RFRaw *,const char *,unsigned,const char *);
int RF_RawPump(RFRaw *);
int RF_RawWrite(RFRaw *,const void *,size_t);
size_t RF_RawRead(RFRaw *,void *,size_t);
void RF_RawClose(RFRaw *);
size_t RF_RawAvailable(const RFRaw *);
size_t RF_RawPending(const RFRaw *);
CTState RF_RawState(const RFRaw *);
int RF_RawError(const RFRaw *);
#endif
