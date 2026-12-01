#ifndef RBTLS_HTTP_CONFIG_H
#define RBTLS_HTTP_CONFIG_H
#include "facade.h"
typedef struct RFHTTPConfig RFHTTPConfig;
RFHTTPConfig *RF_HTTPConfigNew(void);
void RF_HTTPConfigFree(RFHTTPConfig *);
void RF_HTTPConfigClearHeaders(RFHTTPConfig *);
int RF_HTTPConfigHeader(RFHTTPConfig *,const char *,size_t,const char *,size_t);
int RF_HTTPConfigBody(RFHTTPConfig *,const void *,size_t,const char *,size_t);
int RF_HTTPConfigBegin(RFHTTPConfig *,RFHTTP *,const char *,size_t,
                      const char *,size_t,unsigned long);
#endif
