#ifndef RBTLS_STRICT_POLICY_H
#define RBTLS_STRICT_POLICY_H

#include <stddef.h>

enum { RBTLS_HTTP11=1, RBTLS_RAW=2, RBTLS_SEED_SIZE=32 };
typedef int (*RBTLSFillSeed)(void *,unsigned char *,size_t);
int RBTLS_StrictDNS(const char *);
int RBTLS_StrictSuite(unsigned version,unsigned suite);
int RBTLS_StrictALPN(int profile,const char *selected);
int RBTLS_StrictEncryptedExtensions(int profile,const unsigned char *body,size_t len);
int RBTLS_StrictSeed(RBTLSFillSeed fill,void *context,unsigned char out[RBTLS_SEED_SIZE]);
void RBTLS_StrictWipe(void *,size_t);

#endif
