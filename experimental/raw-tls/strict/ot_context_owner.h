#ifndef RBTLS_OT_CONTEXT_OWNER_H
#define RBTLS_OT_CONTEXT_OWNER_H

enum { RBTLS_OT_BUSY=-7201, RBTLS_OT_CONTRACT=-7202 };
typedef struct {
 void *ctx;
 unsigned refs;
 int changing;
} RBTLSOTOwner;

typedef struct {
 int (*init)(void *,void **);
 int (*attach)(void *,void *);
 void (*detach)(void *,void *);
 void (*close)(void *,void *);
} RBTLSOTLifecycle;

/* Zero-initialize local owner once. Call from the Classic app thread only.
 * A reference must outlive its fully disposed endpoint. 'init' either
 * transfers an owned context in *out or leaves it NULL. 'attach' failure
 * must not have changed the currently registered provider. */
int RBTLS_OTAcquire(RBTLSOTOwner *,const RBTLSOTLifecycle *,void *);
int RBTLS_OTRelease(RBTLSOTOwner *,const RBTLSOTLifecycle *,void *);

#endif
