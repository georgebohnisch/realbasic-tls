#include "ot_context_owner.h"
#include <stddef.h>

int RBTLS_OTAcquire(RBTLSOTOwner *owner,const RBTLSOTLifecycle *ops,void *opaque)
{
 void *ctx=NULL;
 int rc;
 if(!owner||!ops||!ops->init||!ops->attach||!ops->detach||!ops->close)
  return RBTLS_OT_CONTRACT;
 if(owner->changing||owner->refs>=32u)return RBTLS_OT_BUSY;
 if(owner->refs){
  if(!owner->ctx)return RBTLS_OT_CONTRACT;
  ++owner->refs;return 0;
 }
 if(owner->ctx)return RBTLS_OT_CONTRACT;
 owner->changing=1;
 rc=ops->init(opaque,&ctx);
 if(!rc&&!ctx)rc=RBTLS_OT_CONTRACT;
 if(!rc)rc=ops->attach(opaque,ctx);
 if(!rc){owner->ctx=ctx;owner->refs=1;}
 else if(ctx)ops->close(opaque,ctx);
 owner->changing=0;
 return rc;
}

int RBTLS_OTRelease(RBTLSOTOwner *owner,const RBTLSOTLifecycle *ops,void *opaque)
{
 void *ctx;
 if(!owner||!ops||!ops->detach||!ops->close||!owner->refs||!owner->ctx)
  return RBTLS_OT_CONTRACT;
 if(owner->changing)return RBTLS_OT_BUSY;
 --owner->refs;
 if(owner->refs)return 0;
 owner->changing=1;
 ctx=owner->ctx;owner->ctx=NULL;
 ops->detach(opaque,ctx);
 ops->close(opaque,ctx);
 owner->changing=0;
 return 0;
}
