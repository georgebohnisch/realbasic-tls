#ifndef RBTLS_FACADE_SCHEDULER_H
#define RBTLS_FACADE_SCHEDULER_H
#define RF_SCHEDULE_SLOTS 24u
#define RF_SCHEDULE_ERRORS 4u
typedef struct {
    void *owner;
    unsigned long generation;
    int errors[RF_SCHEDULE_ERRORS];
    unsigned count;
    int pump,kind;
} RFSlot;
typedef struct {
    RFSlot slot[RF_SCHEDULE_SLOTS];
    unsigned cursor;
    unsigned long lastGeneration;
} RFSchedule;
typedef struct {
    void *owner;
    unsigned slot;
    unsigned long generation;
    int error,kind;
} RFJob;

/* Weak owner references; app-thread adapter must detach in destruction,
 * temporarily pin before delivery, and never call across threads. */
int RF_Queue(RFSchedule *,void *owner,int kind,int error,int pump);
void RF_StopPump(RFSchedule *,void *owner);
void RF_Detach(RFSchedule *,void *owner);
int RF_JobNext(RFSchedule *,RFJob *);
void RF_JobFinish(RFSchedule *,const RFJob *,int keepPumping);
int RF_HasWork(const RFSchedule *);
#endif
