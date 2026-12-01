#include "scheduler.h"
#include <limits.h>
#include <string.h>

int RF_Queue(RFSchedule *schedule,void *owner,int kind,int error,int pump)
{
    unsigned i,empty=RF_SCHEDULE_SLOTS;
    RFSlot *row;
    if(!owner||!kind||(!error&&!pump))return 0;
    for(i=0;i<RF_SCHEDULE_SLOTS;++i){
        if(schedule->slot[i].owner==owner)break;
        if(!schedule->slot[i].owner&&empty==RF_SCHEDULE_SLOTS)empty=i;
    }
    if(i==RF_SCHEDULE_SLOTS){
        if(empty==RF_SCHEDULE_SLOTS||schedule->lastGeneration==ULONG_MAX)return 0;
        i=empty;row=&schedule->slot[i];
        memset(row,0,sizeof(*row));
        row->owner=owner;row->kind=kind;row->generation=++schedule->lastGeneration;
    }
    row=&schedule->slot[i];
    if(row->kind!=kind)return 0;
    if(error&&row->count==RF_SCHEDULE_ERRORS)return 0;
    if(error)row->errors[row->count++]=error;
    if(pump)row->pump=1;
    return 1;
}

void RF_StopPump(RFSchedule *schedule,void *owner)
{
    unsigned i;
    if(!owner)return;
    for(i=0;i<RF_SCHEDULE_SLOTS;++i)
        if(schedule->slot[i].owner==owner){
            schedule->slot[i].pump=0;
            if(!schedule->slot[i].count)
                memset(&schedule->slot[i],0,sizeof(schedule->slot[i]));
            return;
        }
}

void RF_Detach(RFSchedule *schedule,void *owner)
{
    unsigned i;
    if(!owner)return;
    for(i=0;i<RF_SCHEDULE_SLOTS;++i)
        if(schedule->slot[i].owner==owner){
            memset(&schedule->slot[i],0,sizeof(schedule->slot[i]));
            return;
        }
}

int RF_JobNext(RFSchedule *schedule,RFJob *job)
{
    unsigned i,index;
    RFSlot *row;
    for(i=0;i<RF_SCHEDULE_SLOTS;++i){
        index=(schedule->cursor+i)%RF_SCHEDULE_SLOTS;
        row=&schedule->slot[index];
        if(!row->owner||(!row->count&&!row->pump))continue;
        job->owner=row->owner;job->slot=index;job->generation=row->generation;
        job->error=0;job->kind=row->kind;
        if(row->count){
            job->error=row->errors[0];
            --row->count;
            memmove(row->errors,row->errors+1,row->count*sizeof(row->errors[0]));
        }
        schedule->cursor=(index+1)%RF_SCHEDULE_SLOTS;
        return 1;
    }
    return 0;
}

void RF_JobFinish(RFSchedule *schedule,const RFJob *job,int keepPumping)
{
    RFSlot *row;
    if(job->slot>=RF_SCHEDULE_SLOTS)return;
    row=&schedule->slot[job->slot];
    if(row->owner!=job->owner||row->generation!=job->generation)return;
    if(!job->error&&!keepPumping)row->pump=0;
    if(!row->count&&!row->pump)memset(row,0,sizeof(*row));
}

int RF_HasWork(const RFSchedule *schedule)
{
    unsigned i;
    for(i=0;i<RF_SCHEDULE_SLOTS;++i)
        if(schedule->slot[i].owner&&(schedule->slot[i].count||schedule->slot[i].pump))
            return 1;
    return 0;
}
