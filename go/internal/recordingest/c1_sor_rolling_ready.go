//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "sort"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationready"
)

type c1RollingReadyKey struct{source,marker string}
type c1RollingReadyResult struct{key c1RollingReadyKey;err error}

// Continuous operation requires the same process singleton and shared SQL
// executor as the finite pass. No generation/receipt authority is changed.
func RunC1SoRLocalReadyContinuous(ctx context.Context,c C1SoRLocalConfig,
    sources []string,readyRoot string,poll time.Duration)error{
    if ctx==nil||readyRoot==""||len(sources)==0||poll<=0{
        return errors.New("FI C1 rolling READY: incomplete scheduler input")
    }
    owner,_:=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner)
    if owner==nil||owner.maxGenerations<1||owner.maxGenerations>C1MaxReadyGenerations{
        return errors.New("FI C1 rolling READY: shared generation ownership required")
    }
    if c.Custody.ReceiverVerifiedCacheRoot==""||c.Custody.BenchmarkClone||c.Custody.VerifiedCacheRoot!=""{
        return errors.New("FI C1 rolling READY: receiver-published cache required")
    }
    configs:=make(map[string]C1SoRLocalConfig,len(sources))
    for _,source:=range sources{
        if _,ok:=configs[source];ok||source==""{return errors.New("FI C1 rolling READY: duplicate or empty source")}
        config:=c;config.SourceID=source
        if err:=validateC1SoRLocalConfig(config);err!=nil{return err}
        configs[source]=config
    }
    // Cache only immutable receipt identities for still-listed, inactive
    // markers. Never read a receipt that an active runner may be retiring.
    cache:=make(map[c1RollingReadyKey]c1ReadyReceiptIdentity)
    scan:=func(active map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error){
        const maxInventory=65536
        queues:=make([][]c1ReadyWork,len(sources))
        nextCache:=make(map[c1RollingReadyKey]c1ReadyReceiptIdentity)
        total:=0
        for i,source:=range sources{
            names,err:=generationready.ReadReceiptNamesForSource(readyRoot,source,uint64(maxInventory-total+1))
            if err!=nil{return nil,err}
            total+=len(names)
            if total>maxInventory{return nil,errors.New("FI C1 rolling READY: global inventory bound exceeded")}
            for _,marker:=range names{
                key:=c1RollingReadyKey{source,marker}
                if _,ok:=active[key];ok{continue}
                identity,ok:=cache[key]
                if !ok{
                    identity,err=c1OriginalReadyReceipt(C1ReadyQueueConfig{SourceID:source,
                        GenerationLoad:C1SoRLocalGenerationLoad(configs[source])},marker)
                    if err!=nil{return nil,err}
                }
                nextCache[key]=identity
                queues[i]=append(queues[i],c1ReadyWork{source:source,marker:marker,identity:identity})
            }
            sort.Slice(queues[i],func(a,b int)bool{return queues[i][a].identity.generationID<queues[i][b].identity.generationID})
        }
        cache=nextCache
        return queues,nil
    }
    run:=func(ctx context.Context,item c1ReadyWork)error{
        return runC1SoRLocalReadyIdentity(ctx,configs[item.source],readyRoot,item.marker,item.identity)
    }
    // Reserve separate bounded capacity for drained generations whose B
    // proof and acceptance are still in progress. Only the rolling runner
    // uses this expanded ownership envelope; finite/explicit paths do not.
    owner.mu.Lock()
    if owner.rollingInFlightMax!=0||len(owner.active)!=0{
        owner.mu.Unlock()
        return errors.New("FI C1 rolling READY: ownership already active")
    }
    owner.rollingInFlightMax=2*owner.maxGenerations
    owner.mu.Unlock()
    fmt.Printf("FI C1 ROLLING READY START generation_workers=%d a_workers=%d b_tail_workers=%d retained_inflight_max=%d idle_poll=%s finite_retirement_cap=false\n",owner.maxGenerations,owner.maxGenerations,owner.maxGenerations,2*owner.maxGenerations,poll)
    return c1RunRollingReady(ctx,owner.maxGenerations,poll,scan,run)
}

// Single owner of inventory, active tickets and retry state. Workers only
// return outcomes. Drain all active runners before returning any error.
func c1RunRollingReady(ctx context.Context,limit int,poll time.Duration,
    scan func(map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error),
    run func(context.Context,c1ReadyWork)error)error{
    if limit<1||limit>C1MaxReadyGenerations||poll<=0{return errors.New("FI C1 rolling READY: invalid capacity")}
    active:=make(map[c1RollingReadyKey]c1ReadyWork)
    // B's durable tail is independent of A admission. The total retained
    // envelope bounds original custody handles and per-generation state.
    inFlightMax:=2*limit
    bTail:=make(chan struct{},limit)
    aWake:=make(chan struct{},1)
    aCount:=func()int{
        n:=0
        for _,item:=range active{if !item.ticket.aDrained.Load(){n++}}
        return n
    }
    canAdmit:=func()bool{return len(active)<inFlightMax&&aCount()<limit}
    // ASA-1 transitional generation scheduler: poll discovers NEW work only.
    // A blocked item is parked at the source's accepted-evidence epoch seen
    // at dispatch. A same-source new acceptance can change its proof;
    // unrelated source activity and idle ticks cannot. Capture the epoch
    // before starting the worker to avoid losing a concurrent acceptance.
    deferred:=make(map[c1RollingReadyKey]uint64)
    evidenceEpoch:=make(map[string]uint64)
    dispatchedEpoch:=make(map[c1RollingReadyKey]uint64)
    results:=make(chan c1RollingReadyResult,inFlightMax)
    ticker:=time.NewTicker(poll)
    defer ticker.Stop()
    var first error
    nextSource:=0
    refresh:=true
    for {
        if ctx.Err()!=nil&&first==nil{first=ctx.Err()}
        if first==nil&&refresh&&canAdmit(){
            queues,err:=scan(active)
            refresh=false
            if err!=nil{first=err}else{
                listed:=make(map[c1RollingReadyKey]bool)
                for _,q:=range queues{for _,item:=range q{listed[c1RollingReadyKey{item.source,item.marker}]=true}}
                for key:=range deferred{if !listed[key]{delete(deferred,key)}}
                for canAdmit()&&len(queues)>0{
                    chosen:=-1
                    var item c1ReadyWork
                    for offset:=0;offset<len(queues);offset++{
                        idx:=(nextSource+offset)%len(queues)
                        for len(queues[idx])>0{
                            candidate:=queues[idx][0];queues[idx]=queues[idx][1:]
                            key:=c1RollingReadyKey{candidate.source,candidate.marker}
                            if epoch,ok:=deferred[key];ok&&epoch==evidenceEpoch[candidate.source]{continue}
                            if _,ok:=active[key];ok{continue}
                            // Never admit an older (including retried) item
                            // behind a newer active ticket of this source.
                            older:=false
                            for _,running:=range active{
                                if running.source==candidate.source&&running.identity.generationID>candidate.identity.generationID{older=true;break}
                            }
                            if older{continue}
                            item=candidate;chosen=idx;break
                        }
                        if chosen>=0{break}
                    }
                    if chosen<0{break}
                    nextSource=(chosen+1)%len(queues)
                    key:=c1RollingReadyKey{item.source,item.marker}
                    delete(deferred,key)
                    ticket:=&c1ReadyTicket{done:make(chan struct{}),aWake:aWake,bTail:bTail}
                    for _,prior:=range active{
                        if prior.source==item.source{ticket.prerequisites=append(ticket.prerequisites,prior.ticket)}
                    }
                    item.ticket=ticket
                    active[key]=item
                    dispatchedEpoch[key]=evidenceEpoch[item.source]
                    go func(key c1RollingReadyKey,item c1ReadyWork){
                        err:=run(context.WithValue(ctx,c1ReadyTicketContextKey{},item.ticket),item)
                        if !errors.Is(err,errC1V1DependencyDeferred){item.ticket.err=err}
                        item.ticket.prerequisites=nil
                        close(item.ticket.done)
                        results<-c1RollingReadyResult{key,err}
                    }(key,item)
                }
            }
        }
        if first!=nil{
            if len(active)==0{return first}
            result:=<-results
            delete(active,result.key)
            continue
        }
        select{
        case <-ctx.Done():first=ctx.Err()
        case <-ticker.C:refresh=true
        case <-aWake:refresh=true
        case result:=<-results:
            item:=active[result.key]
            epoch:=dispatchedEpoch[result.key]
            delete(dispatchedEpoch,result.key)
            delete(active,result.key)
            if errors.Is(result.err,errC1V1DependencyDeferred){
                deferred[result.key]=epoch
                fmt.Printf("FI C1 READY DEFERRED source=%s generation=%s dependency=original_usn_volume sql_mutation=false ready_retained=true parked_until_source_acceptance=true\n",item.source,item.identity.generationID)
            }else if result.err!=nil{first=result.err}else{
                // Only a newly accepted generation can supply new evidence.
                // Retirement of already Accepted custody is not a change.
                if item.ticket.records>0{evidenceEpoch[item.source]++}
                fmt.Printf("FI C1 ROLLING READY RETIRED source=%s generation=%s records=%d active=%d\n",item.source,item.identity.generationID,item.ticket.records,len(active))
            }
            refresh=true
        }
    }
}
