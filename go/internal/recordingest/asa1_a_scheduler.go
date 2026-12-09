//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import (
    "context"
    "errors"
    "fmt"
    "os"
    "sort"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
)

type asa1AItem struct{
    name string
    ready generationrecorder.RollingReadyEntry
}
type asa1AScheduledWork interface{
    resume()error
    close()
}
type asa1AOutcome struct{
    item asa1AItem
    work asa1AScheduledWork
    epoch uint64
    err error
}
type asa1AParked struct{
    work asa1AScheduledWork
    epoch uint64
    item asa1AItem
}

// evidence carries only an independently confirmed durable acceptance's
// source. A completion never increments this epoch. The future B
// coordinator owns the notification and the independent proof itself.
// This scheduler is an internal development runtime, not installed.
func runASA1ContinuousA(ctx context.Context,c asa1AConfig,q *generationrecorder.RollingReadyQueue,activeLimit,parkLimit int,poll time.Duration,evidence <-chan string,onRecovered func(context.Context,asa1Acceptance)error,onComplete func(asa1ACompletion)error)error{
    if q==nil||onComplete==nil||onRecovered==nil||evidence==nil{return errors.New("ASA-1: READY, independent evidence signal and B handoff required")}
    owner,_:=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner)
    if owner==nil||activeLimit>owner.maxGenerations{return errors.New("ASA-1: process ownership required")}
    owner.mu.Lock()
    if owner.rollingInFlightMax!=0||len(owner.active)!=0{owner.mu.Unlock();return errors.New("ASA-1: process already owns a scheduler")}
    owner.rollingInFlightMax=activeLimit+parkLimit
    owner.mu.Unlock()
    defer func(){owner.mu.Lock();owner.rollingInFlightMax=0;owner.mu.Unlock()}()
    // One bounded initial inventory classification under the same SoR
    // singleton. Never reopen a committed accepted batch merely because
    // the receiver has not yet removed its READY hard link.
    recovered:=make(map[string]bool)
    initial:=true
    scan:=func()([]string,error){
        names,err:=q.Names(65536);if err!=nil{return nil,err}
        if initial{
            initial=false
            initialItems:=make([]asa1AItem,0,len(names))
            for _,name:=range names{
                ready,err:=q.Read(name)
                if errors.Is(err,os.ErrNotExist){continue} // receiver completed retirement during enumeration
                if err!=nil{return nil,err}
                if len(c.AllowedSources)>0&&!c.AllowedSources[ready.Receipt.Original.SourceID]{return nil,errors.New("ASA-1: READY source outside configured roster")}
                initialItems=append(initialItems,asa1AItem{name,ready})
            }
            markers,err:=loadASA1RestartMarkers(ctx,c.DSN,initialItems);if err!=nil{return nil,err}
            for _,m:=range markers{
                if err=onRecovered(ctx,m.acceptance);err!=nil{return nil,err}
                recovered[m.name]=true
            }
            names,err=q.Names(65536);if err!=nil{return nil,err}
        }
        listed:=make(map[string]bool,len(names))
        out:=make([]string,0,len(names))
        for _,name:=range names{listed[name]=true;if !recovered[name]{out=append(out,name)}}
        for name:=range recovered{if !listed[name]{delete(recovered,name)}}
        return out,nil
    }
    return asa1ScheduleA(ctx,activeLimit,parkLimit,poll,evidence,scan,q.Read,
        func(ctx context.Context,item asa1AItem)(asa1AScheduledWork,error){
            return startASA1BatchA(ctx,c,q,item.name,item.ready)
        },func(work asa1AScheduledWork)error{
            w,ok:=work.(*asa1AWork)
            if !ok||!w.complete{return errors.New("ASA-1: incomplete A handoff")}
            return onComplete(w.result)
        })
}

// Single scheduler owns the active, parked and completed READY names.
// Parked batches release A execution slots but retain their bounded
// selective rows and batch SQL owner. No polling retries, no second
// parent INSERT, no concurrent resumption of the same batch.
func asa1ScheduleA(ctx context.Context,activeLimit,parkLimit int,poll time.Duration,evidence <-chan string,
    scan func()([]string,error),read func(string)(generationrecorder.RollingReadyEntry,error),
    start func(context.Context,asa1AItem)(asa1AScheduledWork,error),complete func(asa1AScheduledWork)error)error{
    if ctx==nil||activeLimit<1||activeLimit>C1MaxReadyGenerations||parkLimit<1||parkLimit>C1MaxReadyGenerations||poll<=0||scan==nil||read==nil||start==nil||complete==nil||evidence==nil{
        return errors.New("ASA-1: invalid A scheduler bounds")
    }
    child,cancel:=context.WithCancel(ctx)
    defer cancel()
    active:=make(map[string]bool)
    parked:=make(map[string]asa1AParked)
    done:=make(map[string]bool)
    known:=make(map[string]asa1AItem)
    epoch:=make(map[string]uint64)
    results:=make(chan asa1AOutcome,activeLimit)
    ticker:=time.NewTicker(poll)
    defer ticker.Stop()
    var first error
    refresh:=true
    launch:=func(item asa1AItem,work asa1AScheduledWork){
        active[item.name]=true
        dispatched:=epoch[item.ready.Receipt.Original.SourceID]
        go func(){
            var err error
            if work==nil{work,err=start(child,item)}
            if err==nil{
                if work==nil{err=errors.New("ASA-1: missing A work")}else{err=work.resume()}
            }
            results<-asa1AOutcome{item:item,work:work,epoch:dispatched,err:err}
        }()
    }
    for{
        if first==nil&&child.Err()!=nil{first=child.Err()}
        if first!=nil{
            cancel()
            for name,p:=range parked{p.work.close();delete(parked,name)}
            if len(active)==0{return first}
            r:=<-results
            delete(active,r.item.name)
            if r.work!=nil{r.work.close()}
            continue
        }
        if refresh{
            names,err:=scan()
            if err!=nil{first=err;continue}
            if len(names)>65536{first=errors.New("ASA-1: READY inventory exceeds bound");continue}
            listed:=make(map[string]bool,len(names))
            for _,name:=range names{
                if listed[name]{first=errors.New("ASA-1: duplicate READY name");break}
                listed[name]=true
                if _,ok:=known[name];ok{continue}
                ready,e:=read(name)
                if e!=nil{first=e;break}
                known[name]=asa1AItem{name,ready}
            }
            if first!=nil{continue}
            for name:=range known{
                if listed[name]{continue}
                if active[name]||parked[name].work!=nil{first=errors.New("ASA-1: unaccepted active READY disappeared");break}
                delete(known,name);delete(done,name)
            }
            if first!=nil{continue}
            refresh=false
        }
        // Retry only after a same-source external acceptance event.
        eligible:=make([]asa1AItem,0,len(parked))
        for _,p:=range parked{
            if p.epoch!=epoch[p.item.ready.Receipt.Original.SourceID]{eligible=append(eligible,p.item)}
        }
        sort.Slice(eligible,func(i,j int)bool{return eligible[i].name<eligible[j].name})
        for _,item:=range eligible{
            if len(active)>=activeLimit{break}
            p:=parked[item.name]
            delete(parked,item.name)
            launch(item,p.work)
        }
        if len(active)<activeLimit{
            candidates:=make([]asa1AItem,0)
            for name,item:=range known{
                if !active[name]&&!done[name]&&parked[name].work==nil{candidates=append(candidates,item)}
            }
            sort.Slice(candidates,func(i,j int)bool{
                a,b:=candidates[i].ready.Receipt.Original,candidates[j].ready.Receipt.Original
                if a.SourceID!=b.SourceID{return a.SourceID<b.SourceID}
                return a.Entry.BatchID<b.Entry.BatchID
            })
            // Allow raw batches to run even when all parked slots are
            // occupied. If another batch parks, fail closed rather than
            // silently exceed memory or spin on missing evidence.
            for _,item:=range candidates{
                if len(active)>=activeLimit{break}
                launch(item,nil)
            }
        }
        select{
        case <-child.Done():first=child.Err()
        case <-ticker.C:refresh=true
        case source,ok:=<-evidence:
            if !ok||source==""{first=errors.New("ASA-1: independent acceptance signal unavailable");continue}
            // Ignore unrelated sources; epoch map remains bounded by
            // the currently known READY inventory.
            for _,item:=range known{
                if item.ready.Receipt.Original.SourceID==source{epoch[source]++;break}
            }
        case r:=<-results:
            delete(active,r.item.name)
            if errors.Is(r.err,errC1V1DependencyDeferred)&&r.work!=nil{
                if len(parked)>=parkLimit{
                    r.work.close()
                    first=fmt.Errorf("ASA-1: selective parking capacity exhausted; custody retained: %s",r.item.name)
                    continue
                }
                parked[r.item.name]=asa1AParked{work:r.work,epoch:r.epoch,item:r.item}
                continue
            }
            if r.err!=nil{
                if r.work!=nil{r.work.close()}
                first=r.err
                continue
            }
            if err:=complete(r.work);err!=nil{
                r.work.close();first=err;continue
            }
            done[r.item.name]=true
            r.work.close()
        }
        // Drop epochs of sources with no retained READY identities.
        if len(epoch)>len(known){
            sources:=make(map[string]bool,len(known))
            for _,item:=range known{sources[item.ready.Receipt.Original.SourceID]=true}
            for s:=range epoch{if !sources[s]{delete(epoch,s)}}
        }
    }
}
