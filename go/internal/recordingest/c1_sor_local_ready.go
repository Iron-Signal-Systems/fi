//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Same receiver READY markers and immutable receipts as the historical
// queue. Only fi-sor is a consumer; fi-ingest never participates.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "path/filepath"
    "sort"
    "sync"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/c1handoff"
    "github.com/Iron-Signal-Systems/fi/go/internal/generationready"
    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
)

func RunC1SoRLocalReadyPass(ctx context.Context,c C1SoRLocalConfig,
    readyRoot string,batchSize uint64)(int,error){
    if ctx==nil||readyRoot==""||batchSize==0{
        return 0,errors.New("FI C1 local READY: original source READY root and bounded pass required")
    }
    if err:=validateC1SoRLocalConfig(c);err!=nil{return 0,err}
    // READY must NEVER re-expand the full 65 GiB signed transfer to scratch.
    // The receiver-published authenticated batch source is mandatory for
    // routine direct-canonical SoR intake, even for in-package callers.
    if c.Custody.ReceiverVerifiedCacheRoot==""||c.Custody.BenchmarkClone||
       c.Custody.VerifiedCacheRoot!=""{
        return 0,errors.New("FI C1 local READY: receiver-published verified batch cache is mandatory")
    }
    // Enumerate bounded metadata, not just the first hashed READY window:
    // deferred observations must not starve later raw-only generations.
    const maxReadyInventory=65536
    markers,err:=generationready.ReadReceiptNamesForSource(readyRoot,c.SourceID,maxReadyInventory+1)
    if err!=nil{return 0,err}
    if len(markers)>maxReadyInventory{return 0,errors.New("FI C1 READY: source queue exceeds bounded inventory")}
    identities:=make(map[string]c1ReadyReceiptIdentity,len(markers))
    for _,marker:=range markers{
        identity,e:=c1OriginalReadyReceipt(C1ReadyQueueConfig{SourceID:c.SourceID,GenerationLoad:C1SoRLocalGenerationLoad(c)},marker)
        if e!=nil{return 0,e}
        identities[marker]=identity
    }
    sort.Slice(markers,func(i,j int)bool{return identities[markers[i]].generationID<identities[markers[j]].generationID})
    owner,_:=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner)
    workers:=1
    if owner!=nil{workers=owner.maxGenerations}
    if workers>len(markers){workers=len(markers)}
    if uint64(workers)>batchSize{workers=int(batchSize)}
    if workers==0{return 0,nil}
    // Receipt chronology is only a scheduling hint. v1 dependencies are
    // proved from signed source identities, not filenames or queue position.
    tickets:=make([]*c1ReadyTicket,len(markers))
    for i:=range tickets{
        ticket:=&c1ReadyTicket{done:make(chan struct{})}
        if i>0{ticket.previous=tickets[i-1]}
        tickets[i]=ticket
    }
    started:=time.Now()
    var mu sync.Mutex
    var wg sync.WaitGroup
    next,accepted,newlyAccepted,deferred,reserved:=0,0,0,0,0
    var records int64
    var first error
    wg.Add(workers)
    for i:=0;i<workers;i++{
        go func(){
            defer wg.Done()
            for{
                mu.Lock()
                if first!=nil||next==len(markers)||uint64(reserved)>=batchSize{mu.Unlock();return}
                index:=next
                next++
                reserved++
                mu.Unlock()
                ticket:=tickets[index]
                genCtx:=context.WithValue(ctx,c1ReadyTicketContextKey{},ticket)
                e:=runC1SoRLocalReadyIdentity(genCtx,c,readyRoot,markers[index],identities[markers[index]])
                isDeferred:=errors.Is(e,errC1V1DependencyDeferred)
                if !isDeferred{ticket.err=e}
                close(ticket.done)
                mu.Lock()
                if isDeferred{
                    deferred++
                    reserved--
                    fmt.Printf("FI C1 READY DEFERRED source=%s generation=%s dependency=original_usn_volume sql_mutation=false ready_retained=true\n",c.SourceID,identities[markers[index]].generationID)
                }else if e!=nil{
                    if first==nil{first=e}
                }else{
                    accepted++
                    if ticket.records>0{newlyAccepted++;records+=ticket.records}
                }
                mu.Unlock()
            }
        }()
    }
    wg.Wait()
    elapsed:=time.Since(started)
    rate:=0.0
    if elapsed>0{rate=float64(records)/elapsed.Seconds()}
    fmt.Printf("FI C1 READY PASS PERFORMANCE source=%s generation_workers=%d retired=%d newly_accepted=%d deferred=%d records=%d wall_seconds=%.3f effective_rec_s=%.2f complete=%t aggregate_wall=true\n",
        c.SourceID,workers,accepted,newlyAccepted,deferred,records,elapsed.Seconds(),rate,first==nil)
    return accepted,first
}

type c1ReadyTicketContextKey struct{}
type c1ReadyTicket struct{
    previous *c1ReadyTicket
    done chan struct{}
    err error // immutable after done closes
    activeAtAdmission int
    records int64 // newly accepted and retired, owned by this ticket's runner
}

func(t *c1ReadyTicket)waitPrior(ctx context.Context)error{
    for prior:=t.previous;prior!=nil;prior=prior.previous{
        select{
        case <-ctx.Done():return ctx.Err()
        case <-prior.done:
            if prior.err!=nil{return fmt.Errorf("C1 READY: earlier generation not Accepted for stateful USN: %w",prior.err)}
        }
    }
    return nil
}

func runC1SoRLocalReadyMarker(ctx context.Context,c C1SoRLocalConfig,readyRoot,marker string)error{
    load:=C1SoRLocalGenerationLoad(c)
    if err:=ctx.Err();err!=nil{return err}
    want,err:=c1OriginalReadyReceipt(C1ReadyQueueConfig{
        SourceID:c.SourceID,GenerationLoad:load,
    },marker)
    if err!=nil{return err}
    return runC1SoRLocalReadyIdentity(ctx,c,readyRoot,marker,want)
}

// The pass already read the immutable receipt for chronology. Preserve its
// full identity, not just its generation name. Before SQL mutation the live
// cache loader independently binds the same receipt to authenticated custody.
func runC1SoRLocalReadyIdentity(ctx context.Context,c C1SoRLocalConfig,
    readyRoot,marker string,want c1ReadyReceiptIdentity)error{
    var newlyAcceptedRecords int64
        if err:=ctx.Err();err!=nil{return err}
        if want.generationID==""||!c1ExactSHA256Hex(want.receiptSHA)||
            generationrecorder.RecordedReceiptObjectName(c.SourceID,want.generationID)!=marker{
            return errors.New("FI C1 local READY: invalid scheduled original receipt identity")
        }
        status,err:=c1ReadCanonicalAcceptanceAfterB(ctx,c.WorkerDSN,
            c.SourceID,want.generationID,want.receiptSHA)
        if err!=nil{return fmt.Errorf("FI C1 local READY: canonical read-only status: %w",err)}
        if status!=c1handoff.FinalAccepted{
            if status!=c1handoff.FinalVerified{
                return errors.New("FI C1 local READY: unsafe canonical status")
            }
            overallStart:=time.Now()
            // Receiver has already authenticated and published the batches.
            // Missing or unsafe cache is an admission failure, not permission
            // to replay the slow full-generation extraction path.
            g,e:=LoadC1SoRReceiverVerifiedCache(ctx,c,want.generationID)
            if e!=nil{return fmt.Errorf("FI C1 local READY: original receiver batch source: %w",e)}
            extractionElapsed:=time.Since(overallStart)
            if g.Receipt.Descriptor.SourceID!=c.SourceID||
               g.Receipt.Descriptor.GenerationID!=want.generationID||
               g.ReceiptSHA256!=want.receiptSHA{
                return errors.Join(errors.New("FI C1 local READY: cache receipt differs from scheduled immutable receipt"),g.Close())
            }
            result,runErr:=runC1SoRLocalGeneration(ctx,c,g,&want)
            closeErr:=g.Close()
            completeElapsed:=time.Since(overallStart)
            if runErr!=nil||closeErr!=nil{
                return errors.Join(runErr,closeErr)
            }
            if !result.CanonicalAccepted||!result.IndependentlyVerified||
               result.ReceiptSHA256!=want.receiptSHA||
               result.GenerationID!=want.generationID{
                return errors.New("FI C1 local READY: signed Accepted proof did not match original receipt")
            }
            // One structured generation event, emitted only after the exact
            // signed receipt and independent canonical acceptance checks.
            // Telemetry does not grant SQL authority or affect acceptance.
            emitC1GenerationPerformance(result,extractionElapsed,completeElapsed)
            if !result.PreviouslyAccepted{newlyAcceptedRecords=result.Records}
            fmt.Printf("FI C1 SOR LOCAL END TO END source=%s generation=%s records=%d verify_extract_seconds=%.3f ingestion_seconds=%.3f entire_wall_seconds=%.3f effective_rec_s=%.2f canonical_accepted=true signed_custody_preserved=true\n",
                c.SourceID,want.generationID,result.Records,
                extractionElapsed.Seconds(),result.IngestElapsed.Seconds(),
                completeElapsed.Seconds(),float64(result.Records)/completeElapsed.Seconds())
        }
        // Durable B/canonical acceptance authorizes receiver-owned cleanup.
        // Publish before retiring READY, so a crash cannot lose the handoff.
        if err=generationready.PublishAcceptance(readyRoot,generationready.Acceptance{
            SourceID:c.SourceID,GenerationID:want.generationID,ReceiptSHA256:want.receiptSHA,
        });err!=nil{
            return fmt.Errorf("FI C1 local READY: Accepted but reclamation handoff uncertain: %w",err)
        }
        if err=generationready.RemoveReceiptNamesForSource(readyRoot,
            c.SourceID,[]string{marker});err!=nil{
            return fmt.Errorf("FI C1 local READY: Accepted but marker retirement uncertain: %w",err)
        }
        fmt.Printf("FI C1 SOR LOCAL READY RETIRED source=%s generation=%s canonical_accepted=true reclamation_authorized=true\n",
            c.SourceID,want.generationID)
    if ticket,ok:=ctx.Value(c1ReadyTicketContextKey{}).(*c1ReadyTicket);ok&&ticket!=nil{
        ticket.records=newlyAcceptedRecords
    }
    return nil
}

// C1SoRLocalRecordedReceipt is a read-only explicit-generation preflight.
// The recorded receipt is an exact signed source identity, not a READY hint.
func C1SoRLocalRecordedReceipt(c C1SoRLocalConfig,generationID string)(string,error){
    if err:=validateC1SoRLocalConfig(c);err!=nil{return "",err}
    if generationID==""{return "",errors.New("FI C1 local: generation required")}
    name:=generationrecorder.RecordedReceiptObjectName(c.SourceID,generationID)
    root:=c.Custody.RecordedRoot
    if c.Custody.SourceNamespaces{
        var err error
        root,err=generationrecorder.RecordedSourceDirectory(root,c.SourceID)
        if err!=nil{return "",err}
    }
    // c1OriginalReadyReceipt uses the unchanged receipt parser, validates
    // original source and digest, and does not touch READY state.
    identity,err:=c1OriginalReadyReceipt(C1ReadyQueueConfig{
        SourceID:c.SourceID,GenerationLoad:C1SoRLocalGenerationLoad(c),
    },filepath.Base(filepath.Join(root,name)))
    if err!=nil{return "",err}
    if identity.generationID!=generationID{return "",errors.New("FI C1 local: recorded receipt generation changed")}
    return identity.receiptSHA,nil
}
