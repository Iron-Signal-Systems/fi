// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "bufio"
    "context"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "io"
    "os"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const rollingOwnershipStripes=256

// RollingBatchCoordinator is process-owned, shared by all authenticated
// sessions and, eventually, receiver reclamation. Fixed stripes bound the
// ownership memory independent of historical batch count. Collisions
// serialize harmlessly; they never alias the exact receipt identity.
type RollingBatchCoordinator struct{
    queue *RollingReadyQueue
    custodyRoot string
    intake *rollingIntakeGate
    stripes [rollingOwnershipStripes]chan struct{}
}

func NewRollingBatchCoordinator(q *RollingReadyQueue,custodyRoot string)(*RollingBatchCoordinator,error){
    return NewRollingBatchCoordinatorWithLimits(q,custodyRoot,DefaultRollingIntakeLimits())
}

func NewRollingBatchCoordinatorWithLimits(q *RollingReadyQueue,custodyRoot string,limits RollingIntakeLimits)(*RollingBatchCoordinator,error){
    if q==nil||custodyRoot==""||custodyRoot==q.ledger.root{return nil,errors.New("rolling coordinator: distinct custody and READY roots required")}
    intake,err:=newRollingIntakeGate(limits)
    if err!=nil{return nil,err}
    c:=&RollingBatchCoordinator{queue:q,custodyRoot:custodyRoot,intake:intake}
    for i:=range c.stripes{c.stripes[i]=make(chan struct{},1)}
    return c,nil
}

// WithBatchOwnership must also guard future receiver-side READY removal
// and original reclamation. No recursive acquisition. All connection
// reads/writes inside fn require bounded deadlines supplied by the caller.
func(c *RollingBatchCoordinator)WithBatchOwnership(ctx context.Context,source,batch string,fn func()error)error{
    if c==nil||ctx==nil||source==""||batch==""||fn==nil{return errors.New("rolling coordinator: invalid ownership request")}
    key:=sha256.Sum256([]byte(rollingRecordedName(source,batch)))
    slot:=c.stripes[int(key[0])]
    select{
    case <-ctx.Done():return ctx.Err()
    case slot<-struct{}{}:
    }
    defer func(){<-slot}()
    if err:=ctx.Err();err!=nil{return err}
    return fn()
}

// RollingAcceptedLookup is a future trusted independent B authority, not
// receiver receipt or A output. It must check the exact receipt digest in
// the durable SoR acceptance ledger and fail closed on uncertainty.
// Nil means this receiver-only candidate cannot ACK missing READY.
type RollingAcceptedLookup func(context.Context,RollingRecordedReceipt,string)(bool,error)

type RollingSessionConfig struct{
    Receive transportgeneration.ReceiveConfig
    Semantic Config
    MaxDataBytes uint64
    MaxWireData uint64
    DecoderConcurrency int
    Accepted RollingAcceptedLookup
    // Under batch ownership, exact retained original can restore a missing
    // READY only after any installed accepted lookup returns false.
    RecoverRecordedOnly bool
    ReserveStorage func(uint64)(func(),error)
    // Notification after a successful individual wire reply. Connection-
    // local counters are the listener's responsibility; callback must not
    // mutate custody or block. Receipt remains durable if ACK write fails.
    OnAcknowledged func(RollingRecordedReceipt,bool)
}

// ServeAuthenticatedRollingSession operates only AFTER the listener's
// mutual TLS authorization, with Receive.Source bound to that peer.
// It is a sequential baseline, not yet an adaptive/pipelined listener.
// The caller closes the connection on return/error and owns IO deadlines.
// Every batch obtains its own durable READY before ACK; no envelope barrier.
func(c *RollingBatchCoordinator)ServeAuthenticatedRollingSession(ctx context.Context,r io.Reader,w io.Writer,cfg RollingSessionConfig)error{
    if c==nil||ctx==nil||r==nil||w==nil||cfg.MaxDataBytes==0||cfg.MaxWireData<4||cfg.MaxWireData>cfg.Receive.MaxEncodedBytes||cfg.DecoderConcurrency<1||cfg.DecoderConcurrency>4{
        return errors.New("rolling coordinator: invalid session configuration")
    }
    if err:=validateConfig(cfg.Semantic);err!=nil{return err}
    reader:=bufio.NewReaderSize(r,4096)
    signed,err:=transportgeneration.ReadRollingInventory(reader)
    if err!=nil{return err}
    verified,err:=transportgeneration.VerifyBatchInventory(signed,cfg.Receive,cfg.MaxDataBytes,cfg.Semantic.MaxManifestBytes)
    if err!=nil{return err}
    session,err:=verified.Session()
    if err!=nil{return err}
    var store *transportgeneration.RollingOriginalStore
    for i:=0;i<session.Count();i++{
        ordinal:=uint32(i)
        entry,err:=session.Entry(ordinal)
        if err!=nil{return err}
        err=c.WithBatchOwnership(ctx,session.SourceID(),entry.BatchID,func()error{
            reply:=func(outcome,digest string)error{
                r,err:=session.Reply(ordinal,outcome,digest)
                if err!=nil{return err}
                return transportgeneration.WriteRollingBatchReply(w,r)
            }
            prior,found,err:=c.queue.ledger.LookupExact(session.SourceID(),entry)
            if err!=nil{return err}
            name:=rollingRecordedName(session.SourceID(),entry.BatchID)
            if found{
                // A live READY hard link already establishes receiver
                // ownership. Re-sync publication in case prior ACK failed
                // at the directory sync boundary; no payload re-read.
                ready,err:=c.queue.Read(name)
                if err==nil{
                    if ready.Receipt!=prior{return errors.New("rolling coordinator: READY/ledger mismatch")}
                    if err=syncReceiverVerifiedDirectory(c.queue.ledger.root);err!=nil{return err}
                    if err=syncReceiverVerifiedDirectory(c.queue.dir);err!=nil{return err}
                    if err=reply(transportgeneration.RollingReplyAlreadyRecorded,ready.ReceiptSHA256);err!=nil{return err}
                    if cfg.OnAcknowledged!=nil{cfg.OnAcknowledged(prior,true)}
                    return nil
                }
                if !errors.Is(err,os.ErrNotExist){return err}
                // Durable accepted retry authority precedes recovery.
                // Retirement always syncs that authority before removing
                // READY. Never restore a retired batch or bypass a lookup error.
                raw,err:=marshalRollingRecorded(prior)
                if err!=nil{return err}
                sum:=sha256.Sum256(raw)
                digest:=hex.EncodeToString(sum[:])
                if cfg.Accepted!=nil{
                    accepted,err:=cfg.Accepted(ctx,prior,digest)
                    if err!=nil{return err}
                    if accepted{
                        if err=reply(transportgeneration.RollingReplyAlreadyRecorded,digest);err!=nil{return err}
                        if cfg.OnAcknowledged!=nil{cfg.OnAcknowledged(prior,true)}
                        return nil
                    }
                }
                if cfg.RecoverRecordedOnly{
                    if err:=transportgeneration.VerifyRetainedRollingOriginal(c.custodyRoot,verified,prior.Original);err!=nil{return err}
                    if err:=syncReceiverVerifiedDirectory(c.queue.ledger.root);err!=nil{return err}
                    restored,err:=c.queue.publish(prior)
                    if err!=nil{return err}
                    if err=reply(transportgeneration.RollingReplyAlreadyRecorded,restored.ReceiptSHA256);err!=nil{return err}
                    if cfg.OnAcknowledged!=nil{cfg.OnAcknowledged(prior,true)}
                    return nil
                }
                return errors.New("rolling coordinator: recorded-only state needs reconciliation")
            }
            // A READY entry without its ledger is a consistency failure,
            // not a fresh batch. Check before receiving or writing data.
            if _,err=os.Lstat(c.queue.dir+string(os.PathSeparator)+name);err==nil{
                return errors.New("rolling coordinator: orphan READY without ledger")
            }else if !errors.Is(err,os.ErrNotExist){return err}
            // Reserve independent logical-byte and worker capacity before
            // asking the sender for payload. Retry-only replies bypass this
            // gate entirely. Release after the full durable publication path.
            if entry.ManifestBytes>^uint64(0)-entry.DataBytes{return errors.New("rolling coordinator: batch byte overflow")}
            release,err:=c.intake.acquire(ctx,entry.DataBytes+entry.ManifestBytes)
            if err!=nil{return err}
            defer release()
            if cfg.ReserveStorage!=nil{
                releaseStorage,err:=cfg.ReserveStorage(entry.DataBytes+entry.ManifestBytes)
                if err!=nil{return err}
                if releaseStorage==nil{return errors.New("rolling coordinator: missing storage reservation release")}
                defer releaseStorage()
            }
            if store==nil{
                store,err=transportgeneration.NewRollingOriginalStore(c.custodyRoot,verified)
                if err!=nil{return err}
            }
            if err=reply(transportgeneration.RollingReplySend,"");err!=nil{return err}
            if err=transportgeneration.CheckRollingFrameIdentity(reader,entry);err!=nil{return err}
            ready,err:=ReceiveRollingReadyDurably(store,c.queue,reader,cfg.Semantic,cfg.MaxWireData,cfg.DecoderConcurrency)
            if err!=nil{return err}
            if ready.Receipt.Original.SourceID!=session.SourceID()||ready.Receipt.Original.Entry!=entry{return errors.New("rolling coordinator: published batch mismatch")}
            if err=reply(transportgeneration.RollingReplyRecorded,ready.ReceiptSHA256);err!=nil{return err}
            if cfg.OnAcknowledged!=nil{cfg.OnAcknowledged(ready.Receipt,false)}
            return nil
        })
        if err!=nil{return fmt.Errorf("rolling session ordinal %d: %w",ordinal,err)}
    }
    return nil
}

// Reclamation must not block independent batches behind a slow sender
// holding another stripe. Busy stripes are retried on the next pass.
func(c *RollingBatchCoordinator)tryBatchOwnership(ctx context.Context,source,batch string,fn func()error)(bool,error){
    if c==nil||ctx==nil||source==""||batch==""||fn==nil{return false,errors.New("rolling coordinator: invalid ownership request")}
    key:=sha256.Sum256([]byte(rollingRecordedName(source,batch)))
    slot:=c.stripes[int(key[0])]
    if err:=ctx.Err();err!=nil{return false,err}
    select{case slot<-struct{}{}:default:return false,nil}
    defer func(){<-slot}()
    if err:=ctx.Err();err!=nil{return false,err}
    return true,fn()
}
