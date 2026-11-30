// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "strings"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func TestFIv1TransientSourceErrorRestartsOneOwnedWorkerWithoutRebasing(t *testing.T) {
    ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second)
    defer cancel()
    calls:=0
    snapshots:=0
    var reports []serviceRuntimeRecord
    err:=runUSNSourceWithRetry(ctx,"volume-C",
        func(context.Context)error{
            calls++
            if calls==1{
                return errors.Join(errUSNTransientSourceRead,errors.New("raw journal temporarily busy"))
            }
            cancel()
            return nil
        },
        func(r serviceRuntimeRecord)error{reports=append(reports,r);return nil},
        func()(string,string){snapshots++;return "123","123"},
    )
    if err!=nil||calls!=2||snapshots!=1||len(reports)!=1{
        t.Fatalf("transient source lane did not retry independently: calls=%d snapshots=%d reports=%d err=%v",calls,snapshots,len(reports),err)
    }
    if reports[0].RecordKind!="USNSourceLaneRetrying"||
        reports[0].Outcome!=serviceOutcomePartial ||
        reports[0].CaptureNextUSN!="123" ||
        reports[0].ProcessedNextUSN!="123"||
        !strings.Contains(reports[0].Error,"attempt=1 backoff=1s"){
        t.Fatalf("original source position or retry state falsely reported: %+v",reports[0])
    }
}

func TestFIv1IrrecoverableSourceDefectsAreNotRestartedOrRebased(t *testing.T) {
    for _,tc:=range []struct{name string;err error}{
        {"journal history lost",usncapture.ErrGap},
        {"journal identity changed",usncapture.ErrConflict},
        {"custody corrupt",usncapture.ErrCorrupt},
        {"prepared segment failed",errors.New("durable segment write failed")},
        {"transient marker with real gap",errors.Join(errUSNTransientSourceRead,usncapture.ErrGap)},
    }{
        t.Run(tc.name,func(t *testing.T){
            runs,reports:=0,0
            err:=runUSNSourceWithRetry(context.Background(),"volume-C",
                func(context.Context)error{runs++;return tc.err},
                func(serviceRuntimeRecord)error{reports++;return nil},
                func()(string,string){return "100","100"},
            )
            if !errors.Is(err,tc.err)||runs!=1||reports!=0{
                t.Fatalf("unsafe automatic rebootstrap: err=%v runs=%d reports=%d",err,runs,reports)
            }
        })
    }
}

func TestFIv1RetryJournalFailureMustBeReportedDurably(t *testing.T) {
    writerFailed:=errors.New("runtime evidence inaccessible")
    runs:=0
    err:=runUSNSourceWithRetry(context.Background(),"volume-C",
        func(context.Context)error{runs++;return errUSNTransientSourceRead},
        func(serviceRuntimeRecord)error{return writerFailed},
        func()(string,string){return "100","100"},
    )
    if !errors.Is(err,writerFailed)||runs!=1{
        t.Fatalf("source retried invisibly despite failed durable health reporting: err=%v runs=%d",err,runs)
    }
}
