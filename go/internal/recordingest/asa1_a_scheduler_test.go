//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "context"
    "errors"
    "sync/atomic"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

type asa1FakeA struct{
    resumes atomic.Int32
    closes atomic.Int32
    ready atomic.Bool
    attempts chan int32
}
func(w *asa1FakeA)resume()error{
    n:=w.resumes.Add(1)
    w.attempts<-n
    if !w.ready.Load(){return errC1V1DependencyDeferred}
    return nil
}
func(w *asa1FakeA)close(){w.closes.Add(1)}

func TestASA1ScheduleADeferredWithoutReplay(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second)
    defer cancel()
    blocked:=&asa1FakeA{attempts:make(chan int32,8)}
    raw:=&asa1FakeA{attempts:make(chan int32,8)}
    raw.ready.Store(true)
    var starts atomic.Int32
    evidence:=make(chan string,4)
    completed:=make(chan asa1AScheduledWork,2)
    done:=make(chan error,1)
    read:=func(name string)(generationrecorder.RollingReadyEntry,error){
        return generationrecorder.RollingReadyEntry{Receipt:generationrecorder.RollingRecordedReceipt{Original:transportgeneration.RollingOriginalReceipt{SourceID:"same-source",Entry:transportgeneration.BatchInventoryEntry{BatchID:name}}}},nil
    }
    go func(){
        done<-asa1ScheduleA(ctx,1,1,10*time.Millisecond,evidence,
            func()([]string,error){return []string{"a-selective","b-raw"},nil},read,
            func(_ context.Context,item asa1AItem)(asa1AScheduledWork,error){
                starts.Add(1)
                if item.name=="a-selective"{return blocked,nil}
                return raw,nil
            },func(w asa1AScheduledWork)error{completed<-w;return nil})
    }()
    select{case w:=<-completed:if w!=raw{t.Fatal("raw batch blocked behind selective dependency")};case <-ctx.Done():t.Fatal("raw completion missing")}
    evidence<-"unrelated-source"
    select{case <-time.After(80*time.Millisecond):case <-ctx.Done():t.Fatal(ctx.Err())}
    if blocked.resumes.Load()!=1||starts.Load()!=2{t.Fatal("idle or unrelated evidence repeated preparation")}
    blocked.ready.Store(true)
    evidence<-"same-source"
    select{case w:=<-completed:if w!=blocked{t.Fatal("wrong resumed owner")};case <-ctx.Done():t.Fatal("deferred completion missing")}
    cancel()
    select{case err:=<-done:if !errors.Is(err,context.Canceled){t.Fatal(err)};case <-time.After(time.Second):t.Fatal("scheduler did not join")}
    if starts.Load()!=2||blocked.resumes.Load()!=2||blocked.closes.Load()!=1||raw.closes.Load()!=1{t.Fatal("A owner repeated or leaked")}
}
