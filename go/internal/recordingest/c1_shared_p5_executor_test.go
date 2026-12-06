//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import (
    "bufio"
    "context"
    "strings"
    "sync"
    "testing"
    "time"
)

func TestC1SharedP5BoundsConcurrentStreamsAndPreservesOrder(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    pool,err:=newC1SharedP5RuntimePool(ctx,3)
    if err!=nil{t.Fatal(err)}
    defer pool.Close()
    started:=make(chan struct{},3)
    release:=make(chan struct{})
    var once sync.Once
    unblock:=func(){once.Do(func(){close(release)})}
    prepare:=func(raw []byte,kind string,family spoolDispatchFamily)(SourceRecord,securityBulkRecord,bool,error){
        select{case started<-struct{}{}:default:}
        select{case <-release:case <-ctx.Done():return SourceRecord{},securityBulkRecord{},false,ctx.Err()}
        return SourceRecord{},securityBulkRecord{},false,nil
    }
    line:=`{"version":"fi-spool-record/0.1","record_kind":"FileObservation","scope_id":"fixture","written_at":"2026-12-06T00:00:00Z","payload":{}}`+"\n"
    a,err:=pool.newStream(ctx,bufio.NewReader(strings.NewReader(strings.Repeat(line,24))),prepare)
    if err!=nil{t.Fatal(err)}
    defer a.Close()
    b,err:=pool.newStream(ctx,bufio.NewReader(strings.NewReader(strings.Repeat(line,24))),prepare)
    if err!=nil{unblock();t.Fatal(err)}
    defer b.Close()
    defer unblock()
    for i:=0;i<3;i++{select{case <-started:case <-ctx.Done():t.Fatal("pool did not adapt to ready demand")}}
    pool.shared.mu.Lock()
    live,peak:=pool.shared.live,pool.shared.peakBusy
    pool.shared.mu.Unlock()
    if live!=3||peak!=3{t.Fatalf("unexpected shared worker capacity live=%d peak=%d",live,peak)}
    unblock()
    for _,stream:=range []*privateParallelPreparedStream{a,b}{
        for i:=int64(1);i<=24;i++{
            row,ok:=stream.Next()
            if !ok||row.ordinal!=i||row.readErr!=nil||row.prepareErr!=nil{t.Fatalf("ordered result %d missing: %+v",i,row)}
        }
        if _,ok:=stream.Next();ok{t.Fatal("duplicate or extra prepared record")}
    }
    pool.shared.mu.Lock()
    defer pool.shared.mu.Unlock()
    if pool.shared.peakBusy>3||pool.shared.outstanding!=0||pool.shared.processed!=48{
        t.Fatalf("shared work did not converge: peak=%d outstanding=%d processed=%d",pool.shared.peakBusy,pool.shared.outstanding,pool.shared.processed)
    }
}

func TestC1SharedP5CanceledStreamDrains(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    pool,err:=newC1SharedP5RuntimePool(ctx,2)
    if err!=nil{t.Fatal(err)}
    defer pool.Close()
    line:=`{"version":"fi-spool-record/0.1","record_kind":"USNVolumeChange","scope_id":"fixture","written_at":"2026-12-06T00:00:00Z","payload":{}}`+"\n"
    stream,err:=pool.newStream(ctx,bufio.NewReader(strings.NewReader(strings.Repeat(line,128))),
        func([]byte,string,spoolDispatchFamily)(SourceRecord,securityBulkRecord,bool,error){
            return SourceRecord{},securityBulkRecord{},false,nil
        })
    if err!=nil{t.Fatal(err)}
    stream.Close()
    pool.shared.mu.Lock()
    defer pool.shared.mu.Unlock()
    if pool.shared.outstanding!=0||pool.shared.busy!=0{t.Fatal("canceled generation stranded shared work")}
}
