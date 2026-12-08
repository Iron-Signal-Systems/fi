//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "math"
    "strconv"
    "strings"
    "fmt"
    "sync"
)

// Count original signed bytes held by admitted shared SQL jobs, including
// executing jobs. This is not an RSS estimate: decoded payloads, source,
// preparation and dependency queues have their own existing envelopes.
// An admitted oversized singleton may use the budget exclusively.
type c1SQLByteBudget struct{
    mu sync.Mutex
    limit,used,peak,waits int64
    changed chan struct{}
}
func newC1SQLByteBudget(limit int64)*c1SQLByteBudget{
    return &c1SQLByteBudget{limit:limit,changed:make(chan struct{})}
}
func c1SQLJobSignedBytes(rows []privateP6Record)(int64,error){
    var total int64
    for _,row:=range rows{
        n:=int64(row.prepared.RecordBytes)
        if n<=0||n>math.MaxInt64-total{return 0,errors.New("FI C1 SQL: invalid signed byte reservation")}
        total+=n
    }
    if total==0{return 0,errors.New("FI C1 SQL: empty signed byte reservation")}
    return total,nil
}
func(b *c1SQLByteBudget)acquire(ctx,owner context.Context,n int64)error{
    if b==nil||b.limit<=0||n<=0||ctx==nil||owner==nil{return errors.New("FI C1 SQL: invalid byte budget")}
    waited:=false
    for{
        if err:=ctx.Err();err!=nil{return err}
        if err:=owner.Err();err!=nil{return err}
        b.mu.Lock()
        if b.used==0||n<=b.limit-b.used{
            b.used+=n
            if b.used>b.peak{b.peak=b.used}
            b.mu.Unlock()
            return nil
        }
        if !waited{b.waits++;waited=true}
        changed:=b.changed
        b.mu.Unlock()
        select{
        case <-ctx.Done():return ctx.Err()
        case <-owner.Done():return owner.Err()
        case <-changed:
        }
    }
}
func(b *c1SQLByteBudget)release(n int64){
    b.mu.Lock()
    defer b.mu.Unlock()
    if n<=0||n>b.used{panic("FI C1 SQL: invalid byte reservation release")}
    b.used-=n
    close(b.changed)
    b.changed=make(chan struct{})
}
func(b *c1SQLByteBudget)snapshot()(used,peak,waits int64){
    b.mu.Lock()
    defer b.mu.Unlock()
    return b.used,b.peak,b.waits
}

const c1SQLDefaultHoldingBytes int64 = 1<<30
const c1SQLDefaultHoldingJobs = 64

// Independent process-wide ready-work capacity. No worker-count multiplier.
// Signed bytes are a reservation metric, not a bound on complete process RSS.
func c1SQLHoldingCapacity(raw string)(int64,error){
    if raw==""{return c1SQLDefaultHoldingBytes,nil}
    v:=strings.ToLower(strings.TrimSpace(raw))
    var unit int64
    switch{
    case strings.HasSuffix(v,"g"):unit=1<<30
    case strings.HasSuffix(v,"m"):unit=1<<20
    default:return 0,errors.New("FI C1 SQL holding capacity requires m or g suffix")
    }
    n,err:=strconv.ParseInt(v[:len(v)-1],10,64)
    if err!=nil||n<1||n>(16<<30)/unit{return 0,fmt.Errorf("FI C1 SQL holding capacity %q outside 1m..16g",raw)}
    return n*unit,nil
}
func c1SQLHoldingSlots(raw string)(int,error){
    if raw==""{return c1SQLDefaultHoldingJobs,nil}
    n,err:=strconv.Atoi(raw)
    if err!=nil||n<1||n>4096{return 0,fmt.Errorf("FI C1 SQL holding jobs %q outside 1..4096",raw)}
    return n,nil
}
