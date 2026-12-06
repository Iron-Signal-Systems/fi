//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import ("context";"errors";"testing";"time")

func TestC1SQLByteBudgetBoundAndCancellation(t *testing.T){
    ctx:=context.Background()
    b:=newC1SQLByteBudget(100)
    if err:=b.acquire(ctx,ctx,60);err!=nil{t.Fatal(err)}
    if err:=b.acquire(ctx,ctx,40);err!=nil{t.Fatal(err)}
    blocked,cancel:=context.WithTimeout(ctx,10*time.Millisecond)
    defer cancel()
    if err:=b.acquire(blocked,ctx,1);!errors.Is(err,context.DeadlineExceeded){t.Fatalf("overbudget admitted: %v",err)}
    b.release(60)
    if err:=b.acquire(ctx,ctx,50);err!=nil{t.Fatal(err)}
    b.release(40)
    b.release(50)
    if used,peak,waits:=b.snapshot();used!=0||peak!=100||waits!=1{t.Fatalf("budget accounting %d %d %d",used,peak,waits)}
}
func TestC1SQLByteBudgetOversizeExclusive(t *testing.T){
    ctx:=context.Background()
    b:=newC1SQLByteBudget(100)
    if err:=b.acquire(ctx,ctx,120);err!=nil{t.Fatal(err)}
    blocked,cancel:=context.WithTimeout(ctx,10*time.Millisecond)
    defer cancel()
    if err:=b.acquire(ctx,blocked,1);!errors.Is(err,context.DeadlineExceeded){t.Fatalf("oversize was not exclusive: %v",err)}
    b.release(120)
    if err:=b.acquire(ctx,ctx,100);err!=nil{t.Fatal(err)}
    b.release(100)
    if used,peak,_:=b.snapshot();used!=0||peak!=120{t.Fatal("oversize reservation leaked")}
}
