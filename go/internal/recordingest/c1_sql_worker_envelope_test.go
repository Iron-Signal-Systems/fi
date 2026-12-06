//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import ("testing";"time")

func TestC1PersistentWorkerAndDependencyEnvelopes(t *testing.T){
    for _,n:=range []int{1,4,8,16,32}{
        executor:=&privateC1FiveSQL{maxWorkers:n,readyByteBudget:newC1SQLByteBudget(int64(n)*(32<<20))}
        generation:=&privateC1FiveSQL{maxWorkers:n,sharedExecutor:executor}
        want:=n
        if want<4{want=4}
        if got:=generation.familyHandoffLimit(privateP6USN);got!=want{t.Fatalf("workers=%d USN bound=%d want=%d",n,got,want)}
        gate:=n
        if gate>8{gate=8}
        if got:=privateC1SourceGateQueueLimit(n);got!=gate{t.Fatalf("workers=%d source gate=%d want=%d",n,got,gate)}
        if executor.workerIdleRetire()!=6*time.Minute||generation.workerIdleRetire()!=30*time.Second{
            t.Fatal("persistent/standalone lifetime policy changed")
        }
        if (&privateC1FiveSQL{maxWorkers:n}).familyHandoffLimit(privateP6USN)!=64{
            t.Fatal("standalone reference profile changed")
        }
    }
}
