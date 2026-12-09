//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "context"
    "testing"
    "time"
)
func TestASA1AcceptanceWakeDoesNotBlockPublisher(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
    w:=newASA1AcceptanceWake()
    out:=make(chan string)
    done:=make(chan struct{})
    go func(){defer close(done);w.run(ctx,out)}()
    // No A reader: the relay can block but publisher must not.
    for i:=0;i<1000;i++{if err:=w.notify("source-a");err!=nil{t.Fatal(err)}}
    if err:=w.notify("source-b");err!=nil{t.Fatal(err)}
    seen:=map[string]bool{}
    for len(seen)<2{
        select{case source:=<-out:seen[source]=true;case <-ctx.Done():t.Fatal("lost accepted source wakeup")}
    }
    cancel()
    select{case <-done:case <-time.After(time.Second):t.Fatal("wake relay did not join")}
}
func TestASA1AcceptanceRejectsIncompleteB(t *testing.T){
    if _,err:=asa1AcceptanceFromB(asa1BVerified{});err==nil{t.Fatal("empty B completion accepted")}
}
