// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package transportreceiver

import("errors";"testing")
func TestRollingDiskGuardSharedReservations(t *testing.T){
    free:=uint64(100<<20)
    var fail error
    g:=newRollingDiskGuard(10<<20,func()(uint64,error){return free,fail})
    a,err:=g.reserve(30<<20)
    if err!=nil{t.Fatal(err)}
    defer a()
    if release,err:=g.reserve(30<<20);err==nil{release();t.Fatal("concurrent reservation exceeded floor")}
    a()
    b,err:=g.reserve(30<<20)
    if err!=nil{t.Fatal(err)}
    b();b()
    free=10<<20
    if release,err:=g.reserve(1);err==nil{release();t.Fatal("floor bypassed")}
    fail=errors.New("unavailable")
    if release,err:=g.reserve(1);err==nil{release();t.Fatal("measurement failure bypassed")}
    if s:=g.snapshot();s.reserved!=0||s.holds!=2||s.unavailable!=1{t.Fatalf("stats: %+v",s)}
}
