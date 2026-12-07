// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package capturecapacity
import("errors";"testing")
func TestGroupLeaseOneAdmissionAndExactSettlement(t *testing.T){
 calls,settled:=0,0
 a:=Authority{Reserve:func(n uint64)(func(uint64)error,error){calls++;if n!=100{t.Fatal(n)};return func(n uint64)error{settled++;if n!=60{t.Fatal(n)};return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 g,err:=a.BeginGroup(100);if err!=nil{t.Fatal(err)}
 sub:=g.Authority()
 f,err:=sub.Begin(70);if err!=nil{t.Fatal(err)}
 if err:=f(40);err!=nil{t.Fatal(err)}
 f,err=sub.Begin(60);if err!=nil{t.Fatal(err)}
 if err:=f(20);err!=nil{t.Fatal(err)}
 if err:=g.Close();err!=nil||calls!=1||settled!=1{t.Fatal(calls,settled,err)}
}
func TestGroupLeaseDenialAndUncertainSettlement(t *testing.T){
 deny:=errors.New("capacity")
 a:=Authority{Reserve:func(uint64)(func(uint64)error,error){return nil,deny},Poison:func()error{t.Fatal("denial poisoned");return nil}}
 if _,err:=a.BeginGroup(10);!errors.Is(err,deny){t.Fatal(err)}
 settled,poison:=false,false
 a=Authority{Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{settled=true;return nil},nil},Poison:func()error{poison=true;return ErrAuthority}}
 g,err:=a.BeginGroup(10);if err!=nil{t.Fatal(err)}
 if _,err:=g.Authority().Begin(5);err!=nil{t.Fatal(err)}
 if err:=g.Close();!errors.Is(err,ErrAuthority)||!poison||settled{t.Fatal("uncertain mutation refunded",err)}
}
