// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture

import(
 "errors"
 "testing"
 "time"
)

func TestPublicationWindowIndependentThresholds(t *testing.T){
 now:=time.Now()
 base:=Cursor{Sequence:10,Records:1000,Bytes:10000}
 pending:=Cursor{Sequence:11,Records:1032,Bytes:12000}
 for _,tc:=range []struct{name string;count,size uint64;age time.Duration}{
  {"count",32,1<<20,time.Hour},{"bytes",250000,2000,time.Hour},{"age",250000,1<<20,time.Minute},
 }{
  t.Run(tc.name,func(t *testing.T){
   var w PublicationWindow
   due,err:=w.Due(now,base,pending,tc.count,tc.size,tc.age)
   if err!=nil||due!=(tc.name!="age"){t.Fatalf("first threshold %v %v",due,err)}
   if tc.name=="age"{
    if due,err:=w.Due(now.Add(time.Minute-time.Nanosecond),base,pending,tc.count,tc.size,tc.age);err!=nil||due{t.Fatal("early age closure",err)}
    if due,err:=w.Due(now.Add(time.Minute),base,pending,tc.count,tc.size,tc.age);err!=nil||!due{t.Fatal("age did not close",err)}
   }
   if due,err:=w.Due(now.Add(time.Hour),pending,pending,tc.count,tc.size,tc.age);err!=nil||due{t.Fatal("empty queue published",err)}
   if !w.first.IsZero(){t.Fatal("empty queue retained old age")}
  })
 }
}

func TestPublicationWindowRejectsRegressedOrConflictingCursor(t *testing.T){
 now:=time.Now()
 var w PublicationWindow
 before:=Cursor{Sequence:2,Records:5,Bytes:200}
 for _,after:=range []Cursor{{Sequence:1,Records:5,Bytes:200},{Sequence:2,Records:6,Bytes:201},{Sequence:3,Records:5,Bytes:201}}{
  if _,err:=w.Due(now,before,after,250000,128<<20,time.Minute);!errors.Is(err,ErrCorrupt){t.Fatalf("bad cursor accepted: %+v %v",after,err)}
 }
}
