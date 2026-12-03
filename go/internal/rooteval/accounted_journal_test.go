// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import (
 "errors"
 "os"
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestAccountedJournalReservesTaskAndCheckpointBeforeAllocation(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"run")
 denied:=errors.New("capacity denied")
 deny:=true
 var charged uint64
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  if deny{return nil,denied}
  return func(growth uint64)error{if growth>n{t.Fatal("growth exceeded reservation")};charged+=growth;return nil},nil
 },Poison:func()error{t.Fatal("ordinary denial poisoned");return nil}}
 if _,err:=OpenAccounted(dir,"root","run","start",a);!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(dir);!errors.Is(err,os.ErrNotExist){t.Fatal("denied initialization created state")}
 deny=false
 j,err:=OpenAccounted(dir,"root","run","start",a);if err!=nil{t.Fatal(err)}
 defer j.Close()
 initial:=j.Status()
 initialCharge:=charged
 deny=true
 if err:=j.AppendChild("child");!errors.Is(err,denied){t.Fatal(err)}
 if j.pendingTail!=initial.Tail||charged!=initialCharge{t.Fatal("denied task changed state")}
 if err:=j.Commit(initial.Tail,Counters{Entries:1},nil);!errors.Is(err,denied){t.Fatal(err)}
 if j.Status()!=initial{t.Fatal("denied checkpoint advanced")}
 deny=false
 if err:=j.AppendChild("child");err!=nil{t.Fatal(err)}
 if err:=j.Commit(initial.Tail,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
 if j.Status().Head!=initial.Tail||j.Status().Tail<=initial.Tail||charged<=initialCharge{t.Fatal("accounted checkpoint not committed")}
}
