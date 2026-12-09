// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package telemetrybackend

import(
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestAccountedWindowsPublisherSlotLifecycle(t *testing.T){
 fixture,_,intent:=windowsPublisherFixture()
 dir:=t.TempDir()
 denied:=errors.New("capacity denied")
 deny:=true
 var retained uint64
 reserves,poisons,pins:=0,0,0
 a:=capturecapacity.Authority{
  Reserve:func(n uint64)(func(uint64)error,error){
   reserves++
   if n!=WindowsPublisherSlotBytes{t.Fatal("unbounded slot reservation",n)}
   if deny{return nil,denied}
   return func(growth uint64)error{
    if growth>n{t.Fatal("growth exceeds reservation")}
    retained+=growth
    return nil
   },nil
  },
  Poison:func()error{poisons++;return nil},
 }
 s,err:=NewAccountedWindowsPublisherStore(fixture.state.Host,fixture.state.Service,a,func(fn func(string)error)error{pins++;return fn(dir)})
 if err!=nil{t.Fatal(err)}
 first,err:=s.Load()
 if err!=nil||first.Committed!=(WindowsPublisherCheckpoint{}){t.Fatal("initial state differs",err)}
 if err:=s.Persist(fixture.state);!errors.Is(err,denied){t.Fatal("denial lost",err)}
 entries,err:=os.ReadDir(dir)
 if err!=nil||len(entries)!=0||poisons!=0||retained!=0{t.Fatal("denied write mutated",err)}
 deny=false
 if err:=s.Persist(fixture.state);err!=nil{t.Fatal(err)}
 if retained!=WindowsPublisherSlotBytes{t.Fatal("initial retained charge",retained)}
 got,err:=s.Load()
 if err!=nil||!reflect.DeepEqual(got,fixture.state){t.Fatal("native readback differs",err)}
 calls:=reserves
 if err:=s.Persist(fixture.state);err!=nil||reserves!=calls{t.Fatal("no-op rewrote state",err)}
 fixture.state.Pending=intent
 if err:=s.Persist(fixture.state);err!=nil{t.Fatal(err)}
 fixture.state.Committed=intent.After
 if err:=s.Persist(fixture.state);err!=nil{t.Fatal(err)}
 fixture.state.Pending=nil
 if err:=s.Persist(fixture.state);err!=nil{t.Fatal(err)}
 got,err=s.Load()
 if err!=nil||!reflect.DeepEqual(got,fixture.state)||retained!=WindowsPublisherSlotBytes||poisons!=0||pins<1{t.Fatal("replacement inflated charge or lost checkpoint",err,retained)}
 path,stage,err:=s.paths(dir);if err!=nil{t.Fatal(err)}
 info,err:=os.Stat(path);if err!=nil||info.Size()!=WindowsPublisherSlotBytes{t.Fatal("wrong fixed state size",err)}
 if err:=os.WriteFile(stage,[]byte("interrupted"),0600);err!=nil{t.Fatal(err)}
 if _,err:=s.Load();!errors.Is(err,ErrPublisherStagePending)||poisons!=0{t.Fatal("interrupted stage silently ignored or read-only lookup poisoned storage",err)}
 if err:=s.Persist(fixture.state);!errors.Is(err,ErrPublisherStagePending)||poisons!=0{t.Fatal("existing stage not fenced",err)}
 if _,err:=os.Stat(stage);err!=nil{t.Fatal("unverified stage removed",err)}
}
func TestNativePublisherSlotRejectsHardLink(t *testing.T){
 dir:=t.TempDir()
 s,_,_:=windowsPublisherFixture()
 raw,err:=encodePublisherSlot(s.state);if err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,"state")
 if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
 if _,err:=readPublisherSlotNative(path);err!=nil{t.Fatal("valid native file denied",err)}
 if err:=os.Link(path,filepath.Join(dir,"alias"));err!=nil{t.Skip("test volume does not support hard links",err)}
 if _,err:=readPublisherSlotNative(path);err==nil{t.Fatal("hard link accepted")}
}
