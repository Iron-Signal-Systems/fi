// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import(
 "os"
 "context"
 "errors"
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestBoundedFreshSeedPayloadsMatchOriginalSourceAndPrivateCheckpoint(t *testing.T){
 for _,governed:=range []bool{false,true}{
  s:=boundedSeedFixture(t,true)
  if governed{
   root:=s.MonitoredRoots[0].Identity
   root.FileReferenceNumber="10"
   s.MonitoredRoots=append(s.MonitoredRoots,BoundedMonitoredRoot{Path:"governed-root",ScopeID:"governed-scope",Identity:root})
   s.WitnessSHA256=""
   var err error
   s,err=SealBoundedSourceSeed(s)
   if err!=nil{t.Fatal(err)}
  }
  p,err:=BuildBoundedFreshSeedPayloads(s)
  if err!=nil{t.Fatal(err)}
  if len(p.Source)!=5||p.Source[4].Name!=boundedSourceSeedName||(len(p.Governed)>0)!=governed{t.Fatal("wrong fresh file membership")}
  source:=filepath.Join(t.TempDir(),s.Source.ScopeID)
  state:=""
  write:=func(dir string,files []BoundedFreshSeedFile){
   if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
   for _,f:=range files{
    if err:=os.WriteFile(filepath.Join(dir,f.Name),f.Bytes,0600);err!=nil{t.Fatal(err)}
   }
  }
  write(source,p.Source)
  if governed{state=filepath.Join(t.TempDir(),s.Source.ScopeID);write(state,p.Governed)}
  if err:=VerifyBoundedFreshSeedPayloads(source,state,s);err!=nil{t.Fatal(err)}
  a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){t.Fatal("fresh readback reserved capacity");return nil,nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
  store,err:=OpenBoundedAccounted(source,s,DefaultMaxPendingBytes,a)
  if err!=nil||store.CaptureCursor()!=s.Source||store.ProcessingCursor()!=s.Source{t.Fatal("source runtime readback",err)}
  if governed{
   if err:=VerifyBoundedObservationSeed(state,s);err!=nil{t.Fatal(err)}
   l,err:=OpenAccountedIndependentObservationCheckpoint(state,source,s.Source,a,false)
   if err!=nil||l.Cursor()!=s.Source{t.Fatal("private checkpoint readback",err)}
   if err:=VerifyBoundedObservationRecovery(context.Background(),state,source,s,nil);err!=nil{t.Fatal("read-only checkpoint recovery",err)}
   before,err:=os.ReadFile(filepath.Join(state,observationCursorName));if err!=nil{t.Fatal(err)}
   intent:=l.intentPath(l.Cursor().NextUSN)
   if err:=os.WriteFile(intent,[]byte("{}"),0600);err!=nil{t.Fatal(err)}
   if err:=VerifyBoundedObservationRecovery(context.Background(),state,source,s,nil);!errors.Is(err,ErrAmbiguousObservation){t.Fatal("intent-only recovery admitted",err)}
   if err:=os.Remove(intent);err!=nil{t.Fatal(err)}
   after,err:=os.ReadFile(filepath.Join(state,observationCursorName));if err!=nil||string(before)!=string(after){t.Fatal("authority changed private cursor",err)}
   if err:=os.Remove(filepath.Join(state,observationCursorName));err!=nil{t.Fatal(err)}
   if err:=VerifyBoundedObservationRecovery(context.Background(),state,source,s,nil);err==nil{t.Fatal("missing private cursor admitted")}
   if err:=os.WriteFile(filepath.Join(state,observationCursorName),before,0600);err!=nil{t.Fatal(err)}
   if err:=os.Remove(filepath.Join(state,boundedObservationSeedName));err!=nil{t.Fatal(err)}
   if err:=VerifyBoundedObservationSeed(state,s);err==nil{t.Fatal("missing private original marker accepted")}
   if err:=VerifyBoundedFreshSeedPayloads(source,state,s);err==nil{t.Fatal("partial installation accepted")}
  }else if err:=VerifyBoundedFreshSeedPayloads(source,source,s);err==nil{t.Fatal("imaginary governed lane accepted")}
 }
}
