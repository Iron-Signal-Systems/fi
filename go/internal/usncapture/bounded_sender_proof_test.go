// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestBoundedSenderProofAccountingAndIndependentNativeRoots(t *testing.T){
 seed:=boundedSeedFixture(t,true)
 dir:=filepath.Join(t.TempDir(),seed.Source.ScopeID)
 if err:=InitializeBoundedSource(dir,seed,DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 store,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
 path:=filepath.Join(t.TempDir(),BoundedSenderProofName)
 denied:=errors.New("capacity denied")
 deny:=true
 calls:=0
 var charged uint64
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  calls++
  if deny{return nil,denied}
  return func(growth uint64)error{if growth!=n{t.Fatal("incorrect new proof settlement")};charged+=growth;return nil},nil
 },Poison:func()error{t.Fatal("normal denial poisoned");return nil}}
 guid:=seed.Source.VolumeIdentity.VolumeGUID
 publish:=func()error{return PublishBoundedSenderProof(path,store,guid,seed.WorkingRootSHA256,seed.PoolRootSHA256,a)}
 if err:=publish();!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(path);!errors.Is(err,os.ErrNotExist){t.Fatal("proof written before reservation")}
 deny=false
 if err:=publish();err!=nil{t.Fatal(err)}
 if err:=publish();err!=nil||calls!=2{t.Fatalf("proof replay charged: %d %v",calls,err)}
 info,err:=os.Stat(path)
 if err!=nil||charged!=uint64(info.Size()){t.Fatal("incorrect proof charge")}
 // Sender is deliberately unable to read original queue files.
 if err:=os.RemoveAll(dir);err!=nil{t.Fatal(err)}
 if err:=VerifyBoundedSenderReady(path,guid,seed.WorkingRootSHA256,seed.PoolRootSHA256);err!=nil{t.Fatal(err)}
 for _,hash:=range []string{"",strings.Repeat("f",64)}{
  if err:=VerifyBoundedSenderReady(path,guid,seed.WorkingRootSHA256,hash);err==nil{t.Fatal("unproven pool admitted")}
 }
 if err:=VerifyBoundedSenderReady(path,guid,strings.Repeat("f",64),seed.PoolRootSHA256);err==nil{t.Fatal("foreign working root admitted")}
}
