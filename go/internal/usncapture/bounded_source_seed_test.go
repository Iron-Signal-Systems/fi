// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import (
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func boundedSeedFixture(t *testing.T,dual bool)BoundedSourceSeed{
 t.Helper()
 a:=exampleAnchor()
 scope,err:=VolumeCaptureScopeID(a.VolumeIdentity);if err!=nil{t.Fatal(err)}
 a.ScopeID=scope
 root:=records.NTFSObjectIdentity{MethodVersion:"ntfs-file-id/1",FileReferenceNumber:"5",SequenceNumber:"1"}
 s:=BoundedSourceSeed{Source:a,WorkingRoot:root,WorkingRootSHA256:strings.Repeat("a",64),InstalledBoundarySHA256:strings.Repeat("b",64)}
 snapshot:=struct{
  Volume records.VolumeIdentity
  Root records.NTFSObjectIdentity
  AdditionalRoots []records.NTFSObjectIdentity `json:",omitempty"`
 }{Volume:a.VolumeIdentity,Root:root}
 if dual{
  pool:=root;pool.FileReferenceNumber="6"
  s.PoolRoot=&pool
  s.PoolRootSHA256=strings.Repeat("c",64)
  snapshot.AdditionalRoots=[]records.NTFSObjectIdentity{pool}
 }
 s.InitialState,err=json.Marshal(snapshot);if err!=nil{t.Fatal(err)}
 s,err=SealBoundedSourceSeed(s);if err!=nil{t.Fatal(err)}
 return s
}

func TestBoundedOriginalSourceSeedFreshOnly(t *testing.T){
 for _,dual:=range []bool{false,true}{
  s:=boundedSeedFixture(t,dual)
  dir:=filepath.Join(t.TempDir(),s.Source.ScopeID)
  if err:=InitializeBoundedSource(dir,s,DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
  got,err:=ReadBoundedSourceSeed(dir)
  if err!=nil||got.WitnessSHA256!=s.WitnessSHA256{t.Fatalf("seed readback %+v %v",got,err)}
  if err:=InitializeBoundedSource(dir,s,DefaultMaxPendingBytes);err==nil{t.Fatal("existing queue reinitialized")}
  store,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
  if store.CaptureCursor()!=s.Source{t.Fatal("original cursor changed")}
  if err:=os.Remove(filepath.Join(dir,boundedSourceSeedName));err!=nil{t.Fatal(err)}
  if err:=InitializeBoundedSource(dir,s,DefaultMaxPendingBytes);err==nil{t.Fatal("partial queue reinitialized")}
 }
}
func TestBoundedSeedRejectsUnboundRootAndTamperedWitness(t *testing.T){
 s:=boundedSeedFixture(t,true)
 for name,mutate:=range map[string]func(*BoundedSourceSeed){
  "missing pool":func(x *BoundedSourceSeed){x.PoolRoot=nil;x.PoolRootSHA256=""},
  "wrong pool":func(x *BoundedSourceSeed){p:=*x.PoolRoot;p.FileReferenceNumber="9";x.PoolRoot=&p},
  "alias witness":func(x *BoundedSourceSeed){x.PoolRootSHA256=x.WorkingRootSHA256},
  "changed cursor":func(x *BoundedSourceSeed){x.Source.NextUSN="999"},
  "changed boundary":func(x *BoundedSourceSeed){x.InstalledBoundarySHA256=strings.Repeat("f",64)},
 }{
  t.Run(name,func(t *testing.T){bad:=s;mutate(&bad);if err:=ValidateBoundedSourceSeed(bad);err==nil{t.Fatal("tampered seed admitted")}})
 }
}
