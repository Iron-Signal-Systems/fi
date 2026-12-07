// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import (
 "encoding/json"
 "crypto/sha256"
 "encoding/hex"
 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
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
 physical:=root;physical.FileReferenceNumber="1"
 s:=BoundedSourceSeed{Source:a,MonitoredRoots:[]BoundedMonitoredRoot{{Path:"volume-root",ScopeID:a.ScopeID,Identity:physical}},WorkingRoot:root,WorkingRootSHA256:strings.Repeat("a",64),InstalledBoundarySHA256:strings.Repeat("b",64)}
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
  "missing monitored roots":func(x *BoundedSourceSeed){x.MonitoredRoots=nil},
  "changed physical identity":func(x *BoundedSourceSeed){x.MonitoredRoots=append([]BoundedMonitoredRoot(nil),x.MonitoredRoots...);x.MonitoredRoots[0].Identity.FileReferenceNumber="99"},
  "duplicate monitored root":func(x *BoundedSourceSeed){x.MonitoredRoots=append(x.MonitoredRoots,x.MonitoredRoots[0])},
 }{
  t.Run(name,func(t *testing.T){bad:=s;mutate(&bad);if err:=ValidateBoundedSourceSeed(bad);err==nil{t.Fatal("tampered seed admitted")}})
 }
}


func TestBoundedSourceSingleRootCannotChangeOnAppendOrRecovery(t *testing.T){
 seed:=boundedSeedFixture(t,false)
 dir:=filepath.Join(t.TempDir(),seed.Source.ScopeID)
 if err:=InitializeBoundedSource(dir,seed,DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 s,err:=OpenBoundedAccounted(dir,seed,DefaultMaxPendingBytes,a)
 if err!=nil{t.Fatal(err)}
 batch:=exampleBatch(seed.Source,100,200)
 raw,err:=json.Marshal(batch);if err!=nil{t.Fatal(err)}
 digest:=func(b []byte)string{h:=sha256.Sum256(b);return hex.EncodeToString(h[:])}
 receipt:=records.USNCustodyExclusionReceipt{Version:records.USNCustodyExclusionVersion,ObservedAt:batch.ObservedAt,CaptureScopeID:batch.ScopeID,JournalID:batch.JournalID,VolumeIdentity:batch.VolumeIdentity,StartUSN:batch.StartUSN,NextUSN:batch.NextUSN,
  OriginalReadSHA256:digest(raw),RetainedBatchSHA256:digest(raw),ExcludedRecordsSHA256:digest(nil),OriginalRecordCount:len(batch.Records),RetainedRecordCount:len(batch.Records),Policy:records.USNCustodyExclusionNone}
 var wrong map[string]any
 if err:=json.Unmarshal(seed.InitialState,&wrong);err!=nil{t.Fatal(err)}
 root:=seed.WorkingRoot;root.FileReferenceNumber="9";wrong["Root"]=root
 changed,err:=json.Marshal(wrong);if err!=nil{t.Fatal(err)}
 if err:=s.AppendNativeAttested(batch,receipt,changed,digest(seed.InitialState));err==nil{t.Fatal("single-root identity drift admitted")}
 if s.CaptureCursor()!=seed.Source{t.Fatal("denied root drift advanced cursor")}
 if _,_,_,err:=s.TakeBoundedStartupSnapshot(seed);err==nil{t.Fatal("startup handoff survived capture attempt")}
 if err:=s.AppendNativeAttested(batch,receipt,seed.InitialState,digest(seed.InitialState));err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,segmentName(100))
 raw,err=os.ReadFile(path);if err!=nil{t.Fatal(err)}
 var envelope Envelope
 if err:=json.Unmarshal(raw,&envelope);err!=nil{t.Fatal(err)}
 envelope.CustodyState=changed
 envelope.CustodyStateSHA256=digest(changed)
 raw,err=json.Marshal(envelope);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
 if err:=atomicWrite(filepath.Join(dir,captureName),mustJSON(seed.Source));err!=nil{t.Fatal(err)}
 if _,err:=OpenBoundedAccounted(dir,seed,DefaultMaxPendingBytes,a);err==nil{t.Fatal("tampered root recovered")}
 cursor,err:=readCursor(filepath.Join(dir,captureName))
 if err!=nil||cursor!=seed.Source{t.Fatal("bad historical root repaired cursor before validation")}
}

func TestBoundedSeedRetainedInventoryCommitment(t *testing.T){
 old:=boundedSeedFixture(t,true)
 raw,err:=json.Marshal(old);if err!=nil{t.Fatal(err)}
 if strings.Contains(string(raw),"retained_inventory_sha256"){t.Fatal("empty inventory changed historical encoding")}
 seed:=old
 seed.WitnessSHA256=""
 seed.RetainedInventorySHA256=strings.Repeat("d",64)
 seed,err=SealBoundedSourceSeed(seed);if err!=nil{t.Fatal(err)}
 if seed.WitnessSHA256==old.WitnessSHA256{t.Fatal("retained inventory not bound")}
 dir:=filepath.Join(t.TempDir(),seed.Source.ScopeID)
 if err:=InitializeBoundedSource(dir,seed,DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 got,err:=ReadBoundedSourceSeed(dir)
 if err!=nil||got.RetainedInventorySHA256!=seed.RetainedInventorySHA256{t.Fatalf("readback: %+v %v",got,err)}
 for _,value:=range []string{"",strings.Repeat("e",64),"not-a-hash"}{
  changed:=seed;changed.RetainedInventorySHA256=value
  if err:=ValidateBoundedSourceSeed(changed);err==nil{t.Fatal("changed retained commitment admitted")}
 }
}

func TestExpandedNativeSeedInventoryCannotDrift(t *testing.T){
 for _,dual:=range []bool{false,true}{
  seed:=boundedSeedFixture(t,dual)
  seed.WitnessSHA256=""
  root:=seed.WorkingRoot
  root.FileReferenceNumber="7"
  configured:=[]records.USNAdditionalExclusionRoot{{Role:records.USNRootInstall,Identity:root}}
  var snap map[string]json.RawMessage
  if err:=json.Unmarshal(seed.InitialState,&snap);err!=nil{t.Fatal(err)}
  raw,err:=json.Marshal(configured);if err!=nil{t.Fatal(err)}
  snap["ConfiguredRoots"]=raw
  seed.InitialState,err=json.Marshal(snap);if err!=nil{t.Fatal(err)}
  seed.ConfiguredRootInventorySHA256,err=ConfiguredRootInventoryDigest(seed.WorkingRoot,seed.PoolRoot,configured);if err!=nil{t.Fatal(err)}
  seed,err=SealBoundedSourceSeed(seed);if err!=nil{t.Fatal(err)}
  original,err:=readBoundedRootInventory(seed.InitialState);if err!=nil{t.Fatal(err)}
  r:=records.USNCustodyExclusionReceipt{Version:records.USNCustodyExclusionVersion,Policy:records.USNCustodyExclusionNone,VolumeIdentity:seed.Source.VolumeIdentity}
  if err:=verifyNativeRootTransition(original,seed.InitialState,r,seed.WitnessSHA256);err!=nil{t.Fatal(err)}
  for _,mutate:=range []func(){
   func(){delete(snap,"ConfiguredRoots")},
   func(){configured[0].Identity.SequenceNumber="2";snap["ConfiguredRoots"],_=json.Marshal(configured)},
   func(){configured[0].Role=records.USNRootRetained;snap["ConfiguredRoots"],_=json.Marshal(configured)},
  }{
   mutate()
   changed,err:=json.Marshal(snap);if err!=nil{t.Fatal(err)}
   if err:=verifyNativeRootTransition(original,changed,r,seed.WitnessSHA256);err==nil{t.Fatal("changed original configured inventory admitted")}
   bad:=seed;bad.WitnessSHA256="";bad.InitialState=changed
   if _,err:=SealBoundedSourceSeed(bad);err==nil{t.Fatal("changed configured inventory resealed with original digest")}
  }
 }
}


func TestBoundedStartupSnapshotIsExactAndSingleUse(t *testing.T){
 seed:=boundedSeedFixture(t,false)
 dir:=filepath.Join(t.TempDir(),seed.Source.ScopeID)
 if err:=InitializeBoundedSource(dir,seed,DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 a:=capturecapacity.Authority{Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 s,err:=OpenBoundedAccounted(dir,seed,DefaultMaxPendingBytes,a)
 if err!=nil{t.Fatal(err)}
 bad:=seed;bad.WitnessSHA256=strings.Repeat("f",64)
 if _,_,_,err:=s.TakeBoundedStartupSnapshot(bad);err==nil{t.Fatal("foreign seed accepted")}
 state,witness,cursor,err:=s.TakeBoundedStartupSnapshot(seed)
 if err!=nil||string(state)!=string(seed.InitialState)||witness!=seed.WitnessSHA256||cursor!=seed.Source{t.Fatal("startup ancestry differs",err)}
 if _,_,_,err:=s.TakeBoundedStartupSnapshot(seed);err==nil{t.Fatal("second startup consumer accepted")}
 // Ownership of the handed-off bytes is transferred, not shared with
 // the store's durable anchor or the independent revalidation path.
 state[0]='!'
 fresh,_,err:=s.RecoverBoundedSource(seed)
 if err!=nil||string(fresh)!=string(seed.InitialState){t.Fatal("independent recovery changed",err)}
 ordinary,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 if _,_,_,err:=ordinary.TakeBoundedStartupSnapshot(seed);err==nil{t.Fatal("unaccounted startup handoff admitted")}
}
