// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import(
  "strings"
  "encoding/json"
  "path/filepath"
  "os"
  "crypto/sha256"
  "encoding/hex"

  "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
  "testing"

  "github.com/Iron-Signal-Systems/fi/go/internal/records"
  "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func deferredTest(t *testing.T)*DeferredCapture{
 t.Helper()
 volume:=fixtureVolume()
 scope,err:=usncapture.VolumeCaptureScopeID(volume)
 if err!=nil{t.Fatal(err)}
 d,err:=NewDeferredCapture(scope,"7","100",strings.Repeat("a",64),
  Snapshot{Volume:volume,Root:fixtureIdentity("5"),
   Directories:[]DirectoryEdge{{fixtureIdentity("10"),fixtureIdentity("5")}}})
 if err!=nil{t.Fatal(err)}
 return d
}
func deferredRead(d *DeferredCapture,next string,events ...records.USNChangeObservation)records.USNReadBatch{
 return records.USNReadBatch{
  ObservedAt:"2026-11-29T19:30:00.000000000Z",
  CollectionMethod:"WindowsNTFSUSNJournalV0",
  ScopeID:d.sourceScope,VolumeIdentity:d.volume,JournalID:d.journalID,
  StartUSN:d.volatileUSN,NextUSN:next,Records:events,
 }
}
func TestFICustodyOnlyJournalReadsNeverWriteCursor(t *testing.T){
 d:=deferredTest(t)
 for _,v:=range []struct{end,event string}{
  {"200","101"},{"300","201"},{"400","301"},
 }{
  result,err:=d.Step(deferredRead(d,v.end,
   fixtureChange("20","10",v.event,"2","32")))
  if err!=nil{t.Fatal(err)}
  if result!=nil{t.Fatal("FI-only capture created persistent work and would loop forever")}
  if d.DurableUSN()!="100"||d.VolatileUSN()!=v.end{
   t.Fatalf("FI-only read changed persisted checkpoint: %s %s",
     d.DurableUSN(),d.VolatileUSN())
  }
 }
 // A normal server change causes exactly one retained interval; the
 // previously skipped FI-only reads are counted and committed with it.
 out,err:=d.Step(deferredRead(d,"500",fixtureChange("40","1","401","256","32")))
 if err!=nil{t.Fatal(err)}
 if out==nil||out.Receipt.OriginalRecordCount!=4||
    out.Receipt.ExcludedRecordCount!=3||out.Receipt.RetainedRecordCount!=1||
    out.Receipt.StartUSN!="100"||out.Receipt.NextUSN!="500"||
    len(out.Retained.Records)!=1{
  t.Fatalf("broken deferred exclusion accounting: %+v",out)
 }
 if d.DurableUSN()!="100"{t.Fatal("prepared-only data advanced durable cursor")}
 if _,err:=d.Step(deferredRead(d,"600",fixtureChange("40","1","501","2","32")));err==nil{
  t.Fatal("read past uncommitted source publication was allowed")
 }
 if err:=d.AckPersisted(out.Receipt);err!=nil{t.Fatal(err)}
 if d.DurableUSN()!="500"||d.VolatileUSN()!="500"{
  t.Fatal("commit did not update durable journal after proof")
 }
 // The next FI-only echo of that durable write remains volatile.
 if p,err:=d.Step(deferredRead(d,"600",fixtureChange("21","10","501","2","32")));err!=nil||p!=nil{
  t.Fatalf("FI-generated commit echo caused a new write: %+v %v",p,err)
 }
 if d.DurableUSN()!="500"{t.Fatal("FI echo advanced durable cursor")}
}
func TestDeferredCustodyRestartReplaysFromLastDurableCursor(t *testing.T){
 d:=deferredTest(t)
 _,err:=d.Step(deferredRead(d,"200",fixtureChange("20","10","101","2","32")))
 if err!=nil{t.Fatal(err)}
 // A crash does not persist volatile USN=200. The next boot reopens the
 // prior original durable cursor=100; Windows must replay journal bytes.
 recovered:=deferredTest(t)
 if recovered.VolatileUSN()!="100"{
  t.Fatal("volatile-only excluded records persisted across crash")
 }
 out,err:=recovered.Step(deferredRead(recovered,"300",
  fixtureChange("20","10","101","2","32"),
  fixtureChange("40","1","201","256","32")))
 if err!=nil||out==nil||out.Receipt.ExcludedRecordCount!=1{
  t.Fatalf("crash replay lost excluded/retained separation: %+v %v",out,err)
 }
}
func TestDeferredCustodyRejectsUnorderedAndMisboundUSN(t *testing.T){
 d:=deferredTest(t)
 wrong:=deferredRead(d,"200",fixtureChange("20","10","101","2","32"))
 wrong.JournalID="8"
 if _,err:=d.Step(wrong);err==nil{t.Fatal("unproven journal continuity accepted")}
 wrong=deferredRead(d,"200",fixtureChange("20","10","101","2","32"))
 wrong.StartUSN="101"
 if _,err:=d.Step(wrong);err==nil{t.Fatal("uncaptured USN gap accepted")}
 wrong=deferredRead(d,"200",fixtureChange("5","1","101","2","16"))
 if _,err:=d.Step(wrong);err==nil{t.Fatal("custody root identity mutation accepted")}
 if d.VolatileUSN()!="100"||d.DurableUSN()!="100"{
  t.Fatal("rejected batch changed source position")
 }
}


func TestBoundedDeferredCaptureRecoversActualDualRootChain(t *testing.T){
 volume:=fixtureVolume()
 scope,err:=usncapture.VolumeCaptureScopeID(volume);if err!=nil{t.Fatal(err)}
 working,pool:=fixtureIdentity("5"),fixtureIdentity("6")
 state:=Snapshot{Volume:volume,Root:working,AdditionalRoots:[]records.NTFSObjectIdentity{pool},
  Directories:[]DirectoryEdge{{fixtureIdentity("10"),working},{fixtureIdentity("11"),pool}}}
 raw,err:=json.Marshal(state);if err!=nil{t.Fatal(err)}
 cursor:=usncapture.Cursor{Version:usncapture.SchemaVersion,ScopeID:scope,JournalID:"7",VolumeIdentity:volume,NextUSN:"100"}
 seed,err:=usncapture.SealBoundedSourceSeed(usncapture.BoundedSourceSeed{Source:cursor,MonitoredRoots:[]usncapture.BoundedMonitoredRoot{{Path:"volume-root",ScopeID:scope,Identity:fixtureIdentity("1")}},WorkingRoot:working,WorkingRootSHA256:strings.Repeat("a",64),PoolRoot:&pool,PoolRootSHA256:strings.Repeat("b",64),InstalledBoundarySHA256:strings.Repeat("c",64),InitialState:raw})
 if err!=nil{t.Fatal(err)}
 dir:=filepath.Join(t.TempDir(),scope)
 if err:=usncapture.InitializeBoundedSource(dir,seed,usncapture.DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 store,err:=usncapture.OpenBoundedAccounted(dir,seed,usncapture.DefaultMaxPendingBytes,a);if err!=nil{t.Fatal(err)}
 if _,err:=RecoverDeferredCapture(store);err==nil{t.Fatal("legacy recovery adopted dual root")}
 d,err:=RecoverBoundedDeferredCapture(store,seed);if err!=nil{t.Fatal(err)}
 if out,err:=d.Step(deferredRead(d,"200",fixtureChange("20","10","101","2","32"),fixtureChange("21","11","102","2","32")));err!=nil||out!=nil{t.Fatalf("FI-only read: %+v %v",out,err)}
 if store.CaptureCursor()!=cursor||d.DurableUSN()!="100"{t.Fatal("FI-only work caused durable write")}
 out,err:=d.Step(deferredRead(d,"300",fixtureChange("40","1","201","256","32")));if err!=nil||out==nil{t.Fatalf("retained read: %+v %v",out,err)}
 if out.Receipt.Version!=records.USNCustodyExclusionMultiRootVersion||out.Receipt.ExcludedRecordCount!=2||out.Receipt.SenderPoolRootIdentity==nil||*out.Receipt.SenderPoolRootIdentity!=pool{t.Fatal("dual-root receipt lost source evidence")}
 after,err:=json.Marshal(out.Next);if err!=nil{t.Fatal(err)}
 before:=sha256.Sum256(raw)
 if err:=store.AppendNativeAttested(out.Retained,out.Receipt,after,hex.EncodeToString(before[:]));err!=nil{t.Fatal(err)}
 if err:=d.AckPersisted(out.Receipt);err!=nil{t.Fatal(err)}
 reopened,err:=usncapture.OpenBoundedAccounted(dir,seed,usncapture.DefaultMaxPendingBytes,a);if err!=nil{t.Fatal(err)}
 recovered,err:=RecoverBoundedDeferredCapture(reopened,seed)
 if err!=nil||recovered.DurableUSN()!="300"||recovered.VolatileUSN()!="300"{t.Fatalf("restart: %v",err)}
 if _,err:=recovered.Step(deferredRead(recovered,"400",fixtureChange("6","1","301","2048","16")));err==nil{t.Fatal("protected pool mutation accepted")}
 bad:=seed;bad.WitnessSHA256=strings.Repeat("f",64)
 if _,err:=RecoverBoundedDeferredCapture(reopened,bad);err==nil{t.Fatal("wrong original seed accepted")}
}

func TestExpandedDeferredCaptureRecoversExactDurableChain(t *testing.T){
 volume:=fixtureVolume()
 scope,err:=usncapture.VolumeCaptureScopeID(volume);if err!=nil{t.Fatal(err)}
 working,audit:=fixtureIdentity("5"),fixtureIdentity("7")
 state:=Snapshot{Volume:volume,Root:working,ConfiguredRoots:[]records.USNAdditionalExclusionRoot{{Role:records.USNRootConfiguredStorage,Identity:audit}}}
 raw,err:=json.Marshal(state);if err!=nil{t.Fatal(err)}
 cursor:=usncapture.Cursor{Version:usncapture.SchemaVersion,ScopeID:scope,JournalID:"7",VolumeIdentity:volume,NextUSN:"100"}
 digest,err:=usncapture.ConfiguredRootInventoryDigest(working,nil,state.ConfiguredRoots);if err!=nil{t.Fatal(err)}
 liveWitness:=strings.Repeat("d",64)
 seed,err:=usncapture.SealBoundedSourceSeed(usncapture.BoundedSourceSeed{Source:cursor,MonitoredRoots:[]usncapture.BoundedMonitoredRoot{{Path:"volume-root",ScopeID:scope,Identity:fixtureIdentity("1")}},WorkingRoot:working,WorkingRootSHA256:strings.Repeat("a",64),InstalledBoundarySHA256:strings.Repeat("c",64),ConfiguredRootInventorySHA256:digest,PrivilegedAuditWitnessSHA256:liveWitness,PrivilegedAuditWriterSID:"S-1-5-21-1-2-3-1001",InitialState:raw})
 if err!=nil{t.Fatal(err)}
 dir:=filepath.Join(t.TempDir(),scope)
 if err:=usncapture.InitializeBoundedSource(dir,seed,usncapture.DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 store,err:=usncapture.OpenBoundedAccounted(dir,seed,usncapture.DefaultMaxPendingBytes,a);if err!=nil{t.Fatal(err)}
 if _,err:=RecoverDeferredCapture(store);err==nil{t.Fatal("legacy recovery adopted configured roots")}
 if _,err:=RecoverBoundedDeferredCapture(store,seed);err==nil{t.Fatal("recovery without live audit proof")}
 if _,err:=RecoverBoundedDeferredCapture(store,seed,strings.Repeat("f",64));err==nil{t.Fatal("recovery with wrong live audit proof")}
 d,err:=RecoverBoundedDeferredCapture(store,seed,liveWitness);if err!=nil{t.Fatal(err)}
 out,err:=d.Step(deferredRead(d,"200",fixtureChange("20","7","101","2","32"),fixtureChange("21","5","102","2","32")))
 if err!=nil||out!=nil||store.CaptureCursor()!=cursor{t.Fatalf("FI-only activity wrote a cursor: %+v %v",out,err)}
 out,err=d.Step(deferredRead(d,"300",fixtureChange("40","1","201","256","32")))
 if err!=nil||out==nil{t.Fatalf("retained interval: %+v %v",out,err)}
 if out.Receipt.Policy!=records.USNCustodyExclusionExpanded||out.Receipt.OriginalRecordCount!=3||out.Receipt.RetainedRecordCount!=1||out.Receipt.ExcludedRecordCount!=2||out.Receipt.NativeWitnessSHA256!=seed.WitnessSHA256{t.Fatal("expanded receipt lost interval evidence")}
 if err:=d.PersistPrepared(out,store);err!=nil{t.Fatal(err)}
 if destination:=os.Getenv("FI_WINDOWS_EXPANDED_EXCLUSION_FIXTURE");destination!=""{
  encoded,err:=json.Marshal(out.Receipt);if err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(destination,encoded,0600);err!=nil{t.Fatal(err)}
 }
 reopened,err:=usncapture.OpenBoundedAccounted(dir,seed,usncapture.DefaultMaxPendingBytes,a);if err!=nil{t.Fatal(err)}
 recovered,err:=RecoverBoundedDeferredCapture(reopened,seed,liveWitness)
 if err!=nil||recovered.DurableUSN()!="300"||recovered.VolatileUSN()!="300"{t.Fatalf("expanded durable recovery: %v",err)}
 out,err=recovered.Step(deferredRead(recovered,"400",fixtureChange("20","7","301","2048","32")))
 if err!=nil||out==nil||out.Receipt.ExcludedRecordCount!=0{t.Fatalf("audit security change not retained: %+v %v",out,err)}
}
