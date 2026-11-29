// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import(
 "encoding/json"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func newTestCustodyQueue(t *testing.T,d *DeferredCapture,max uint64)(*usncapture.Store,string){
 t.Helper()
 dir:=filepath.Join(t.TempDir(),"queue")
 anchor:=usncapture.Cursor{
  Version:usncapture.SchemaVersion,ScopeID:d.sourceScope,
  JournalID:d.journalID,VolumeIdentity:d.volume,NextUSN:d.durableUSN,
 }
 if err:=usncapture.Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 initial,err:=json.Marshal(d.state)
 if err!=nil{t.Fatal(err)}
 if err:=usncapture.InitializeCustodyAnchor(dir,anchor,initial,strings.Repeat("a",64));err!=nil{
  t.Fatal(err)
 }
 store,err:=usncapture.Open(dir,max)
 if err!=nil{t.Fatal(err)}
 return store,dir
}

func TestDeferredCommitPersistsExactAttestedUSNAndSnapshot(t *testing.T){
 d:=deferredTest(t)
 queue,dir:=newTestCustodyQueue(t,d,usncapture.DefaultMaxPendingBytes)
 skipped,err:=d.Step(deferredRead(d,"200",fixtureChange("20","10","101","2","32")))
 if err!=nil||skipped!=nil{
  t.Fatalf("FI-only read created persistent work: %v %+v",err,skipped)
 }
 if err:=d.PersistPrepared(nil,queue);err==nil{
  t.Fatal("FI-only source must not create new custody writes")
 }
 p,err:=d.Step(deferredRead(d,"300",fixtureChange("40","1","201","2","32")))
 if err!=nil||p==nil{t.Fatalf("missing original retained USN: %v",err)}
 if err:=d.PersistPrepared(p,queue);err!=nil{t.Fatal(err)}
 if d.DurableUSN()!="300"||queue.CaptureCursor().NextUSN!="300"{
  t.Fatal("original source advanced without combined signed receipt")
 }
 recovered,err:=usncapture.Open(dir,usncapture.DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 segment,ok,err:=recovered.Next()
 if err!=nil||!ok||segment.Exclusion==nil{
  t.Fatalf("signed FI custody segment missing: %v",err)
 }
 if segment.Exclusion.OriginalRecordCount!=2||
    segment.Exclusion.ExcludedRecordCount!=1||
    segment.Exclusion.RetainedRecordCount!=1{
  t.Fatalf("lost original USN event conservation: %+v",segment.Exclusion)
 }
 recoveredDeferred,err:=RecoverDeferredCapture(recovered)
 if err!=nil{t.Fatal(err)}
 if recoveredDeferred.DurableUSN()!="300"||
    recoveredDeferred.VolatileUSN()!="300"{
  t.Fatal("recovered original NTFS source v2 cursor differs from signed ancestry")
 }
 state,witness,err:=recovered.RecoverCustodySnapshot()
 if err!=nil||witness!=strings.Repeat("a",64){
  t.Fatalf("native custody snapshot not recovered: %s %v",state,err)
 }
 var actual Snapshot
 if err:=json.Unmarshal(state,&actual);err!=nil{t.Fatal(err)}
 if actual.Root!=fixtureIdentity("5")||actual.Volume!=fixtureVolume(){
  t.Fatal("recovered source ancestry does not match verified native root")
 }
}

func TestDeferredCommitRefusesDiskFullWithoutCursorAdvance(t *testing.T){
 d:=deferredTest(t)
 tiny,dir:=newTestCustodyQueue(t,d,1)
 p,err:=d.Step(deferredRead(d,"200",fixtureChange("40","1","101","2","32")))
 if err!=nil||p==nil{t.Fatal(err)}
 if err:=d.PersistPrepared(p,tiny);err==nil{
  t.Fatal("capacity failure must block original source checkpoint")
 }
 if d.DurableUSN()!="100"||tiny.CaptureCursor().NextUSN!="100"{
  t.Fatal("failed FI source write advanced original USN")
 }
 // Recoverable storage capacity returns: the exact already-prepared interval
 // may be committed, not re-read from a newly invented cursor.
 ready,err:=usncapture.Open(dir,usncapture.DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 if err:=d.PersistPrepared(p,ready);err!=nil{t.Fatal(err)}
 if d.DurableUSN()!="200"{t.Fatal("recovered disk capacity lost journal progress")}
}
