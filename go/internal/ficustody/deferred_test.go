// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import(
  "strings"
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
