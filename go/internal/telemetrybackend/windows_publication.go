// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package telemetrybackend

import(
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// Candidate record contract. Do not send this kind to an evidence-only
// receiver: the approved receiver/recorder must separately route it to
// fi_telemetry, not canonical evidence facts.
const WindowsTelemetryRecordKind="OperationalTelemetry"
const WindowsTelemetryWindowLimit=256

// Cursor is the publisher's own durable coverage boundary. It is neither
// a receiver ACK nor permission to clear the OS event channel. Epoch is
// supplied by a validated channel continuity witness, never a wall clock
// generated on each retry. A reset requires explicit new coverage.
type WindowsTelemetryCursor struct{
 Epoch string
 After uint64
}

type WindowsTelemetryEvent struct{
 Service string
 RecordID uint64
 ObservedAt time.Time
 Data json.RawMessage
}

// Through is a fixed channel high-water observed before the read.
// Complete means the bounded query was exhausted through Through, not
// that there were no losses. Oldest is the native oldest retained ID.
// A caller must freeze this input and its timestamp before publication.
type WindowsTelemetryWindow struct{
 Epoch string
 Oldest,Through uint64
 Complete bool
 ObservedAt time.Time
 Events []WindowsTelemetryEvent
}
type WindowsTelemetryPreparation struct{
 Before,After WindowsTelemetryCursor
 Group spool.ReplayGroup
 Entries []Entry
}

func validTelemetryService(s string)bool{
 switch s{
 case "FICollector","FIGovernedRootCollector","FIGovernedObservationEngine","FIUSNEngine","FISecurityEngine","FIStorageAuthority","FISender":return true
 }
 return false
}

func telemetryIdentity(s string)bool{
 return s!=""&&len(s)<=128&&strings.TrimSpace(s)==s&&!strings.ContainsAny(s,"\x00\r\n")
}
func digestBytes(b []byte)string{h:=sha256.Sum256(b);return hex.EncodeToString(h[:])}

// PrepareWindowsTelemetry performs no file writes, reservations, network
// traffic or source cursor updates. It binds immutable native membership
// to the common replay writer; release remains the owning publisher's
// separate checkpoint transaction. Missing event-channel coverage is an
// explicit observation, not a guessed count of lost FI samples.
func PrepareWindowsTelemetry(host,service string,before WindowsTelemetryCursor,w WindowsTelemetryWindow,collector spool.CollectorIdentity,limits spool.ReplayLimits)(WindowsTelemetryPreparation,error){
 var zero WindowsTelemetryPreparation
 if !telemetryIdentity(host)||!validTelemetryService(service)||!telemetryIdentity(w.Epoch)||w.ObservedAt.IsZero()||w.Oldest==0||w.Through<w.Oldest-1||len(w.Events)>WindowsTelemetryWindowLimit||before.Epoch==""&&before.After!=0||before.Epoch!=""&&!telemetryIdentity(before.Epoch){
  return zero,errors.New("FI telemetry: invalid Windows coverage window")
 }
 if before.Epoch==w.Epoch&&before.After>w.Through{return zero,errors.New("FI telemetry: event channel regressed without a new epoch")}
 after:=before.After
 run:=digestBytes([]byte(host+"\x00"+service+"\x00"+w.Epoch))
 scope:="telemetry-"+digestBytes([]byte(host+"\x00"+service))
 entries:=make([]Entry,0,len(w.Events)+1)
 add:=func(id uint64,at time.Time,stream string,data map[string]interface{}){
  entries=append(entries,Entry{Version:1,Host:host,RunID:run,Sequence:id,Stream:stream,ObservedAt:at.UTC(),Data:data})
 }
 if before.Epoch!=w.Epoch||after<w.Oldest-1{
  reason:="retention_boundary"
  if before.Epoch==""{reason="initial_coverage"}else if before.Epoch!=w.Epoch{reason="channel_epoch_changed"}
  // One marker for this new coverage boundary. Record IDs are global
  // Application-channel IDs; their differences are not FI event counts.
  after=w.Oldest-1
  add(after,w.ObservedAt,"events",map[string]interface{}{
   "service":service,"revision":"fi-windows-telemetry/1","event":"coverage_boundary","reason":reason,"previous_epoch":before.Epoch,"previous_after":before.After,"oldest_retained":w.Oldest,"observed_through":w.Through,"continuous":false,
  })
 }
 for _,e:=range w.Events{
  if e.Service!=service||e.RecordID<=after||e.RecordID<w.Oldest||e.RecordID>w.Through||e.ObservedAt.IsZero()||e.ObservedAt.After(w.ObservedAt.Add(time.Minute))||len(e.Data)==0||len(e.Data)>4096{return zero,errors.New("FI telemetry: invalid or unordered Windows event")}
  // Retain exact integer counters beyond float64's precision.
  d:=json.NewDecoder(bytes.NewReader(e.Data));d.UseNumber()
  var payload map[string]interface{}
  if err:=d.Decode(&payload);err!=nil||payload==nil{return zero,errors.New("FI telemetry: invalid Windows sample object")}
  if err:=d.Decode(new(any));err!=io.EOF{return zero,errors.New("FI telemetry: trailing Windows sample data")}
  add(e.RecordID,e.ObservedAt,"samples",map[string]interface{}{"service":service,"revision":"fi-windows-telemetry/1","channel_epoch":w.Epoch,"record_id":e.RecordID,"sample":payload})
  after=e.RecordID
 }
 if w.Complete{after=w.Through}
 result:=WindowsTelemetryPreparation{Before:before,After:WindowsTelemetryCursor{Epoch:w.Epoch,After:after},Entries:entries}
 if len(entries)==0{return result,nil}
 records:=make([]spool.ReplayRecord,0,len(entries))
 for _,e:=range entries{
  if err:=ValidateEntry(e);err!=nil{return zero,err}
  raw,err:=json.Marshal(e);if err!=nil{return zero,err}
  records=append(records,spool.ReplayRecord{Kind:WindowsTelemetryRecordKind,ScopeID:scope,Payload:raw})
 }
 identity,err:=json.Marshal(struct{Before,After WindowsTelemetryCursor;Records []spool.ReplayRecord}{before,result.After,records})
 if err!=nil{return zero,err}
 result.Group=spool.ReplayGroup{Key:digestBytes(identity),WrittenAt:w.ObservedAt.UTC().Format("2006-01-02T15:04:05.000000000Z"),Collector:collector,Limits:limits,Records:records}
 // Ensure the proposed group fits the existing immutable spool protocol.
 if _,err:=spool.ReplayGroupMembership(result.Group);err!=nil{return zero,err}
 return result,nil
}
