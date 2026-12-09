// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package telemetrybackend

import(
 "context"
 "encoding/hex"
 "encoding/json"
 "errors"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const WindowsPublisherStateVersion="fi-windows-telemetry-publisher/1"

// Channel checkpoint contains the exact native record content witness.
// An empty cursor is only valid before the initial coverage transaction.
type WindowsPublisherCheckpoint struct{
 Cursor WindowsTelemetryCursor
 AnchorSHA256 string
}
type WindowsPublisherIntent struct{
 Before,After WindowsPublisherCheckpoint
 Window WindowsTelemetryWindow
 Collector spool.CollectorIdentity
 Limits spool.ReplayLimits
}
type WindowsPublisherState struct{
 Version,Host,Service string
 Committed WindowsPublisherCheckpoint
 Pending *WindowsPublisherIntent
}

// Persist must atomically replace the single admitted, accounted state
// object, sync it and verify exact readback before returning nil. A failed
// or ambiguous replacement requires reopening the state, not guessing
// whether it committed. This interface alone grants no filesystem access.
type WindowsPublisherStore interface{
 Load()(WindowsPublisherState,error)
 Persist(WindowsPublisherState)error
}
type WindowsPublisherPublication interface{
 Publish(context.Context,spool.ReplayGroup)([]spool.ReleasedBatch,error)
 Release([]spool.ReleasedBatch)error
}
func validPublisherCheckpoint(c WindowsPublisherCheckpoint)bool{
 if c.Cursor.Epoch==""{return c.Cursor.After==0&&c.AnchorSHA256==""}
 b,err:=hex.DecodeString(c.AnchorSHA256)
 return telemetryIdentity(c.Cursor.Epoch)&&c.Cursor.After!=0&&err==nil&&len(b)==32&&hex.EncodeToString(b)==c.AnchorSHA256
}
func preparePublisherIntent(host,service string,i *WindowsPublisherIntent)(WindowsTelemetryPreparation,error){
 if i==nil||!validPublisherCheckpoint(i.Before)||!validPublisherCheckpoint(i.After)||i.After.Cursor.Epoch==""{return WindowsTelemetryPreparation{},errors.New("FI telemetry: invalid frozen checkpoint witness")}
 p,err:=PrepareWindowsTelemetry(host,service,i.Before.Cursor,i.Window,i.Collector,i.Limits)
 if err!=nil{return p,err}
 if p.After!=i.After.Cursor||i.Before==i.After||i.Before.Cursor==i.After.Cursor{return WindowsTelemetryPreparation{},errors.New("FI telemetry: frozen checkpoint differs from exact window")}
 return p,nil
}
func validatePublisherState(s WindowsPublisherState,host,service string)error{
 if s.Version!=WindowsPublisherStateVersion||s.Host!=host||s.Service!=service||!telemetryIdentity(host)||!validTelemetryService(service)||!validPublisherCheckpoint(s.Committed){return errors.New("FI telemetry: publisher state identity differs")}
 if s.Pending==nil{return nil}
 if _,err:=preparePublisherIntent(host,service,s.Pending);err!=nil{return err}
 if s.Committed!=s.Pending.Before&&s.Committed!=s.Pending.After{return errors.New("FI telemetry: pending intent does not meet committed checkpoint")}
 return nil
}

// AdvanceWindowsPublisher owns one bounded transaction. The caller must
// establish a single native publisher owner and an explicitly approved
// telemetry transport route. A pending intent always wins over a new
// channel read. No fresh event read is performed by this function.
//
// Protocol: freeze exact window, publish deterministic batches, commit
// checkpoint, release exact membership, clear pending. Recovery after
// commit never republishes payload that might have been claimed by the
// sender. Release must be durable and idempotent for exact membership.
func AdvanceWindowsPublisher(ctx context.Context,host,service string,store WindowsPublisherStore,pub WindowsPublisherPublication,candidate *WindowsPublisherIntent)error{
 if ctx==nil||store==nil||pub==nil{return errors.New("FI telemetry: publication authority missing")}
 if err:=ctx.Err();err!=nil{return err}
 s,err:=store.Load()
 if err!=nil{return err}
 if err:=validatePublisherState(s,host,service);err!=nil{return err}
 if s.Pending==nil{
  if candidate==nil{return nil}
  if candidate.Before!=s.Committed{return errors.New("FI telemetry: stale publication candidate")}
  p,err:=preparePublisherIntent(host,service,candidate)
  if err!=nil{return err}
  if len(p.Entries)==0{
   // A completed empty native query may advance only the witnessed
   // coverage boundary. It does not invent a telemetry record.
   if !candidate.Window.Complete{return errors.New("FI telemetry: empty incomplete window")}
   s.Committed=candidate.After
   return store.Persist(s)
  }
  // Copy the frozen native input so a caller cannot mutate membership
  // while this transaction is in progress.
  raw,err:=json.Marshal(candidate);if err!=nil{return err}
  var frozen WindowsPublisherIntent
  if err:=json.Unmarshal(raw,&frozen);err!=nil{return err}
  s.Pending=&frozen
  if err:=store.Persist(s);err!=nil{return err}
 }
 p,err:=preparePublisherIntent(host,service,s.Pending)
 if err!=nil{return err}
 if len(p.Entries)==0{return errors.New("FI telemetry: empty pending publication")}
 members,err:=spool.ReplayGroupMembership(p.Group)
 if err!=nil{return err}
 if s.Committed==s.Pending.Before{
  if err:=ctx.Err();err!=nil{return err}
  got,err:=pub.Publish(ctx,p.Group)
  if err!=nil{return err}
  if !reflect.DeepEqual(got,members){return errors.New("FI telemetry: published membership differs from frozen window")}
  s.Committed=s.Pending.After
  if err:=store.Persist(s);err!=nil{return err}
 }
 if err:=ctx.Err();err!=nil{return err}
 if err:=pub.Release(members);err!=nil{return err}
 s.Pending=nil
 return store.Persist(s)
}


// PendingWindowsPublisherMembership is a read-only retention fence.
// Every pending intent, including one whose checkpoint has committed,
// can still publish its release on recovery. A retention pass must
// exclude those exact members until the pending intent is cleared.
func PendingWindowsPublisherMembership(s WindowsPublisherState,host,service string)([]spool.ReleasedBatch,error){
 if err:=validatePublisherState(s,host,service);err!=nil{return nil,err}
 if s.Pending==nil{return nil,nil}
 p,err:=preparePublisherIntent(host,service,s.Pending)
 if err!=nil{return nil,err}
 if len(p.Entries)==0{return nil,errors.New("FI telemetry: empty pending membership")}
 return spool.ReplayGroupMembership(p.Group)
}
