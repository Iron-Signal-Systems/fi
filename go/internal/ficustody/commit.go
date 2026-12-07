// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import(
 "encoding/json"
 "errors"
 "fmt"

 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// PersistPrepared is the ONLY allowed bridge from a volatile FI-native
// exclusion classification to a durable volume queue checkpoint. The exact
// original journal interval, retained original events, sealed omission
// commitment and recoverable ancestry snapshot commit in one immutable
// envelope. A failed write cannot advance the caller's durable cursor.
// Retained events are still published separately and checked by SoR.
func (d *DeferredCapture) PersistPrepared(p *PreparedRead,store *usncapture.Store)error{
 if d==nil||p==nil||store==nil||d.pending==nil{
  return errors.New("FI custody source publication requires prepared read and owned durable queue")
 }
 if p!=d.pending || p.Receipt!=d.pending.Receipt {
  return errors.New("FI custody source committed read does not match active prepared interval")
 }
 cursor:=store.CaptureCursor()
 if cursor.ScopeID!=d.sourceScope||cursor.JournalID!=d.journalID||
    cursor.VolumeIdentity!=d.volume||cursor.NextUSN!=d.durableUSN{
  return errors.New("FI custody source store changed identity or durable cursor")
 }
 if len(p.Retained.Records)==0{
  return errors.New("FI-only journal interval must remain volatile; refusing infinite capture feedback")
 }
 encoded,err:=json.Marshal(p.Next)
 if err!=nil{return fmt.Errorf("FI custody snapshot encode: %w",err)}
 previous,err:=hashJSON(d.persistedSnapshot)
 if err!=nil{return fmt.Errorf("FI previous native classifier state SHA256: %w",err)}
 if err:=store.AppendNativeAttested(p.Retained,p.Receipt,encoded,previous);err!=nil{
  // Only the exact pre-write occupancy sentinel can be translated into a
  // clean reservation denial. Never retry a wrapped/joined mutation error.
  if err==usncapture.ErrQueueTemporarilyFull{
   return fmt.Errorf("FI custody original source durable envelope: %w: %v",ErrWorkingCapacity,err)
  }
  return fmt.Errorf("FI custody original source durable envelope: %w",err)
 }
 if err:=d.AckPersisted(p.Receipt);err!=nil{
  // Fatal in-process state disagreement AFTER durable append. Restart
  // from the segment/anchor; never attempt to write a second interval.
  return fmt.Errorf("FI custody durable write succeeded but volatile ACK failed; restart required: %w",err)
 }
 return nil
}
