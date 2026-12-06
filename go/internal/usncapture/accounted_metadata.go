// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "bytes"
 "errors"
 "encoding/json"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

// Caller holds the Store's metadata ownership lock or exclusive startup
// ownership. Raw append has its own combined segment/cursor reservation;
// never call this helper for a cursor already covered by that reservation.
func(s *Store)writeAccountedMetadata(path string,raw []byte)error{
 if s.capacityFailed{return capturecapacity.ErrAuthority}
 err:=writeAccountedUSNMetadata(path,raw,s.capacity)
 if errors.Is(err,capturecapacity.ErrAuthority){s.capacityFailed=true}
 return err
}

// Reserve the full temporary file before replacement. Existing bytes
// were measured during authority startup or a previous settlement. No
// shrink credit is issued until a separate verified policy is available.
func writeAccountedUSNMetadata(path string,raw []byte,a *capturecapacity.Authority)error{
 if a==nil{return atomicWrite(path,raw)}
 if len(raw)==0||int64(len(raw))>maxEnvelopeBytes{return ErrCorrupt}
 var prior uint64
 info,err:=os.Lstat(path)
 if err==nil{
  if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>maxEnvelopeBytes{return a.Fail(ErrCorrupt)}
  prior=uint64(info.Size())
 }else if !errors.Is(err,os.ErrNotExist){return err}
 n:=uint64(len(raw))
 finish,err:=a.Begin(n)
 if err!=nil{return err}
 if err:=atomicWrite(path,raw);err!=nil{return a.Fail(err)}
 actual,err:=os.Lstat(path)
 if err!=nil||!actual.Mode().IsRegular()||actual.Size()!=int64(n){return a.Fail(errors.Join(err,ErrCorrupt))}
 readback,err:=os.ReadFile(path)
 if err!=nil||!bytes.Equal(readback,raw){return a.Fail(errors.Join(err,ErrCorrupt))}
 var growth uint64
 if n>prior{growth=n-prior}
 if err:=finish(growth);err!=nil{return a.Fail(err)}
 return nil
}


// One admitted peak covers the receipt and cursor replacement together.
// Both files retain their original exact readback and durability checks.
// A capacity denial occurs before either mutation, and an uncertain
// write or settlement retains the reservation and quarantines the root.
// Caller holds the store metadata lock.
func(s *Store)writeGroupCheckpoint(r groupReceipt,anchor,next Cursor)error{
 if s.capacityFailed{return capturecapacity.ErrAuthority}
 receiptPath:=groupReceiptPath(s.dir,anchor.NextUSN)
 cursorPath:=filepath.Join(s.dir,processedName)
 cursorBytes:=mustJSON(next)
 if s.capacity==nil{
  if err:=writeExactGroupJSONWith(receiptPath,r,s.writeAccountedMetadata);err!=nil{return err}
  return s.writeAccountedMetadata(cursorPath,cursorBytes)
 }
 receiptBytes,err:=json.Marshal(r)
 if err!=nil{return err}
 if len(receiptBytes)==0||len(receiptBytes)>maxGroupCheckpointBytes||len(cursorBytes)==0||int64(len(cursorBytes))>maxEnvelopeBytes{return ErrCorrupt}
 // Both temporary files can be admitted before the receipt is written.
 // No credit for replaced metadata or speculative future reclamation.
 lease,err:=s.capacity.BeginGroup(uint64(len(receiptBytes))+uint64(len(cursorBytes)))
 if err!=nil{return err}
 local:=lease.Authority()
 write:=func(path string,raw []byte)error{return writeAccountedUSNMetadata(path,raw,&local)}
 // Preserve idempotent receipt matching on a retry.
 opErr:=writeExactGroupJSONWith(receiptPath,r,write)
 if opErr==nil{opErr=write(cursorPath,cursorBytes)}
 settleErr:=lease.Close()
 err=errors.Join(opErr,settleErr)
 if errors.Is(err,capturecapacity.ErrAuthority){s.capacityFailed=true}
 return err
}
