// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "bytes"
 "encoding/json"
 "errors"
 "fmt"
 "io"

 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// RecoverDeferredCapture reconstructs ONLY the last source-bound, persisted
// Windows native ancestry witness. A present-day directory scan cannot
// replace that history on restart. The recovered volatile reader resumes
// exactly at the durable original NTFS USN checkpoint.
func RecoverDeferredCapture(store *usncapture.Store)(*DeferredCapture,error){
 if store==nil{return nil,errors.New("FI custody native recovery store missing")}
 state,witness,err:=store.RecoverCustodySnapshot()
 if err!=nil{return nil,err}
 var seed Snapshot
 decoder:=json.NewDecoder(bytes.NewReader(state))
 decoder.DisallowUnknownFields()
 if err:=decoder.Decode(&seed);err!=nil{
  return nil,fmt.Errorf("FI original native source snapshot decode: %w",err)
 }
 var extra any
 if err:=decoder.Decode(&extra);err!=io.EOF{
  return nil,errors.New("FI original native source snapshot contains trailing data")
 }
 cursor:=store.CaptureCursor()
 return NewDeferredCapture(cursor.ScopeID,cursor.JournalID,cursor.NextUSN,
  witness,seed)
}
