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
 seed,err:=decodeRecoveredSnapshot(state)
 if err!=nil{return nil,err}
 cursor:=store.CaptureCursor()
 return NewDeferredCapture(cursor.ScopeID,cursor.JournalID,cursor.NextUSN,witness,seed)
}

// RecoverBoundedDeferredCapture requires the exact original bounded
// seed. Caller must first prove current native ACLs and FILE_IDs, and
// original journal continuity. No present-day classifier reseed.
func RecoverBoundedDeferredCapture(store *usncapture.Store,original usncapture.BoundedSourceSeed,verifiedAuditWitness ...string)(*DeferredCapture,error){
 if store==nil{return nil,errors.New("FI bounded custody recovery store missing")}
 state,witness,err:=store.RecoverBoundedSource(original)
 if err!=nil{return nil,err}
 seed,err:=decodeRecoveredSnapshot(state)
 if err!=nil{return nil,err}
 if witness!=original.WitnessSHA256||seed.Volume!=original.Source.VolumeIdentity||seed.Root!=original.WorkingRoot{return nil,usncapture.ErrConflict}
 digest,err:=usncapture.ConfiguredRootInventoryDigest(seed.Root,original.PoolRoot,seed.ConfiguredRoots)
 if err!=nil||digest!=original.ConfiguredRootInventorySHA256{return nil,errors.Join(err,usncapture.ErrConflict)}
 if len(verifiedAuditWitness)>1{return nil,usncapture.ErrConflict}
 live:=""
 if len(verifiedAuditWitness)==1{live=verifiedAuditWitness[0]}
 if digest!=""{
  // The caller must have independently re-read the installed helper
  // ACL/identity through its authenticated broker, not copied the seed.
  if !validSHA256(live)||live!=original.PrivilegedAuditWitnessSHA256{return nil,errors.New("FI expanded native source recovery requires exact current audit witness")}
 }else if live!=""{return nil,usncapture.ErrConflict}

 if original.PoolRoot==nil{
  if len(seed.AdditionalRoots)!=0{return nil,usncapture.ErrConflict}
 }else if len(seed.AdditionalRoots)!=1||seed.AdditionalRoots[0]!=*original.PoolRoot{return nil,usncapture.ErrConflict}
 cursor:=store.CaptureCursor()
 return newDeferredCapture(cursor.ScopeID,cursor.JournalID,cursor.NextUSN,witness,seed)
}

func decodeRecoveredSnapshot(state []byte)(Snapshot,error){
 var seed Snapshot
 decoder:=json.NewDecoder(bytes.NewReader(state))
 decoder.DisallowUnknownFields()
 if err:=decoder.Decode(&seed);err!=nil{
  return Snapshot{},fmt.Errorf("FI original native source snapshot decode: %w",err)
 }
 var extra any
 if err:=decoder.Decode(&extra);err!=io.EOF{
  return Snapshot{},errors.New("FI original native source snapshot contains trailing data")
 }
 return seed,nil
}
