// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import (
 "encoding/json"
 "crypto/sha256"
 "encoding/hex"
 "errors"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// Avoid an import cycle with ficustody. Decode only the immutable root
// inventory from its canonical snapshot, not the evolving directory graph.
// Old single-root stores retain their exact original state/hash semantics.
type nativeRootInventory struct{
 Volume records.VolumeIdentity
 Working,Pool records.NTFSObjectIdentity
 ConfiguredRootInventorySHA256 string
}
func readNativeRootInventory(raw json.RawMessage)(nativeRootInventory,error){
 var zero nativeRootInventory
 var probe struct{AdditionalRoots json.RawMessage;ConfiguredRoots json.RawMessage}
 if err:=json.Unmarshal(raw,&probe);err!=nil{return zero,err}
 if len(probe.ConfiguredRoots)!=0{return readExpandedNativeRootInventory(raw)}
 if len(probe.AdditionalRoots)==0{return zero,nil}
 var snapshot struct{
  Volume records.VolumeIdentity
  Root records.NTFSObjectIdentity
  AdditionalRoots []records.NTFSObjectIdentity
 }
 if err:=json.Unmarshal(raw,&snapshot);err!=nil{return zero,err}
 if len(snapshot.AdditionalRoots)!=1{return zero,errors.New("FI multi-root snapshot must contain exactly one additional native root")}
 if err:=records.ValidateVolumeIdentity(snapshot.Volume);err!=nil{return zero,err}
 if err:=records.ValidateNTFSObjectIdentity(snapshot.Root);err!=nil{return zero,err}
 pool:=snapshot.AdditionalRoots[0]
 if err:=records.ValidateNTFSObjectIdentity(pool);err!=nil{return zero,err}
 if pool.MethodVersion!=snapshot.Root.MethodVersion||pool.FileReferenceNumber==snapshot.Root.FileReferenceNumber{return zero,errors.New("FI multi-root snapshot aliases native roots")}
 return nativeRootInventory{Volume:snapshot.Volume,Working:snapshot.Root,Pool:pool},nil
}

// A correctly hashed snapshot is not proof that its root inventory is
// unchanged. The original durable anchor fixes the two root identities
// throughout the lifetime of this source, including fully retained reads.
func verifyNativeRootTransition(want nativeRootInventory,raw json.RawMessage,r records.USNCustodyExclusionReceipt,witness string)error{
 got,err:=readNativeRootInventory(raw)
 if want.Working!=(records.NTFSObjectIdentity{})&&want.Pool==(records.NTFSObjectIdentity{}){got,err=readBoundedRootInventory(raw)}
 if err!=nil{return err}
 if got!=want{return errors.New("FI native source changed original protected root inventory")}
 if want==(nativeRootInventory{}){
  if r.Version==records.USNCustodyExclusionMultiRootVersion||r.Policy==records.USNCustodyExclusionMultiRoot||r.Version==records.USNCustodyExclusionExpandedVersion||r.Policy==records.USNCustodyExclusionExpanded{return errors.New("FI multi-root receipt lacks original native root anchor")}
  return nil
 }
 if r.VolumeIdentity!=want.Volume{return errors.New("FI multi-root receipt changed original native volume")}
 if r.Policy==records.USNCustodyExclusionNone{
  if r.Version!=records.USNCustodyExclusionVersion||r.ExcludedRecordCount!=0{return errors.New("FI multi-root unfiltered interval invalid")}
  return nil
 }
 if want.ConfiguredRootInventorySHA256!=""{
  if err:=records.ValidateExpandedUSNCustodyExclusionReceipt(r);err!=nil{return err}
  if r.CustodyRootIdentity==nil||*r.CustodyRootIdentity!=want.Working||r.NativeWitnessSHA256!=witness{return errors.New("FI expanded receipt differs from original native witness")}
  if want.Pool==(records.NTFSObjectIdentity{}){
   if r.SenderPoolRootIdentity!=nil{return errors.New("FI expanded receipt added a sender pool")}
  }else if r.SenderPoolRootIdentity==nil||*r.SenderPoolRootIdentity!=want.Pool{return errors.New("FI expanded receipt changed sender pool")}
  return nil
 }
 if want.Pool==(records.NTFSObjectIdentity{}){
  if r.Version!=records.USNCustodyExclusionVersion||r.Policy!=records.USNCustodyExclusionVerified||
   r.CustodyRootIdentity==nil||*r.CustodyRootIdentity!=want.Working||r.SenderPoolRootIdentity!=nil||r.NativeWitnessSHA256!=witness{return errors.New("FI receipt disagrees with original bounded working root")}
  return nil
 }
 if r.Version!=records.USNCustodyExclusionMultiRootVersion||r.Policy!=records.USNCustodyExclusionMultiRoot||
  r.CustodyRootIdentity==nil||*r.CustodyRootIdentity!=want.Working||
  r.SenderPoolRootIdentity==nil||*r.SenderPoolRootIdentity!=want.Pool||
  r.NativeWitnessSHA256!=witness{return errors.New("FI receipt disagrees with original dual-root native witness")}
 return nil
}


// Bounded sources require a real primary root even without a pool.
// Legacy test and historical snapshot encodings remain untouched.
func readBoundedRootInventory(raw json.RawMessage)(nativeRootInventory,error){
 dual,err:=readNativeRootInventory(raw)
 if err!=nil||dual!=(nativeRootInventory{}){return dual,err}
 var snap struct{Volume records.VolumeIdentity;Root records.NTFSObjectIdentity}
 if err:=json.Unmarshal(raw,&snap);err!=nil{return dual,err}
 if err:=records.ValidateVolumeIdentity(snap.Volume);err!=nil{return dual,err}
 if err:=records.ValidateNTFSObjectIdentity(snap.Root);err!=nil{return dual,err}
 return nativeRootInventory{Volume:snap.Volume,Working:snap.Root},nil
}
func(s *Store)readOriginalRootInventory(raw json.RawMessage)(nativeRootInventory,error){
 if s.boundedOriginal==nil{return readNativeRootInventory(raw)}
 return readBoundedRootInventory(raw)
}

// Hash only the canonical ordered immutable configured-root inventory;
// the evolving directory graph and taint set do not change this digest.
func ConfiguredRootInventoryDigest(working records.NTFSObjectIdentity,pool *records.NTFSObjectIdentity,roots []records.USNAdditionalExclusionRoot)(string,error){
 if len(roots)==0{return "",nil}
 if err:=records.ValidateUSNAdditionalExclusionRoots(working,pool,roots);err!=nil{return "",err}
 raw,err:=json.Marshal(roots)
 if err!=nil{return "",err}
 hash:=sha256.Sum256(raw)
 return hex.EncodeToString(hash[:]),nil
}

func readExpandedNativeRootInventory(raw json.RawMessage)(nativeRootInventory,error){
 var zero nativeRootInventory
 var snap struct{
  Volume records.VolumeIdentity
  Root records.NTFSObjectIdentity
  AdditionalRoots []records.NTFSObjectIdentity
  ConfiguredRoots []records.USNAdditionalExclusionRoot
 }
 if err:=json.Unmarshal(raw,&snap);err!=nil{return zero,err}
 if err:=records.ValidateVolumeIdentity(snap.Volume);err!=nil{return zero,err}
 if len(snap.ConfiguredRoots)==0||len(snap.AdditionalRoots)>1{return zero,errors.New("FI expanded snapshot root inventory invalid")}
 var pool *records.NTFSObjectIdentity
 if len(snap.AdditionalRoots)==1{pool=&snap.AdditionalRoots[0]}
 digest,err:=ConfiguredRootInventoryDigest(snap.Root,pool,snap.ConfiguredRoots)
 if err!=nil{return zero,err}
 out:=nativeRootInventory{Volume:snap.Volume,Working:snap.Root,ConfiguredRootInventorySHA256:digest}
 if pool!=nil{out.Pool=*pool}
 return out,nil
}
