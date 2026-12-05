// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
// Signed sender ATTESTATION, not a claim the backend received omitted USN
// records. Backend B validates counts and signed source provenance, but a
// hash of excluded records cannot independently prove NTFS ownership.
package records

import (
  "crypto/sha256"
  "encoding/hex"
  "errors"
  "fmt"
  "strconv"
  "strings"
)

const (
  USNCustodyExclusionVersion = "fi-usn-source-exclusion/1"
  USNCustodyExclusionNone = "None"
  USNCustodyExclusionVerified = "VerifiedNTFSCustodyAncestryV1"
  USNCustodyExclusionMultiRootVersion = "fi-usn-source-exclusion/2"
  USNCustodyExclusionMultiRoot = "VerifiedNTFSCustodyAncestryV2"
)

// Exact original source interval and committed, intentionally omitted facts.
// Persist as one signed source record alongside retained original events.
type USNCustodyExclusionReceipt struct{
  Version string `json:"version"`
  ObservedAt string `json:"observed_at"`
  CaptureScopeID string `json:"capture_scope_id"`
  JournalID string `json:"journal_id"`
  VolumeIdentity VolumeIdentity `json:"volume_identity"`
  StartUSN string `json:"start_usn"`
  NextUSN string `json:"next_usn"`
  OriginalReadSHA256 string `json:"original_read_sha256"`
  RetainedBatchSHA256 string `json:"retained_batch_sha256"`
  ExcludedRecordsSHA256 string `json:"excluded_records_sha256"`
  OriginalRecordCount int `json:"original_record_count"`
  RetainedRecordCount int `json:"retained_record_count"`
  ExcludedRecordCount int `json:"excluded_record_count"`
  Policy string `json:"policy"`
  CustodyRootIdentity *NTFSObjectIdentity `json:"custody_root_identity,omitempty"`
  // The second independently attested root is the separate sender pool.
  // The primary root remains the volume-local working root.
  SenderPoolRootIdentity *NTFSObjectIdentity `json:"sender_pool_root_identity,omitempty"`
  AdditionalRootInventory *USNAdditionalExclusionInventory `json:"additional_root_inventory,omitempty"`
  ConfiguredRootInventorySHA256 string `json:"configured_root_inventory_sha256,omitempty"`
  NativeWitnessSHA256 string `json:"native_witness_sha256,omitempty"`
  BeforeStateSHA256 string `json:"before_state_sha256,omitempty"`
  AfterStateSHA256 string `json:"after_state_sha256,omitempty"`
}

func ValidateUSNCustodyExclusionReceipt(r USNCustodyExclusionReceipt)error{
  if r.AdditionalRootInventory!=nil||r.ConfiguredRootInventorySHA256!=""{return errors.New("FI expanded exclusion receipt not enabled in ordinary admission")}

  if r.Version!=USNCustodyExclusionVersion&&r.Version!=USNCustodyExclusionMultiRootVersion{
    return errors.New("FI USN exclusion receipt version invalid")
  }
  if err:=ValidateObservedAt(r.ObservedAt);err!=nil{return err}
  if err:=ValidateVolumeIdentity(r.VolumeIdentity);err!=nil{return err}
  source:="fi-volume-usn-capture/1\x00"+r.VolumeIdentity.MethodVersion+"\x00"+
    strings.ToLower(r.VolumeIdentity.VolumeGUID)+"\x00"+r.VolumeIdentity.VolumeSerial
  hash:=sha256.Sum256([]byte(source))
  if r.CaptureScopeID!="volume-"+hex.EncodeToString(hash[:16]){
    return errors.New("FI exclusion receipt source is not the exact physical NTFS volume")
  }
  for _,item:=range []struct{name,value string}{
    {"journal",r.JournalID},{"start",r.StartUSN},{"next",r.NextUSN},
  }{
    parsed,err:=strconv.ParseUint(item.value,10,64)
    if err!=nil||strconv.FormatUint(parsed,10)!=item.value{
      return fmt.Errorf("FI exclusion receipt %s is not canonical decimal",item.name)
    }
  }
  start,_:=strconv.ParseUint(r.StartUSN,10,64)
  next,_:=strconv.ParseUint(r.NextUSN,10,64)
  if next<=start{return errors.New("FI exclusion receipt interval does not advance")}
  for _,item:=range []struct{name,value string}{
    {"original source",r.OriginalReadSHA256},
    {"retained source",r.RetainedBatchSHA256},
    {"excluded source",r.ExcludedRecordsSHA256},
  }{
    if !canonicalSHA256(item.value){
      return fmt.Errorf("FI exclusion receipt %s hash invalid",item.name)
    }
  }
  if r.OriginalRecordCount<0||r.RetainedRecordCount<0||
    r.ExcludedRecordCount<0||r.OriginalRecordCount>64<<20||
    r.RetainedRecordCount+r.ExcludedRecordCount!=r.OriginalRecordCount{
    return errors.New("FI exclusion receipt original/retained/excluded count mismatch")
  }
  if r.Version==USNCustodyExclusionMultiRootVersion {
    if r.Policy!=USNCustodyExclusionMultiRoot||r.SenderPoolRootIdentity==nil{return errors.New("FI multi-root receipt requires explicit pool identity and policy")}
  }else if r.Policy==USNCustodyExclusionMultiRoot||r.SenderPoolRootIdentity!=nil{return errors.New("FI legacy exclusion receipt cannot attest a second root")}
  switch r.Policy{
  case USNCustodyExclusionNone:
    if r.ExcludedRecordCount!=0||r.CustodyRootIdentity!=nil||
      r.NativeWitnessSHA256!=""||r.BeforeStateSHA256!=""||r.AfterStateSHA256!=""{
      return errors.New("FI None exclusion policy must not hide facts or claim custody")
    }
  case USNCustodyExclusionVerified,USNCustodyExclusionMultiRoot:
    if r.ExcludedRecordCount==0||r.CustodyRootIdentity==nil{
      return errors.New("FI verified custody policy missing actual exclusion or root")
    }
    if err:=ValidateNTFSObjectIdentity(*r.CustodyRootIdentity);err!=nil{return err}
    if r.Policy==USNCustodyExclusionMultiRoot{
      pool:=r.SenderPoolRootIdentity
      if err:=ValidateNTFSObjectIdentity(*pool);err!=nil{return err}
      if pool.MethodVersion!=r.CustodyRootIdentity.MethodVersion||pool.FileReferenceNumber==r.CustodyRootIdentity.FileReferenceNumber{return errors.New("FI multi-root receipt aliases or mixes native root identity methods")}
    }
    if !canonicalSHA256(r.NativeWitnessSHA256)||
       !canonicalSHA256(r.BeforeStateSHA256)||
       !canonicalSHA256(r.AfterStateSHA256){
      return errors.New("FI verified custody policy missing native/state witness")
    }
  default:
    return errors.New("FI unknown USN exclusion policy")
  }
  return nil
}
func canonicalSHA256(value string)bool{
  if len(value)!=64||strings.ToLower(value)!=value{return false}
  decoded,err:=hex.DecodeString(value)
  return err==nil&&len(decoded)==32
}

// VerifiedCustodyExclusionPolicy recognizes both receipt contracts.
// Callers must still validate the full version, root inventory and hashes.
func VerifiedCustodyExclusionPolicy(policy string)bool{
 return policy==USNCustodyExclusionVerified||policy==USNCustodyExclusionMultiRoot
}
