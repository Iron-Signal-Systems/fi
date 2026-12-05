// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package records

import (
 "errors"
 "strconv"
)

const (
 USNCustodyExclusionExpandedVersion = "fi-usn-source-exclusion/3"
 USNCustodyExclusionExpanded = "VerifiedNTFSCustodyAncestryV3"
 USNRootInstall = "Install"
 USNRootData = "Data"
 USNRootRetained = "Retained"
 USNRootConfiguredStorage = "ConfiguredStorage"
 MaxUSNAdditionalRoots = 256
)

// Additional roots are original source-volume identities, not path
// predicates. The working root and optional sender pool remain explicit
// receipt fields. This inventory does not identify the actor who changed
// an NTFS object, and must not be interpreted as such by a verifier.
type USNAdditionalExclusionRoot struct {
 Role string `json:"role"`
 Identity NTFSObjectIdentity `json:"identity"`
}

// ValidateUSNAdditionalExclusionRoots requires deterministic native
// file-reference order, unique record numbers (even across different
// sequences), one identity method, and a bounded role vocabulary.
func ValidateUSNAdditionalExclusionRoots(working NTFSObjectIdentity,pool *NTFSObjectIdentity,additional []USNAdditionalExclusionRoot)error{
 if err:=ValidateNTFSObjectIdentity(working);err!=nil{return err}
 if len(additional)<1||len(additional)>MaxUSNAdditionalRoots{return errors.New("FI expanded exclusion inventory outside bounds")}
 seen:=map[string]bool{working.FileReferenceNumber:true}
 if pool!=nil{
  if err:=ValidateNTFSObjectIdentity(*pool);err!=nil{return err}
  if pool.MethodVersion!=working.MethodVersion||seen[pool.FileReferenceNumber]{return errors.New("FI expanded exclusion pool aliases working root")}
  seen[pool.FileReferenceNumber]=true
 }
 var prior uint64
 single:=map[string]bool{}
 for i,entry:=range additional{
  switch entry.Role{
  case USNRootInstall,USNRootData:
   if single[entry.Role]{return errors.New("FI expanded exclusion duplicates singleton role")}
   single[entry.Role]=true
  case USNRootRetained,USNRootConfiguredStorage:
  default:return errors.New("FI expanded exclusion root role invalid")
  }
  id:=entry.Identity
  if err:=ValidateNTFSObjectIdentity(id);err!=nil{return err}
  if id.MethodVersion!=working.MethodVersion||seen[id.FileReferenceNumber]{return errors.New("FI expanded exclusion root aliases or mixes identity methods")}
  number,err:=strconv.ParseUint(id.FileReferenceNumber,10,48)
  if err!=nil||(i>0&&number<=prior){return errors.New("FI expanded exclusion inventory order invalid")}
  prior=number
  seen[id.FileReferenceNumber]=true
 }
 return nil
}

// ValidateExpandedUSNCustodyExclusionReceipt is a staged wire contract.
// The ordinary validator deliberately continues rejecting expanded
// receipts until native source recovery and SQL projection are enabled.
// Reuse all current interval, count, scope and witness validation.
func ValidateExpandedUSNCustodyExclusionReceipt(r USNCustodyExclusionReceipt)error{
 if r.Version!=USNCustodyExclusionExpandedVersion||r.Policy!=USNCustodyExclusionExpanded||
  r.CustodyRootIdentity==nil||r.AdditionalRootInventory==nil{return errors.New("FI expanded receipt requires explicit root inventory and policy")}
 if err:=ValidateUSNAdditionalExclusionRoots(*r.CustodyRootIdentity,r.SenderPoolRootIdentity,r.AdditionalRootInventory.Roots);err!=nil{return err}
 if !canonicalSHA256(r.ConfiguredRootInventorySHA256){return errors.New("FI expanded receipt missing original configured root inventory commitment")}
 legacy:=r
 legacy.AdditionalRootInventory=nil
 legacy.ConfiguredRootInventorySHA256=""
 legacy.Version=USNCustodyExclusionVersion
 legacy.Policy=USNCustodyExclusionVerified
 if legacy.SenderPoolRootIdentity!=nil{
  legacy.Version=USNCustodyExclusionMultiRootVersion
  legacy.Policy=USNCustodyExclusionMultiRoot
 }
 return ValidateUSNCustodyExclusionReceipt(legacy)
}

// A pointer preserves comparability of the existing receipt struct for
// in-process exact prepared-read ACK checks. The ordered inventory is
// immutable after receipt construction.
type USNAdditionalExclusionInventory struct {
 Roots []USNAdditionalExclusionRoot `json:"roots"`
}
