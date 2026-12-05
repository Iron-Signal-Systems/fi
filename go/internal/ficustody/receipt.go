// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import(
  "crypto/sha256"
  "encoding/hex"
  "encoding/json"
  "errors"

  "github.com/Iron-Signal-Systems/fi/go/internal/records"
  "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// PreparedRead is NOT source-cursor authority. The caller must atomically
// persist both the receipt and the retained segment, verify replay, publish
// signed source evidence and only then advance source custody. In particular,
// zero-retained, excluded-only reads must never be treated as ordinary idle
// intervals without durable exclusion/continuity accounting.
type PreparedRead struct{
  Retained records.USNReadBatch
  Receipt records.USNCustodyExclusionReceipt
  Next Snapshot
}

func PrepareRead(batch records.USNReadBatch,verified Snapshot,
  nativeWitnessSHA256 string)(PreparedRead,error){
  if len(verified.AdditionalRoots)!=0||len(verified.ConfiguredRoots)!=0{return PreparedRead{},errors.New("FI multi-root exclusion requires a reviewed cross-branch attestation contract")}
  classification,err:=Classify(batch,verified)
  if err!=nil{return PreparedRead{},err}
  scope,err:=usncapture.VolumeCaptureScopeID(batch.VolumeIdentity)
  if err!=nil||batch.ScopeID!=scope{
    return PreparedRead{},errors.New("FI custody receipt source scope not bound to physical NTFS volume")
  }
  originalHash,err:=hashJSON(batch)
  if err!=nil{return PreparedRead{},err}
  retained:=batch
  retained.Records=classification.Retain
  retainedHash,err:=hashJSON(retained)
  if err!=nil{return PreparedRead{},err}
  excludedHash,err:=hashJSON(classification.Excluded)
  if err!=nil{return PreparedRead{},err}
  proof:=records.USNCustodyExclusionReceipt{
    Version:records.USNCustodyExclusionVersion,
    ObservedAt:batch.ObservedAt,
    CaptureScopeID:batch.ScopeID,JournalID:batch.JournalID,
    VolumeIdentity:batch.VolumeIdentity,
    StartUSN:batch.StartUSN,NextUSN:batch.NextUSN,
    OriginalReadSHA256:originalHash,
    RetainedBatchSHA256:retainedHash,
    ExcludedRecordsSHA256:excludedHash,
    OriginalRecordCount:len(batch.Records),
    RetainedRecordCount:len(retained.Records),
    ExcludedRecordCount:len(classification.Excluded),
    Policy:records.USNCustodyExclusionNone,
  }
  if proof.ExcludedRecordCount>0{
    before,err:=hashJSON(verified)
    if err!=nil{return PreparedRead{},err}
    after,err:=hashJSON(classification.Next)
    if err!=nil{return PreparedRead{},err}
    if err:=bindVerifiedRootInventory(&proof,verified);err!=nil{return PreparedRead{},err}
    proof.NativeWitnessSHA256=nativeWitnessSHA256
    proof.BeforeStateSHA256=before
    proof.AfterStateSHA256=after
  }
  if err:=records.ValidateUSNCustodyExclusionReceipt(proof);err!=nil{
    return PreparedRead{},err
  }
  return PreparedRead{Retained:retained,Receipt:proof,
    Next:classification.Next},nil
}
func hashJSON(value any)(string,error){
  encoded,err:=json.Marshal(value)
  if err!=nil{return "",err}
  digest:=sha256.Sum256(encoded)
  return hex.EncodeToString(digest[:]),nil
}

// bindVerifiedRootInventory attaches the exact working root and optional
// independent pool root. The surrounding capture entry points remain
// gated until the backend projection schema and native bootstrap agree.
func bindVerifiedRootInventory(r *records.USNCustodyExclusionReceipt,s Snapshot)error{
 if r==nil||r.ExcludedRecordCount<=0||r.VolumeIdentity!=s.Volume{return errors.New("FI root attestation requires actual exclusions on exact source volume")}
 if len(s.ConfiguredRoots)!=0{return errors.New("FI expanded native inventory cannot be attested by a legacy receipt")}
 if _,err:=snapshotRootSet(s);err!=nil{return err}
 root:=s.Root
 r.Version=records.USNCustodyExclusionVersion
 r.Policy=records.USNCustodyExclusionVerified
 r.CustodyRootIdentity=&root
 r.SenderPoolRootIdentity=nil
 if len(s.AdditionalRoots)==1{
  pool:=s.AdditionalRoots[0]
  if pool.MethodVersion!=root.MethodVersion||pool.FileReferenceNumber==root.FileReferenceNumber{return errors.New("FI native custody roots alias or mix identity methods")}
  r.Version=records.USNCustodyExclusionMultiRootVersion
  r.Policy=records.USNCustodyExclusionMultiRoot
  r.SenderPoolRootIdentity=&pool
 }
 return nil
}

// Expanded emission is reachable only from the original bounded deferred
// source path; the legacy PrepareRead API cannot grant extra authority.
func bindExpandedRootInventory(r *records.USNCustodyExclusionReceipt,s Snapshot)error{
 if len(s.ConfiguredRoots)==0{return errors.New("FI expanded receipt missing configured native roots")}
 legacy:=s
 legacy.ConfiguredRoots=nil
 var pool *records.NTFSObjectIdentity
 if len(s.AdditionalRoots)==1{pool=&s.AdditionalRoots[0]}
 if err:=records.ValidateUSNAdditionalExclusionRoots(s.Root,pool,s.ConfiguredRoots);err!=nil{return err}
 if err:=bindVerifiedRootInventory(r,legacy);err!=nil{return err}
 r.Version=records.USNCustodyExclusionExpandedVersion
 r.Policy=records.USNCustodyExclusionExpanded
 return nil
}
