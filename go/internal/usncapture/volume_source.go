// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

const VolumeSourceRecordVersion="fi-usn-volume-source/1"
// Both unfiltered and protected-custody evidence are FI's FIRST v1 wire
// contract. The separately signed USNCustodyExclusion receipt, not a v2
// product/version label, distinguishes an omission-attested source interval.
const VolumeSourceAttestedVersion=VolumeSourceRecordVersion

// VolumeSourceHeader is the canonical, immutable original volume/journal/USN
// interval with the complete source byte digest and cardinality. It is the
// required first proof record, even for a zero-record journal interval.
type VolumeSourceHeader struct {
 Version string `json:"version"`
 ObservedAt string `json:"observed_at"`
 CollectionMethod string `json:"collection_method"`
 CaptureScopeID string `json:"capture_scope_id"`
 JournalID string `json:"journal_id"`
 VolumeIdentity records.VolumeIdentity `json:"volume_identity"`
 StartUSN string `json:"start_usn"`
 NextUSN string `json:"next_usn"`
 SourceBatchSHA256 string `json:"source_batch_sha256"`
 SourceRecordCount int `json:"source_record_count"`
}

type VolumeSourceChange struct {
 Version string `json:"version"`
 CaptureScopeID string `json:"capture_scope_id"`
 JournalID string `json:"journal_id"`
 StartUSN string `json:"start_usn"`
 NextUSN string `json:"next_usn"`
 SourceBatchSHA256 string `json:"source_batch_sha256"`
 SourceRecordCount int `json:"source_record_count"`
 RecordOrdinal int `json:"record_ordinal"`
 Change records.USNChangeObservation `json:"change"`
}

func OriginalVolumeHeader(seg Segment)(VolumeSourceHeader,error){
 if err:=validateBatch(seg.Batch);err!=nil{return VolumeSourceHeader{},err}
 if seg.SHA256==""||len(seg.SHA256)!=64{return VolumeSourceHeader{},errors.New("volume source original SHA-256 missing")}
 payload,err:=json.Marshal(seg.Batch)
 if err!=nil{return VolumeSourceHeader{},err}
 digest:=sha256.Sum256(payload)
 if hex.EncodeToString(digest[:])!=seg.SHA256{
  return VolumeSourceHeader{},errors.New("original raw USN batch no longer matches immutable capture SHA-256")
 }
 scope,err:=VolumeCaptureScopeID(seg.Batch.VolumeIdentity)
 if err!=nil||scope!=seg.Batch.ScopeID{return VolumeSourceHeader{},errors.New("original USN segment scope differs from physical NTFS volume")}
 if seg.Name!=segmentNameMust(seg.Batch.StartUSN){return VolumeSourceHeader{},errors.New("original USN segment filename mismatch")}
 version:=VolumeSourceRecordVersion
 if seg.Exclusion!=nil{
  r:=*seg.Exclusion
  if err:=records.ValidateUSNCustodyExclusionReceipt(r);err!=nil{return VolumeSourceHeader{},err}
  if r.CaptureScopeID!=seg.Batch.ScopeID||r.JournalID!=seg.Batch.JournalID||
   r.VolumeIdentity!=seg.Batch.VolumeIdentity||r.StartUSN!=seg.Batch.StartUSN||
   r.NextUSN!=seg.Batch.NextUSN||r.RetainedBatchSHA256!=seg.SHA256||
   r.RetainedRecordCount!=len(seg.Batch.Records){
   return VolumeSourceHeader{},errors.New("FI v1 native custody source differs from immutable retained USN segment")
  }
  version=VolumeSourceAttestedVersion
 }
 return VolumeSourceHeader{Version:version,
  ObservedAt:seg.Batch.ObservedAt,CollectionMethod:seg.Batch.CollectionMethod,
  CaptureScopeID:seg.Batch.ScopeID,JournalID:seg.Batch.JournalID,
  VolumeIdentity:seg.Batch.VolumeIdentity,StartUSN:seg.Batch.StartUSN,
  NextUSN:seg.Batch.NextUSN,SourceBatchSHA256:seg.SHA256,
  SourceRecordCount:len(seg.Batch.Records)},nil
}
func OriginalVolumeChange(seg Segment,ordinal int)(VolumeSourceChange,error){
 header,err:=OriginalVolumeHeader(seg)
 if err!=nil{return VolumeSourceChange{},err}
 if ordinal<0||ordinal>=header.SourceRecordCount{
  return VolumeSourceChange{},fmt.Errorf("original source change ordinal %d not in [0,%d)",ordinal,header.SourceRecordCount)
 }
 return OriginalVolumeChangeAt(header,ordinal,seg.Batch.Records[ordinal]),nil
}
// OriginalVolumeChangeAt is O(1); the original segment digest is verified
// ONCE by OriginalVolumeHeader before streaming potentially millions of
// records. A verifier separately checks every index and exact change.
func OriginalVolumeChangeAt(header VolumeSourceHeader,ordinal int,
 change records.USNChangeObservation)VolumeSourceChange{
 return VolumeSourceChange{Version:header.Version,CaptureScopeID:header.CaptureScopeID,
  JournalID:header.JournalID,StartUSN:header.StartUSN,NextUSN:header.NextUSN,
  SourceBatchSHA256:header.SourceBatchSHA256,
  SourceRecordCount:header.SourceRecordCount,
  RecordOrdinal:ordinal,Change:change}
}
// ValidateRawSourceConservation never trusts a claimed record count alone.
// No filtering by ancestry, file ID, name, or change reason is authorized.
func ValidateRawSourceConservation(seg Segment,header VolumeSourceHeader,
 changes []VolumeSourceChange)error{
 expected,err:=OriginalVolumeHeader(seg)
 if err!=nil{return err}
 if !reflect.DeepEqual(header,expected){return errors.New("original USN volume header lost source identity or cardinality")}
 if len(changes)!=expected.SourceRecordCount{return errors.New("original USN event count not conserved")}
 seen:=make([]bool,len(changes))
 for _,item:=range changes{
  if item.RecordOrdinal<0||item.RecordOrdinal>=len(changes)||seen[item.RecordOrdinal]{
   return errors.New("original USN event ordinal missing, duplicated or invalid")
  }
  want:=OriginalVolumeChangeAt(expected,item.RecordOrdinal,seg.Batch.Records[item.RecordOrdinal])
  if !reflect.DeepEqual(item,want){return fmt.Errorf("original USN event %d altered",item.RecordOrdinal)}
  seen[item.RecordOrdinal]=true
 }
 for _,ok:=range seen{if !ok{return errors.New("original USN source event missing")}}
 return nil
}
