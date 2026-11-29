// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
 "context"
 "crypto/sha256"
 "encoding/base64"
 "encoding/hex"
 "errors"
 "fmt"
 "strconv"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/jackc/pgx/v5"
)

const usnOriginalVolumeVersion="fi-usn-volume-source/1"

type usnVolumeHeaderPayload struct{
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
type usnVolumeChangePayload struct{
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
func validateUSNOriginalVolumeScope(scope string,v records.VolumeIdentity)error{
 if err:=records.ValidateVolumeIdentity(v);err!=nil{return err}
 data:="fi-volume-usn-capture/1\x00"+v.MethodVersion+"\x00"+
  strings.ToLower(v.VolumeGUID)+"\x00"+v.VolumeSerial
 digest:=sha256.Sum256([]byte(data))
 if scope!="volume-"+hex.EncodeToString(digest[:16]){
  return errors.New("raw FI USN source scope is not exact physical NTFS volume identity")
 }
 return nil
}
func validateOriginalInterval(scope,version,journal,start,next,digest string,sourceRecordCount int)error{
 if scope==""||version!=usnOriginalVolumeVersion{
  return errors.New("original USN volume source version/scope mismatch")
 }
 if _,err:=strictScopedDecimal(journal);err!=nil{return fmt.Errorf("noncanonical original journal id: %w",err)}
 first,err:=strictScopedDecimal(start);if err!=nil{return err}
 end,err:=strictScopedDecimal(next);if err!=nil||end<=first{
  return errors.New("original USN source interval must advance")
 }
 sha,err:=hex.DecodeString(digest);if err!=nil||len(sha)!=32||strings.ToLower(digest)!=digest{
  return errors.New("original USN source SHA-256 not canonical lowercase hex")
 }
 if sourceRecordCount<0||sourceRecordCount>int(64<<20){
  return errors.New("original USN source count invalid")
 }
 return nil
}
func validateUSNVolumeHeader(scope string,p usnVolumeHeaderPayload)error{
 if p.CaptureScopeID!=scope{return errors.New("raw USN header source scope differs from signed envelope")}
 if err:=validateUSNOriginalVolumeScope(scope,p.VolumeIdentity);err!=nil{return err}
 if err:=validateOriginalInterval(scope,p.Version,p.JournalID,p.StartUSN,p.NextUSN,
  p.SourceBatchSHA256,p.SourceRecordCount);err!=nil{return err}
 if p.CollectionMethod!=records.WindowsUSNCollectionMethod{
  return errors.New("unreviewed original Windows USN collection method")
 }
 if _,err:=time.Parse(time.RFC3339Nano,p.ObservedAt);err!=nil{return err}
 return nil
}
func validateUSNVolumeChange(scope string,p usnVolumeChangePayload)error{
 if p.CaptureScopeID!=scope{return errors.New("raw USN event source scope differs from signed envelope")}
 if err:=validateOriginalInterval(scope,p.Version,p.JournalID,p.StartUSN,p.NextUSN,
  p.SourceBatchSHA256,p.SourceRecordCount);err!=nil{return err}
 if p.RecordOrdinal<0||p.RecordOrdinal>=p.SourceRecordCount{
  return errors.New("raw USN record ordinal out of original source bounds")
 }
 if err:=records.ValidateUSNChangeObservation(p.Change);err!=nil{return err}
 eventUSN,err:=strictScopedDecimal(p.Change.USN);if err!=nil{return err}
 first,_:=strictScopedDecimal(p.StartUSN)
 end,_:=strictScopedDecimal(p.NextUSN)
 if eventUSN<first||eventUSN>=end{
  return errors.New("raw Windows USN event is outside signed interval")
 }
 return nil
}
func projectUSNVolumeHeader(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,p usnVolumeHeaderPayload)error{
 if err:=validateUSNVolumeHeader(scope,p);err!=nil{return err}
 volumeID,err:=ensureNTFSVolume(ctx,tx,sourceID,p.VolumeIdentity)
 if err!=nil{return err}
 at,err:=time.Parse(time.RFC3339Nano,p.ObservedAt)
 if err!=nil{return err}
 digest,err:=hex.DecodeString(p.SourceBatchSHA256)
 if err!=nil{return err}
 _,err=tx.Exec(ctx,`
INSERT INTO fi.usn_volume_header
 (source_record_id,captured_at,collection_method,capture_scope_id,ntfs_volume_id,
  journal_id,start_usn,next_usn,source_batch_sha256,source_record_count)
VALUES ($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8::numeric,$9,$10)
`,sourceRecordID,at,p.CollectionMethod,scope,volumeID,
  p.JournalID,p.StartUSN,p.NextUSN,digest,p.SourceRecordCount)
 if err!=nil{return fmt.Errorf("insert original FI NTFS volume source: %w",err)}
 return nil
}
func projectUSNVolumeChange(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,p usnVolumeChangePayload)error{
 if err:=validateUSNVolumeChange(scope,p);err!=nil{return err}
 // Fast path retains original File IDs, not a guessed current file/parent.
 // A signed source header must already be accepted in original event order.
 digest,err:=hex.DecodeString(p.SourceBatchSHA256)
 if err!=nil{return err}
 var headerID int64
 var count int
 err=tx.QueryRow(ctx,`
SELECT h.source_record_id,h.source_record_count
FROM fi.usn_volume_header h
JOIN fi.ntfs_volume v ON v.ntfs_volume_id=h.ntfs_volume_id
WHERE v.source_id=$1 AND h.capture_scope_id=$2
  AND h.journal_id=$3::numeric AND h.start_usn=$4::numeric
  AND h.next_usn=$5::numeric AND h.source_batch_sha256=$6
`,sourceID,scope,p.JournalID,p.StartUSN,p.NextUSN,digest).Scan(&headerID,&count)
 if err!=nil{return fmt.Errorf("original unfiltered USN event missing exact earlier source header: %w",err)}
 if headerID<=0||count!=p.SourceRecordCount{
  return errors.New("raw Windows USN cardinality disagrees with signed header")
 }
 fileName,err:=base64.RawURLEncoding.DecodeString(p.Change.FileNameUTF16LEBase64URL)
 if err!=nil{return err}
 fileID,err:=strictScopedDecimal(p.Change.FileIdentity.FileReferenceNumber);if err!=nil{return err}
 fileSeq,err:=strictScopedDecimal(p.Change.FileIdentity.SequenceNumber);if err!=nil{return err}
 parentID,err:=strictScopedDecimal(p.Change.ParentIdentity.FileReferenceNumber);if err!=nil{return err}
 parentSeq,err:=strictScopedDecimal(p.Change.ParentIdentity.SequenceNumber);if err!=nil{return err}
 minor,err:=strictScopedDecimal(p.Change.MinorVersion);if err!=nil||minor>32767{return errors.New("invalid source USN minor version")}
 reason,err:=strictScopedDecimal(p.Change.ReasonRaw);if err!=nil||reason>4294967295{return errors.New("invalid original USN reason")}
 source,err:=strictScopedDecimal(p.Change.SourceInfoRaw);if err!=nil||source>4294967295{return errors.New("invalid original USN source info")}
 sec,err:=strictScopedDecimal(p.Change.SecurityID);if err!=nil||sec>4294967295{return errors.New("invalid original USN security id")}
 attrs,err:=strictScopedDecimal(p.Change.FileAttributesRaw);if err!=nil||attrs>4294967295{return errors.New("invalid original USN attributes")}
 at,err:=time.Parse(time.RFC3339Nano,p.Change.Timestamp);if err!=nil{return err}
 usn,err:=strconv.ParseUint(p.Change.USN,10,64);if err!=nil{return err}
 _,err=tx.Exec(ctx,`
INSERT INTO fi.usn_volume_change
 (source_record_id,header_source_record_id,change_ordinal,
  file_identity_method,file_reference_number,file_sequence_number,
  parent_identity_method,parent_reference_number,parent_sequence_number,
  usn,event_timestamp,major_version,minor_version,reason_raw,
  source_info_raw,security_id,file_attributes_raw,file_name_utf16le)
VALUES ($1,$2,$3,$4,$5::numeric,$6,$7,$8::numeric,$9,$10::numeric,
        $11,$12,$13,$14,$15,$16,$17,$18)
`,sourceRecordID,headerID,p.RecordOrdinal,
  p.Change.FileIdentity.MethodVersion,fileID,fileSeq,
  p.Change.ParentIdentity.MethodVersion,parentID,parentSeq,usn,at,
  2,minor,reason,source,sec,attrs,fileName)
 if err!=nil{return fmt.Errorf("insert exact original FI USN event %d: %w",p.RecordOrdinal,err)}
 return nil
}
