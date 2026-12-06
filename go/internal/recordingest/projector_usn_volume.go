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
 if scope==""||(version!=usnOriginalVolumeVersion && version!=USNVolumeWithExclusionsVersion){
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
 return projectValidatedUSNVolumeHeader(ctx,tx,sourceID,sourceRecordID,scope,p)
}
func projectValidatedUSNVolumeHeader(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,p usnVolumeHeaderPayload)error{
 if sourceRecordID<=0||sourceID==""||scope==""||p.CaptureScopeID!=scope{return errors.New("FI USN: prepared header identity mismatch")}
 volumeID,err:=ensureNTFSVolume(ctx,tx,sourceID,p.VolumeIdentity)
 if err!=nil{return err}
 at,err:=time.Parse(time.RFC3339Nano,p.ObservedAt)
 if err!=nil{return err}
 digest,err:=hex.DecodeString(p.SourceBatchSHA256)
 if err!=nil{return err}
 if b,ok:=ctx.Value(usnMetadataCopyContextKey{}).(*usnMetadataCopyState);ok&&b!=nil{
  journal,err:=scopedUSNNumeric(p.JournalID);if err!=nil{return err}
  start,err:=scopedUSNNumeric(p.StartUSN);if err!=nil{return err}
  next,err:=scopedUSNNumeric(p.NextUSN);if err!=nil{return err}
  return b.add(ctx,tx,true,[]any{sourceRecordID,sourceID,at,p.CollectionMethod,scope,volumeID,
   journal,start,next,digest,p.SourceRecordCount,p.Version})
 }
 _,err=tx.Exec(ctx,`
INSERT INTO fi.usn_volume_header
 (source_record_id,source_id,captured_at,collection_method,capture_scope_id,ntfs_volume_id,
  journal_id,start_usn,next_usn,source_batch_sha256,source_record_count,source_contract_version)
VALUES ($1,$2,$3,$4,$5,$6,$7::numeric,$8::numeric,$9::numeric,$10,$11,$12)
`,sourceRecordID,sourceID,at,p.CollectionMethod,scope,volumeID,
  p.JournalID,p.StartUSN,p.NextUSN,digest,p.SourceRecordCount,p.Version)
 if err!=nil{return fmt.Errorf("insert original FI NTFS volume source: %w",err)}
 return nil
}
func projectUSNVolumeChange(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,p usnVolumeChangePayload)error{
 if err:=validateUSNVolumeChange(scope,p);err!=nil{return err}
 return projectValidatedUSNVolumeChange(ctx,tx,sourceID,sourceRecordID,scope,p)
}
// Convert validated source fields into native SQL values in a CPU worker.
// SQL projection only binds the owning signed source FK and copies values.
func prepareUSNVolumeNative(p usnVolumeChangePayload)(usnVolumeChangeCopyCandidate,error){
 var empty usnVolumeChangeCopyCandidate
 digest,err:=hex.DecodeString(p.SourceBatchSHA256)
 if err!=nil{return empty,err}
 fileName,err:=base64.RawURLEncoding.DecodeString(p.Change.FileNameUTF16LEBase64URL)
 if err!=nil{return empty,err}
 fileID,err:=strictScopedDecimal(p.Change.FileIdentity.FileReferenceNumber);if err!=nil{return empty,err}
 fileSeq,err:=strictScopedDecimal(p.Change.FileIdentity.SequenceNumber);if err!=nil{return empty,err}
 parentID,err:=strictScopedDecimal(p.Change.ParentIdentity.FileReferenceNumber);if err!=nil{return empty,err}
 parentSeq,err:=strictScopedDecimal(p.Change.ParentIdentity.SequenceNumber);if err!=nil{return empty,err}
 minor,err:=strictScopedDecimal(p.Change.MinorVersion);if err!=nil||minor>32767{return empty,errors.New("invalid source USN minor version")}
 reason,err:=strictScopedDecimal(p.Change.ReasonRaw);if err!=nil||reason>4294967295{return empty,errors.New("invalid original USN reason")}
 source,err:=strictScopedDecimal(p.Change.SourceInfoRaw);if err!=nil||source>4294967295{return empty,errors.New("invalid original USN source info")}
 sec,err:=strictScopedDecimal(p.Change.SecurityID);if err!=nil||sec>4294967295{return empty,errors.New("invalid original USN security id")}
 attrs,err:=strictScopedDecimal(p.Change.FileAttributesRaw);if err!=nil||attrs>4294967295{return empty,errors.New("invalid original USN attributes")}
 at,err:=time.Parse(time.RFC3339Nano,p.Change.Timestamp);if err!=nil{return empty,err}
 usn,err:=strconv.ParseUint(p.Change.USN,10,64);if err!=nil{return empty,err}
 journal,err:=strictScopedDecimal(p.JournalID);if err!=nil{return empty,err}
 start,err:=strictScopedDecimal(p.StartUSN);if err!=nil{return empty,err}
 next,err:=strictScopedDecimal(p.NextUSN);if err!=nil{return empty,err}
 return usnVolumeChangeCopyCandidate{
  scope:p.CaptureScopeID,payload:p,digest:digest,fileName:fileName,
  fileID:fileID,fileSequence:fileSeq,parentID:parentID,parentSequence:parentSeq,
  minor:minor,reason:reason,sourceInfo:source,securityID:sec,attributes:attrs,usn:usn,
  observedAt:at,journal:journal,start:start,next:next,nativeInterval:true,
 },nil
}
func projectValidatedUSNVolumeChange(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,p usnVolumeChangePayload)error{
 c,err:=prepareUSNVolumeNative(p)
 if err!=nil{return err}
 return projectNativeUSNVolumeChange(ctx,tx,sourceID,sourceRecordID,scope,c)
}
func projectNativeUSNVolumeChange(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,c usnVolumeChangeCopyCandidate)error{
 if ctx==nil||tx==nil||sourceRecordID<=0||sourceID==""||scope==""||
    c.scope!=scope||c.payload.CaptureScopeID!=scope||!c.nativeInterval{
  return errors.New("FI USN: prepared event identity mismatch")
 }
 c.sourceRecordID,c.sourceID=sourceRecordID,sourceID
 // Raw changes remain independent of earlier or later signed headers.
 if state,ok:=ctx.Value(usnVolumeChangeCopyContextKey{}).(*usnVolumeChangeCopyState);ok&&state!=nil{
  return state.add(ctx,tx,c)
 }
 p:=c.payload
 _,err:=tx.Exec(ctx,`
INSERT INTO fi.usn_volume_change
 (source_record_id,source_id,capture_scope_id,journal_id,start_usn,next_usn,
  source_batch_sha256,source_record_count,change_ordinal,
  file_identity_method,file_reference_number,file_sequence_number,
  parent_identity_method,parent_reference_number,parent_sequence_number,
  usn,event_timestamp,major_version,minor_version,reason_raw,
  source_info_raw,security_id,file_attributes_raw,file_name_utf16le)
VALUES ($1,$2,$3,$4::numeric,$5::numeric,$6::numeric,$7,$8,$9,
        $10,$11::numeric,$12,$13,$14::numeric,$15,
        $16::numeric,$17,$18,$19,$20,$21,$22,$23,$24)
`,sourceRecordID,sourceID,scope,p.JournalID,p.StartUSN,p.NextUSN,
  c.digest,p.SourceRecordCount,p.RecordOrdinal,
  p.Change.FileIdentity.MethodVersion,c.fileID,c.fileSequence,
  p.Change.ParentIdentity.MethodVersion,c.parentID,c.parentSequence,c.usn,c.observedAt,
  2,c.minor,c.reason,c.sourceInfo,c.securityID,c.attributes,c.fileName)
 if err!=nil{return fmt.Errorf("insert exact original FI USN event %d: %w",p.RecordOrdinal,err)}
 return nil
}
