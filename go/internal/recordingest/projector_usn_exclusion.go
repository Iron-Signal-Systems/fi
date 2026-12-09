// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package recordingest

import (
    "context"
    "encoding/hex"
    "errors"
    "fmt"
    "strconv"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
)

// A signed exclusion receipt is an immutable, separately relationally
// verified original Windows source attestation, not recovered omitted bytes.
func projectUSNCustodyExclusion(
    ctx context.Context,tx pgx.Tx,sourceID string,
    sourceRecordID int64,scope string,r records.USNCustodyExclusionReceipt,
)error{
    if scope!=r.CaptureScopeID||sourceID==""||sourceRecordID<=0{
        return errors.New("FI USN exclusion scope/source/record identity mismatch")
    }
    if err:=records.ValidateUSNCustodyExclusionReceipt(r);err!=nil{return err}
    return projectValidatedUSNCustodyExclusion(ctx,tx,sourceID,sourceRecordID,scope,r)
}
func projectValidatedUSNCustodyExclusion(ctx context.Context,tx pgx.Tx,sourceID string,sourceRecordID int64,scope string,r records.USNCustodyExclusionReceipt)error{
    if scope!=r.CaptureScopeID||sourceID==""||sourceRecordID<=0{return errors.New("FI USN prepared exclusion identity mismatch")}
    if ctx==nil||tx==nil{return errors.New("FI USN exclusion requires owning SQL transaction")}
    volumeID,err:=ensureNTFSVolume(ctx,tx,sourceID,r.VolumeIdentity)
    if err!=nil{return err}
    observedAt,err:=time.Parse(time.RFC3339Nano,r.ObservedAt)
    if err!=nil{return err}
    original,_:=hex.DecodeString(r.OriginalReadSHA256)
    retained,_:=hex.DecodeString(r.RetainedBatchSHA256)
    omitted,_:=hex.DecodeString(r.ExcludedRecordsSHA256)
    var rootMethod,rootNumber,rootSequence,native,before,after any
    if r.Policy==records.USNCustodyExclusionVerified||r.Policy==records.USNCustodyExclusionMultiRoot||r.Policy==records.USNCustodyExclusionExpanded{
        rootMethod=r.CustodyRootIdentity.MethodVersion
        rootNumber=r.CustodyRootIdentity.FileReferenceNumber
        parsed,parseErr:=strconv.ParseInt(r.CustodyRootIdentity.SequenceNumber,10,32)
        if parseErr!=nil{return fmt.Errorf("FI custody root sequence: %w",parseErr)}
        rootSequence=parsed
        native,_=hex.DecodeString(r.NativeWitnessSHA256)
        before,_=hex.DecodeString(r.BeforeStateSHA256)
        after,_=hex.DecodeString(r.AfterStateSHA256)
    }
    // The modern canonical bulk path retains every receipt version.
    // Historical projectors keep the original INSERT and defaults.
    if b,ok:=ctx.Value(usnMetadataCopyContextKey{}).(*usnMetadataCopyState);ok&&b!=nil{
        journal,err:=scopedUSNNumeric(r.JournalID);if err!=nil{return err}
        start,err:=scopedUSNNumeric(r.StartUSN);if err!=nil{return err}
        next,err:=scopedUSNNumeric(r.NextUSN);if err!=nil{return err}
        var rootNumeric,poolMethod,poolNumeric,poolSequence any
        if rootNumber!=nil{
            value,err:=scopedUSNNumeric(rootNumber.(string));if err!=nil{return err}
            rootNumeric=value
        }
        if pool:=r.SenderPoolRootIdentity;pool!=nil{
            value,err:=scopedUSNNumeric(pool.FileReferenceNumber);if err!=nil{return err}
            sequence,err:=strconv.ParseInt(pool.SequenceNumber,10,32);if err!=nil{return err}
            poolMethod,poolNumeric,poolSequence=pool.MethodVersion,value,sequence
        }
        return b.add(ctx,tx,false,[]any{sourceRecordID,sourceID,observedAt,scope,volumeID,
            journal,start,next,original,retained,omitted,r.OriginalRecordCount,r.RetainedRecordCount,
            r.ExcludedRecordCount,r.Policy,rootMethod,rootNumeric,rootSequence,native,before,after,
            r.Version,poolMethod,poolNumeric,poolSequence})
    }
    // Legacy INSERT remains compatible with schema 0010 through 0012.
    // The v2 path requires 0013; a missing column or constraint fails
    // the owning transaction instead of losing the second root identity.
    if r.Policy==records.USNCustodyExclusionMultiRoot||r.Policy==records.USNCustodyExclusionExpanded{
        var poolMethod,poolNumber,poolSequence any
        if pool:=r.SenderPoolRootIdentity;pool!=nil{
            parsed,parseErr:=strconv.ParseInt(pool.SequenceNumber,10,32)
            if parseErr!=nil{return fmt.Errorf("FI sender pool root sequence: %w",parseErr)}
            poolMethod,poolNumber,poolSequence=pool.MethodVersion,pool.FileReferenceNumber,parsed
        }
        _,err=tx.Exec(ctx,`
INSERT INTO fi.usn_custody_exclusion (
 source_record_id,source_id,observed_at,capture_scope_id,ntfs_volume_id,
 journal_id,start_usn,next_usn,original_read_sha256,retained_batch_sha256,
 excluded_records_sha256,original_record_count,retained_record_count,
 excluded_record_count,policy,custody_root_identity_method,
 custody_root_file_reference_number,custody_root_file_sequence_number,
 native_witness_sha256,before_state_sha256,after_state_sha256,
 receipt_version,sender_pool_root_identity_method,
 sender_pool_root_file_reference_number,sender_pool_root_file_sequence_number
) VALUES (
 $1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8::numeric,$9,$10,
 $11,$12,$13,$14,$15,$16,$17::numeric,$18,$19,$20,$21,
 $22,$23,$24::numeric,$25
)`,sourceRecordID,sourceID,observedAt,scope,volumeID,r.JournalID,
        r.StartUSN,r.NextUSN,original,retained,omitted,
        r.OriginalRecordCount,r.RetainedRecordCount,r.ExcludedRecordCount,
        r.Policy,rootMethod,rootNumber,rootSequence,native,before,after,
        r.Version,poolMethod,poolNumber,poolSequence)
        if err!=nil{return fmt.Errorf("FI signed native custody exclusion SQL projection (requires 0013 for v2, 0014 for v3): %w",err)}
        return nil
    }
    _,err=tx.Exec(ctx,`
INSERT INTO fi.usn_custody_exclusion (
 source_record_id,source_id,observed_at,capture_scope_id,ntfs_volume_id,
 journal_id,start_usn,next_usn,original_read_sha256,retained_batch_sha256,
 excluded_records_sha256,original_record_count,retained_record_count,
 excluded_record_count,policy,custody_root_identity_method,
 custody_root_file_reference_number,custody_root_file_sequence_number,
 native_witness_sha256,before_state_sha256,after_state_sha256
) VALUES (
 $1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8::numeric,$9,$10,
 $11,$12,$13,$14,$15,$16,$17::numeric,$18,$19,$20,$21
)`,sourceRecordID,sourceID,observedAt,scope,volumeID,r.JournalID,
        r.StartUSN,r.NextUSN,original,retained,omitted,
        r.OriginalRecordCount,r.RetainedRecordCount,r.ExcludedRecordCount,
        r.Policy,rootMethod,rootNumber,rootSequence,native,before,after)
    if err!=nil{return fmt.Errorf("FI signed custody exclusion SQL projection: %w",err)}
    return nil
}
