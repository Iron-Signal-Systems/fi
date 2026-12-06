// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "context"
    "crypto/sha256"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "math/big"
    "strconv"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
    "github.com/jackc/pgx/v5/pgtype"
)

// This source-fact contract is intentionally separate from USNObjectObservation.
// It makes NO claim that the original NTFS object was re-opened or hashed.
// The same contract version belongs in the Windows-only producer branch.
const usnScopedCaptureVersion = "fi-usn-scoped-projection/1"

type usnScopedChangePayload struct {
    Source records.USNChangeObservation `json:"source"`
    Class string `json:"class"`
    Reason string `json:"reason"`
}

type usnScopedCapturePayload struct {
    Version string `json:"version"`
    CaptureScopeID string `json:"capture_scope_id"`
    GovernedScopeID string `json:"governed_scope_id"`
    RootIdentity records.NTFSObjectIdentity `json:"root_identity"`
    CapturedAt string `json:"captured_at"`
    CollectionMethod string `json:"collection_method"`
    JournalID string `json:"journal_id"`
    VolumeIdentity records.VolumeIdentity `json:"volume_identity"`
    StartUSN string `json:"start_usn"`
    NextUSN string `json:"next_usn"`
    SourceBatchSHA256 string `json:"source_batch_sha256"`
    SourceRecordCount int `json:"source_record_count"`
    IncludedRecordCount int `json:"included_record_count"`
    ProvenOutsideRecordCount int `json:"proven_outside_record_count"`
    UnresolvedRecordCount int `json:"unresolved_record_count"`
    GovernedRecordCount int `json:"governed_record_count"`
    Included []usnScopedChangePayload `json:"included"`
}

func strictScopedDecimal(value string) (uint64,error) {
    if value == "" || len(value)>1 && value[0]=='0' { return 0,errors.New("noncanonical USN decimal") }
    for _,c:=range value { if c<'0'||c>'9' {return 0,errors.New("invalid USN decimal")} }
    return strconv.ParseUint(value,10,64)
}

// The v1 scoped format does not admit any excluded records: a separate
// independently verifiable negative-proof ledger is a future acceptance gate.
func validateUSNScopedCapture(scopeID string, v usnScopedCapturePayload) error {
    if scopeID=="" || v.GovernedScopeID!=scopeID || v.Version!=usnScopedCaptureVersion ||
        len(v.CaptureScopeID)!=39 || !strings.HasPrefix(v.CaptureScopeID,"volume-") {
        return errors.New("FI scoped USN source/scope/version mismatch")
    }
    if _,err:=hex.DecodeString(v.CaptureScopeID[len("volume-"):]);err!=nil{
        return fmt.Errorf("invalid volume capture scope digest: %w",err)
    }
    if v.CollectionMethod!=records.WindowsUSNCollectionMethod {
        return errors.New("unsupported scoped USN collection method")
    }
    if err:=records.ValidateVolumeIdentity(v.VolumeIdentity);err!=nil{return err}
    canonicalVolume := "fi-volume-usn-capture/1\x00" + v.VolumeIdentity.MethodVersion + "\x00" +
        strings.ToLower(v.VolumeIdentity.VolumeGUID) + "\x00" + v.VolumeIdentity.VolumeSerial
    sum:=sha256.Sum256([]byte(canonicalVolume))
    if v.CaptureScopeID != "volume-"+hex.EncodeToString(sum[:16]){
        return errors.New("FI scoped capture identity does not match exact NTFS volume")
    }
    if err:=records.ValidateNTFSObjectIdentity(v.RootIdentity);err!=nil{return err}
    if _,err:=time.Parse(time.RFC3339Nano,v.CapturedAt);err!=nil{return fmt.Errorf("invalid capture timestamp: %w",err)}
    start,err:=strictScopedDecimal(v.StartUSN);if err!=nil{return err}
    end,err:=strictScopedDecimal(v.NextUSN);if err!=nil||end<=start{return errors.New("nonadvancing scoped USN range")}
    if _,err:=strictScopedDecimal(v.JournalID);err!=nil{return err}
    digest,err:=hex.DecodeString(v.SourceBatchSHA256)
    if err!=nil||len(digest)!=32{return errors.New("scoped source batch digest must be SHA-256")}
    if v.ProvenOutsideRecordCount!=0 || v.SourceRecordCount<0 || v.GovernedRecordCount<0 ||
        v.UnresolvedRecordCount<0 || v.IncludedRecordCount<0 ||
        v.IncludedRecordCount!=len(v.Included) ||
        v.SourceRecordCount!=v.IncludedRecordCount ||
        v.GovernedRecordCount+v.UnresolvedRecordCount!=v.IncludedRecordCount {
        return errors.New("FI scoped USN record conservation failed")
    }
    // Validate the original event contract and order once through
    // ValidateUSNReadBatch below. The classification pass only adds the
    // scoped-specific range and policy checks.
    var originalRecords []records.USNChangeObservation
    if len(v.Included)>0 {
        originalRecords=make([]records.USNChangeObservation,len(v.Included))
    }
    governed,unresolved:=0,0
    for i,entry:=range v.Included{
        originalRecords[i]=entry.Source
        pos,err:=strictScopedDecimal(entry.Source.USN)
        if err!=nil||pos<start||pos>=end{return fmt.Errorf("scoped source event %d outside original journal interval",i)}
        switch entry.Class{
        case "Governed": governed++
        case "Unresolved": unresolved++
        default: return fmt.Errorf("unsupported scoped event class at %d",i)
        }
        if len(entry.Reason)>1024{return errors.New("oversized scoped event reason")}
    }
    if governed!=v.GovernedRecordCount||unresolved!=v.UnresolvedRecordCount{
        return errors.New("scoped event classification count mismatch")
    }
    // The publisher claims this is the complete original volume-wide USN
    // batch. Since v1 forbids exclusions, rebuild the exact raw source
    // envelope and verify its SHA-256, rather than trusting only counters.
    // Original records are not deduplicated or re-observed.
    original:=records.USNReadBatch{
        ObservedAt:v.CapturedAt,
        CollectionMethod:v.CollectionMethod,
        ScopeID:v.CaptureScopeID,
        VolumeIdentity:v.VolumeIdentity,
        JournalID:v.JournalID,
        StartUSN:v.StartUSN,
        NextUSN:v.NextUSN,
        Records:originalRecords,
    }
    if err:=records.ValidateUSNReadBatch(original);err!=nil{
        return fmt.Errorf("invalid reconstructed raw USN source: %w",err)
    }
    originalJSON,err:=json.Marshal(original)
    if err!=nil{return fmt.Errorf("marshal reconstructed USN source: %w",err)}
    rawDigest:=sha256.Sum256(originalJSON)
    if hex.EncodeToString(rawDigest[:])!=v.SourceBatchSHA256{
        // The Windows USN reader can emit an empty non-nil records slice;
        // JSON encodes that as [] instead of null. Accept either encoding
        // only for zero-record batches; both represent zero source facts.
        if len(original.Records)!=0{
            return errors.New("FI scoped USN batch digest differs from original records")
        }
        original.Records=[]records.USNChangeObservation{}
        rawJSON,err:=json.Marshal(original)
        if err!=nil{return err}
        rawDigest=sha256.Sum256(rawJSON)
        if hex.EncodeToString(rawDigest[:])!=v.SourceBatchSHA256{
            return errors.New("FI scoped USN empty-batch digest differs from original source")
        }
    }
    return nil
}

// Collect the exact file/parent identities from a validated capture. Raw
// USNVolumeChange deliberately does not resolve these identities. The scoped
// classification uses relational IDs, so resolve its distinct keys in SQL
// batches, not one SELECT/INSERT pair per embedded event.
func scopedUSNIdentityInput(sourceID string, sourceRecordID int64, v usnScopedCapturePayload) ntfsIdentityPrefetchInput {
    objects := make([]records.NTFSObjectIdentity, 0, 1+2*len(v.Included))
    objects = append(objects, v.RootIdentity)
    for _, entry := range v.Included {
        objects = append(objects, entry.Source.FileIdentity, entry.Source.ParentIdentity)
    }
    return ntfsIdentityPrefetchInput{sourceID:sourceID, sourceRecordID:sourceRecordID, volume:v.VolumeIdentity, objects:objects}
}

// projectUSNScopedCapture inserts only original journal facts. A separate
// policy-driven FileObservation may be projected later, never synthesized here.
func projectUSNScopedCapture(ctx context.Context,tx pgx.Tx,sourceID string,sourceRecordID int64,scopeID string,v usnScopedCapturePayload) error{
    if ctx==nil||tx==nil||sourceID==""||sourceRecordID<=0{return errors.New("invalid USN scoped projection context")}
    if err:=validateUSNScopedCapture(scopeID,v);err!=nil{return err}
    // Standalone callers also use the set-based identity path. The C1
    // handoff prepares all of its captures together, below.
    if cache,_:=ctx.Value(ntfsObjectCacheContextKey{}).(*ntfsObjectCache);cache==nil{
        ctx=context.WithValue(ctx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
    }
    if cache,_:=ctx.Value(ntfsScopeIdentityCacheContextKey{}).(*ntfsScopeIdentityCache);cache==nil{
        ctx=context.WithValue(ctx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
    }
    if err:=prefetchNTFSIdentities(ctx,tx,[]ntfsIdentityPrefetchInput{scopedUSNIdentityInput(sourceID,sourceRecordID,v)});err!=nil{return err}
    return projectValidatedUSNScopedCapture(ctx,tx,sourceID,sourceRecordID,scopeID,v)
}

// The caller must validate the exact source digest and prefetch identities
// in the same SQL transaction. Never bypass source ordinal or FK checks.
type scopedUSNNormalizedProjectorKey struct{}
type scopedUSNNormalizedProjector func(context.Context,pgx.Tx,string,[]scopedUSNProjection,[]int64)error

type scopedUSNProjection struct {
    sourceRecordID int64
    scopeID string
    value usnScopedCapturePayload
}

func projectValidatedUSNScopedCapture(ctx context.Context,tx pgx.Tx,sourceID string,sourceRecordID int64,scopeID string,v usnScopedCapturePayload) error{
    return projectValidatedUSNScopedCaptures(ctx,tx,sourceID,[]scopedUSNProjection{{sourceRecordID:sourceRecordID,scopeID:scopeID,value:v}})
}

func scopedUSNNumeric(s string)(pgtype.Numeric,error){
    n,err:=strictScopedDecimal(s)
    if err!=nil{return pgtype.Numeric{},err}
    return pgtype.Numeric{Int:new(big.Int).SetUint64(n),Valid:true},nil
}

// Parents are COPYed once before their original child ordinals. Both
// COPY streams retain every source FK, classification and raw event field.
// Group only already validated, prefetched captures in one SQL transaction.
func projectValidatedUSNScopedCaptures(ctx context.Context,tx pgx.Tx,sourceID string,captures []scopedUSNProjection) error{
    if ctx==nil||tx==nil||sourceID==""||len(captures)==0||len(captures)>8192{
        return errors.New("invalid prepared USN scoped projection group")
    }
    parents:=make([][]any,0,len(captures))
    volumes:=make([]int64,len(captures))
    for i,capture:=range captures{
        v:=capture.value
        if capture.sourceRecordID<=0||capture.scopeID==""||capture.scopeID!=v.GovernedScopeID{
            return errors.New("invalid prepared USN scoped projection context")
        }
        volumeID,err:=ensureNTFSVolume(ctx,tx,sourceID,v.VolumeIdentity);if err!=nil{return err}
        rootID,err:=ensureNTFSObject(ctx,tx,volumeID,v.RootIdentity);if err!=nil{return err}
        capturedAt,err:=time.Parse(time.RFC3339Nano,v.CapturedAt);if err!=nil{return err}
        digest,err:=hex.DecodeString(v.SourceBatchSHA256);if err!=nil{return err}
        journal,err:=scopedUSNNumeric(v.JournalID);if err!=nil{return err}
        start,err:=scopedUSNNumeric(v.StartUSN);if err!=nil{return err}
        next,err:=scopedUSNNumeric(v.NextUSN);if err!=nil{return err}
        volumes[i]=volumeID
        parents=append(parents,[]any{
            capture.sourceRecordID,capturedAt,v.CollectionMethod,v.CaptureScopeID,capture.scopeID,
            volumeID,rootID,journal,start,next,digest,v.SourceRecordCount,
            v.IncludedRecordCount,v.GovernedRecordCount,v.UnresolvedRecordCount,v.ProvenOutsideRecordCount,
        })
    }
    n,err:=tx.CopyFrom(ctx,pgx.Identifier{"fi","usn_scoped_capture"},[]string{
        "source_record_id","captured_at","collection_method","capture_scope_id","governed_scope_id",
        "ntfs_volume_id","root_ntfs_object_id","journal_id","start_usn","next_usn",
        "source_batch_sha256","source_record_count","included_record_count","governed_record_count",
        "unresolved_record_count","proven_outside_record_count",
    },pgx.CopyFromRows(parents))
    if err!=nil{return fmt.Errorf("COPY FI scoped USN captures: %w",err)}
    if n!=int64(len(parents)){return errors.New("FI scoped USN COPY lost capture parent rows")}
    if project,ok:=ctx.Value(scopedUSNNormalizedProjectorKey{}).(scopedUSNNormalizedProjector);ok{
        return project(ctx,tx,sourceID,captures,volumes)
    }

    const maxRows=8192
    const maxBytes=8<<20
    columns:=[]string{
        "source_record_id","change_ordinal","file_ntfs_object_id",
        "parent_ntfs_object_id","usn","event_timestamp","major_version",
        "minor_version","scope_class","scope_reason","reason_raw",
        "source_info_raw","security_id","file_attributes_raw","file_name_utf16le",
    }
    rows:=make([]scopedUSNCopyRow,0,maxRows)
    rowBytes:=0
    flush:=func()error{
        if len(rows)==0{return nil}
        committed,e:=tx.CopyFrom(ctx,pgx.Identifier{"fi","usn_scoped_change"},columns,&scopedUSNCopySource{rows:rows})
        if e!=nil{return fmt.Errorf("COPY source-bound FI scoped USN events: %w",e)}
        if committed!=int64(len(rows)){return errors.New("FI scoped USN COPY lost original source-event rows")}
        clear(rows)
        rows=rows[:0]
        rowBytes=0
        return nil
    }
    for i,capture:=range captures{
        volumeID:=volumes[i]
        for index,entry:=range capture.value.Included{
            fileID,err:=ensureNTFSObject(ctx,tx,volumeID,entry.Source.FileIdentity);if err!=nil{return err}
            parentID,err:=ensureNTFSObject(ctx,tx,volumeID,entry.Source.ParentIdentity);if err!=nil{return err}
            timestamp,err:=time.Parse(time.RFC3339Nano,entry.Source.Timestamp);if err!=nil{return err}
            filename,err:=base64.RawURLEncoding.DecodeString(entry.Source.FileNameUTF16LEBase64URL);if err!=nil{return err}
            usn,err:=strictScopedDecimal(entry.Source.USN);if err!=nil{return err}
            minor,err:=strconv.ParseUint(entry.Source.MinorVersion,10,15);if err!=nil{return err}
            reason,err:=strconv.ParseUint(entry.Source.ReasonRaw,10,32);if err!=nil{return err}
            sourceInfo,err:=strconv.ParseUint(entry.Source.SourceInfoRaw,10,32);if err!=nil{return err}
            security,err:=strconv.ParseUint(entry.Source.SecurityID,10,32);if err!=nil{return err}
            attributes,err:=strconv.ParseUint(entry.Source.FileAttributesRaw,10,32);if err!=nil{return err}
            // Bound the retained native row values, filename and strings.
            // No per-event interface vector or arbitrary precision allocation.
            size:=256+len(filename)+len(entry.Class)+len(entry.Reason)
            if len(rows)>0&&(len(rows)>=maxRows||rowBytes+size>maxBytes){
                if err:=flush();err!=nil{return err}
            }
            rows=append(rows,scopedUSNCopyRow{
                sourceRecordID:capture.sourceRecordID,ordinal:index+1,fileID:fileID,parentID:parentID,
                usn:usn,timestamp:timestamp,minor:int16(minor),class:entry.Class,scopeReason:entry.Reason,
                reason:int64(reason),sourceInfo:int64(sourceInfo),security:int64(security),
                attributes:int64(attributes),filename:filename,
            })
            rowBytes+=size
        }
    }
    return flush()
}

// The COPY cursor owns its mutable numeric and column vector. pgx consumes
// each Values result before advancing. No per-event []any or big.Int is
// retained, and neither the signed capture ordinal nor any field changes.
type scopedUSNCopyRow struct {
    sourceRecordID, fileID, parentID int64
    ordinal int
    usn uint64
    timestamp time.Time
    minor int16
    class,scopeReason string
    reason,sourceInfo,security,attributes int64
    filename []byte
}
type scopedUSNCopySource struct {
    rows []scopedUSNCopyRow
    index int
    ready bool
    values [15]any
    number big.Int
}
func(s *scopedUSNCopySource)Next()bool{
    s.ready=false
    if s.index>=len(s.rows){return false}
    r:=&s.rows[s.index]
    s.number.SetUint64(r.usn)
    s.values=[15]any{r.sourceRecordID,r.ordinal,r.fileID,r.parentID,
        pgtype.Numeric{Int:&s.number,Valid:true},r.timestamp,int16(2),r.minor,
        r.class,r.scopeReason,r.reason,r.sourceInfo,r.security,r.attributes,r.filename}
    s.index++
    s.ready=true
    return true
}
func(s *scopedUSNCopySource)Values()([]any,error){
    if !s.ready{return nil,errors.New("FI scoped USN COPY: no active row")}
    return s.values[:],nil
}
func(s *scopedUSNCopySource)Err()error{return nil}
