//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "bytes"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "io"
    "strconv"
    "time"
)

func prepareASA1BaselineSupport(s *SourceRecord)error{
    scope:=s.Record.ScopeID
    switch s.Record.RecordKind{
    case "ServerBaselineObservation":
        p:=s.privateC1ValidatedBaseline
        if p==nil{return errors.New("ASA-1 B baseline: missing native validated original")}
        if p.SourceVolumeScopeID!=scope{return errors.New("ASA-1 B baseline: original scope changed")}
        // Serialize exactly once for A's existing JSONB COPY and B's
        // independent structural commitment. No second signed decode.
        var err error
        p.preparedNTFSJSON,err=json.Marshal(p.Evidence.NTFS);if err!=nil{return err}
        p.preparedHashesJSON,err=json.Marshal(p.Evidence.ContentHashes);if err!=nil{return err}
    case "ServerBaselineCollectionError":
        var p serverBaselineCollectionErrorPayload
        if err:=decodeStrictPayload(s.Record.Payload,&p);err!=nil{return err}
        if err:=validateServerBaselineCollectionError(scope,p);err!=nil{return err}
        s.privateASA1Support=&p
    case "ServerBaselineReceipt":
        var p serverBaselinePublicationPayload
        if err:=decodeStrictPayload(s.Record.Payload,&p);err!=nil{return err}
        v,d,c,err:=validateServerBaselineReceipt(scope,p);if err!=nil{return err}
        s.privateASA1Support=&asa1ValidatedBaselineReceipt{publication:p,sealed:v,digest:d,catalog:c}
    default:return errors.New("ASA-1 B baseline: unexpected kind")
    }
    return nil
}

// JSONB changes object key order and whitespace. Compare the whole JSON
// value with deterministic key ordering and lossless number text, including
// unknown keys, omitted vs null, array ordering, and every nested value.
// UseNumber avoids float64 loss in receipt counters above 2^53.
// This is structural canonicalization of already-serialized evidence,
// not validation or another decode of the signed source payload.
func asa1BaselineJSONDigest(raw []byte)(string,error){
    decoder:=json.NewDecoder(bytes.NewReader(raw));decoder.UseNumber()
    var value any
    if err:=decoder.Decode(&value);err!=nil{return "",err}
    var extra any
    if err:=decoder.Decode(&extra);err!=io.EOF{return "",errors.New("ASA-1 B baseline: extra JSON value")}
    canonical,err:=json.Marshal(value);if err!=nil{return "",err}
    h:=sha256.Sum256(canonical)
    return hex.EncodeToString(h[:]),nil
}
func asa1BaselineTime(s string)(*string,error){
    t,err:=time.Parse(time.RFC3339Nano,s);if err!=nil{return nil,err}
    return asa1FilePresent(strconv.FormatInt(t.UnixMicro(),10)),nil
}
func(a *asa1SupportAccumulator)addBaseline(r rollingPreparedRecord)error{
    p:=asa1FilePresent
    num:=func(n int64)*string{return p(strconv.FormatInt(n,10))}
    scope:=r.source.Record.ScopeID
    switch r.source.Record.RecordKind{
    case "ServerBaselineObservation":
        v:=r.source.privateC1ValidatedBaseline
        if v==nil||v.SourceVolumeScopeID!=scope||len(v.preparedNTFSJSON)==0||len(v.preparedHashesJSON)==0{return errors.New("ASA-1 B baseline observation: missing original")}
        e:=v.Evidence.NTFS
        at,err:=asa1BaselineTime(e.ObservedAt);if err!=nil{return err}
        nd,err:=asa1BaselineJSONDigest(v.preparedNTFSJSON);if err!=nil{return err}
        hd,err:=asa1BaselineJSONDigest(v.preparedHashesJSON);if err!=nil{return err}
        a.row(asa1SupportBaselineObservation,r,0,p(a.source),p("true"),p(v.RunID),p(scope),p(v.Root),
            p(e.VolumeIdentity.MethodVersion),p(e.VolumeIdentity.VolumeGUID),p(e.VolumeIdentity.VolumeSerial),
            p(e.ObjectIdentity.MethodVersion),p(e.ObjectIdentity.FileReferenceNumber),p(e.ObjectIdentity.SequenceNumber),
            at,p(string(e.ObservationStatus)),p(nd),p(hd))
    case "ServerBaselineCollectionError":
        v,ok:=r.source.privateASA1Support.(*serverBaselineCollectionErrorPayload)
        if !ok||v==nil||v.SourceVolumeScopeID!=scope{return errors.New("ASA-1 B baseline error: missing original")}
        at,err:=asa1BaselineTime(v.ObservedAt);if err!=nil{return err}
        a.row(asa1SupportBaselineError,r,0,p("true"),p(v.RunID),p(scope),p(v.Root),at,p(v.Error.PathDisplay),p(v.Error.PathUTF16LEBase64URL),p(v.Error.Error))
    case "ServerBaselineReceipt":
        v,ok:=r.source.privateASA1Support.(*asa1ValidatedBaselineReceipt)
        if !ok||v==nil||v.sealed.Attempt.Source.CaptureScopeID!=scope{return errors.New("ASA-1 B baseline receipt: missing original")}
        s:=v.sealed
        start,err:=asa1BaselineTime(s.Attempt.StartedUTC);if err!=nil{return err}
        end,err:=asa1BaselineTime(s.FinishedUTC);if err!=nil{return err}
        d,err:=asa1BaselineJSONDigest(v.publication.Receipt);if err!=nil{return err}
        a.row(asa1SupportBaselineReceipt,r,0,p(a.source),p("true"),p(scope),p(s.Attempt.RunID),p(s.Attempt.Source.Root),p(hex.EncodeToString(v.digest)),
            start,end,p(s.Outcome),asa1SupportBool(s.NotPointInTimeSnapshot),num(s.FileObservations),num(s.IncompleteObservations),num(s.CollectionErrors),num(s.HashErrors),
            num(s.TasksProcessed),num(s.VerifiedBatches),p(hex.EncodeToString(v.catalog)),p(s.ManifestCatalogPath),num(s.JournalTaskHead),num(s.JournalTaskTail),p(d))
    default:return errors.New("ASA-1 B baseline: unexpected source kind")
    }
    return nil
}
const asa1BaselineObservationSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
 v.source_id,coalesce(x.source_volume_scope_id=sr.scope_id AND o.ntfs_volume_id=v.ntfs_volume_id,false)::text,
 x.run_id,x.source_volume_scope_id,x.root_path,
 v.identity_method_version,v.volume_guid,v.volume_serial::text,
 o.identity_method_version,o.file_reference_number::text,o.sequence_number::text,
 ((extract(epoch FROM x.observed_at)*1000000)::bigint)::text,x.observation_status,
 x.ntfs_evidence::text,x.content_hash_evidence::text
FROM fi.source_record sr JOIN fi.server_baseline_observation x USING(source_record_id)
LEFT JOIN fi.ntfs_volume v ON v.ntfs_volume_id=x.ntfs_volume_id
LEFT JOIN fi.ntfs_object o ON o.ntfs_object_id=x.ntfs_object_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`
const asa1BaselineErrorSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
 (x.source_volume_scope_id=sr.scope_id)::text,x.run_id,x.source_volume_scope_id,x.root_path,
 ((extract(epoch FROM x.observed_at)*1000000)::bigint)::text,x.path_display,
 translate(encode(x.path_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.error_text
FROM fi.source_record sr JOIN fi.server_baseline_collection_error x USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`
const asa1BaselineReceiptSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
 x.source_id,(x.source_volume_scope_id=sr.scope_id)::text,x.source_volume_scope_id,x.run_id,x.root_path,encode(x.receipt_sha256,'hex'),
 ((extract(epoch FROM x.started_utc)*1000000)::bigint)::text,((extract(epoch FROM x.finished_utc)*1000000)::bigint)::text,
 x.outcome,x.not_point_in_time_snapshot::text,x.file_observations::text,x.incomplete_observations::text,x.collection_errors::text,x.hash_errors::text,
 x.tasks_processed::text,x.verified_batches::text,encode(x.manifest_catalog_sha256,'hex'),x.manifest_catalog_path,
 x.journal_task_head::text,x.journal_task_tail::text,x.original_receipt::text
FROM fi.source_record sr JOIN fi.server_baseline_receipt x USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`
func asa1NormalizeBaselineReadback(domain string,fields []*string)error{
    var indexes []int
    switch domain{
    case "server-baseline-observation":indexes=[]int{13,14}
    case "server-baseline-receipt":indexes=[]int{20}
    default:return nil
    }
    for _,i:=range indexes{
        if i>=len(fields)||fields[i]==nil{return errors.New("ASA-1 B baseline: missing JSON evidence")}
        d,err:=asa1BaselineJSONDigest([]byte(*fields[i]));if err!=nil{return err}
        fields[i]=asa1FilePresent(d)
    }
    return nil
}
