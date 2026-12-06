//go:build fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "context"
    "crypto/sha256"
    "encoding/json"
    "fmt"
    "testing"
    "time"

    "github.com/jackc/pgx/v5"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// On REAL disposable PostgreSQL 18, project an independently scheduled
// Windows-style missing File-ID outcome against the exact original signed
// volume source, then independently reject forged trigger/source/NTFS status.
// All added records live under a SAVEPOINT and are rolled back.
func proveSelectiveUSNPostgres18Outcome(
    t *testing.T,ctx context.Context,tx pgx.Tx,
    signedGenerationID int64,originalRecordID int64,
) {
    t.Helper()
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_observation_proof");err!=nil{t.Fatal(err)}
    defer func(){
        if _,err:=tx.Exec(context.Background(),"ROLLBACK TO SAVEPOINT fi_selective_observation_proof");err!=nil{
            t.Fatal("disposable PostgreSQL18 selective outcome savepoint: ",err)
        }
    }()
    // The independent Windows observer publishes LATER than raw capture,
    // commonly in a separate signed generation. This disposable relational
    // fixture models two distinct generations; cryptographic signed intake
    // is proved by the separate receiver/C1 acceptance tests.
    // PostgreSQL must link these only when the source identity agrees.
    var sourceID string
    if err:=tx.QueryRow(ctx,`
SELECT g.source_id
FROM fi.source_record sr
JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
JOIN fi.recorded_generation g ON g.recorded_generation_id=sb.recorded_generation_id
WHERE sr.source_record_id=$1 AND g.recorded_generation_id=$2
`,originalRecordID,signedGenerationID).Scan(&sourceID);err!=nil{t.Fatal(err)}
    secondDigest:=sha256.Sum256([]byte("fi distinct signed NTFS observation generation"))
    var observationGenerationID int64
    if err:=tx.QueryRow(ctx,`
INSERT INTO fi.recorded_generation (
 receipt_version,descriptor_version,source_id,generation_id,
 canonical_version,data_encoding,artifact_count,source_bytes,
 canonical_bytes,canonical_sha256,encoded_data_bytes,encoded_data_sha256,
 metadata_bytes,metadata_sha256,transfer_bytes,transfer_sha256,
 batch_count,data_bytes,record_count,receipt_bytes,receipt_sha256,ingest_version)
VALUES ('ci/1','ci/1',$1,'ci-disposable-usn-later-observation',
 'fi-canonical/0.1','none',2,512,
 512,$2,512,$2,120,$2,640,$2,
 1,512,1,120,$2,'ci-only')
RETURNING recorded_generation_id
`,sourceID,secondDigest[:]).Scan(&observationGenerationID);err!=nil{t.Fatal(err)}
    var batchID int64
    if err:=tx.QueryRow(ctx,`
INSERT INTO fi.source_batch (
 recorded_generation_id,manifest_artifact_name,data_artifact_name,manifest_version,
 batch_id,target_batch_size,record_count,data_bytes,data_sha256,data_file,
 collector_executable_path,collector_executable_sha256,created_at,completed_at,
 manifest_bytes,manifest_sha256)
VALUES ($1,'ci-usn-later.manifest.json','ci-usn-later.jsonl','fi-spool-manifest/0.1',
 'ci-usn-later',512,1,512,$2,'ci-usn-later.jsonl',
 'CI-FICollector.exe',$2,$3,$3,120,$2)
RETURNING source_batch_id
`,observationGenerationID,secondDigest[:],time.Now().UTC()).Scan(&batchID);err!=nil{t.Fatal(err)}
    payload:=testUSNSelectiveSourceOutcome()
    payload.TriggerUSNs=[]string{payload.TriggerUSNs[0],payload.TriggerUSNs[0]}
    // Build volume-header and event projections in the disposable fixture.
    // The observer is bound only to retained volume evidence.
    fixture:=testUSNScopedCapturePayload()
    rawDigest:=sha256.Sum256([]byte("fi disposable retained volume interval"))
    payload.SourceBatchSHA256=fmt.Sprintf("%x",rawDigest)
    // Separate raw generation with its own exact three-row ledger.
    var rawGenerationID,originalBatchID int64
    if err:=tx.QueryRow(ctx,`
INSERT INTO fi.recorded_generation (
 receipt_version,descriptor_version,source_id,generation_id,
 canonical_version,data_encoding,artifact_count,source_bytes,
 canonical_bytes,canonical_sha256,encoded_data_bytes,encoded_data_sha256,
 metadata_bytes,metadata_sha256,transfer_bytes,transfer_sha256,
 batch_count,data_bytes,record_count,receipt_bytes,receipt_sha256,ingest_version)
VALUES ('ci/1','ci/1',$1,'ci-disposable-usn-volume-origin',
 'fi-canonical/0.1','none',2,1536,1536,$2,1536,$2,120,$2,1656,$2,
 1,1536,3,120,$2,'ci-only') RETURNING recorded_generation_id
`,sourceID,rawDigest[:]).Scan(&rawGenerationID);err!=nil{t.Fatal(err)}
    if err:=tx.QueryRow(ctx,`
INSERT INTO fi.source_batch (
 recorded_generation_id,manifest_artifact_name,data_artifact_name,manifest_version,
 batch_id,target_batch_size,record_count,data_bytes,data_sha256,data_file,
 collector_executable_path,collector_executable_sha256,created_at,completed_at,
 manifest_bytes,manifest_sha256)
VALUES ($1,'ci-usn-volume.manifest.json','ci-usn-volume.jsonl','fi-spool-manifest/0.1',
 'ci-usn-volume',1536,3,1536,$2,'ci-usn-volume.jsonl',
 'CI-FICollector.exe',$2,$3,$3,120,$2) RETURNING source_batch_id
`,rawGenerationID,rawDigest[:],time.Now().UTC()).Scan(&originalBatchID);err!=nil{t.Fatal(err)}
    insertRaw:=func(kind string,ordinal int64)int64{
        var id int64
        if err:=tx.QueryRow(ctx,`
INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,
 written_at,record_bytes,record_sha256,ingest_version)
VALUES ($1,$2,$3,$4,$5,$6,512,$7,$8) RETURNING source_record_id
`,originalBatchID,ordinal,SpoolRecordVersion,kind,payload.CaptureScopeID,time.Now().UTC(),rawDigest[:],IngestVersion).Scan(&id);err!=nil{t.Fatal(err)}
        return id
    }
    header:=usnVolumeHeaderPayload{Version:usnOriginalVolumeVersion,ObservedAt:payload.ObservedAt,
        CollectionMethod:"WindowsNTFSUSNJournalV0",CaptureScopeID:payload.CaptureScopeID,
        JournalID:payload.JournalID,VolumeIdentity:payload.VolumeIdentity,
        StartUSN:payload.StartUSN,NextUSN:payload.NextUSN,SourceBatchSHA256:payload.SourceBatchSHA256,SourceRecordCount:2}
    headerID:=insertRaw("USNVolumeHeader",1)
    if err:=projectUSNVolumeHeader(ctx,tx,sourceID,headerID,payload.CaptureScopeID,header);err!=nil{t.Fatal(err)}
    for i:=0;i<2;i++{
        change:=usnVolumeChangePayload{Version:header.Version,CaptureScopeID:header.CaptureScopeID,
            JournalID:header.JournalID,StartUSN:header.StartUSN,NextUSN:header.NextUSN,
            SourceBatchSHA256:header.SourceBatchSHA256,SourceRecordCount:2,RecordOrdinal:i,Change:fixture.Included[0].Source}
        if err:=projectUSNVolumeChange(ctx,tx,sourceID,insertRaw("USNVolumeChange",2+int64(i)),payload.CaptureScopeID,change);err!=nil{t.Fatal(err)}
    }
    demand:=c1V1Demand{interval:c1V1SelectiveInterval(payload),volume:payload.VolumeIdentity,
        identity:payload.FileIdentity,triggers:[]string{payload.TriggerUSNs[0]},
        counts:map[string]int64{payload.TriggerUSNs[0]:2}}
    prior,err:=c1V1AcceptedProof(ctx,tx,sourceID,demand)
    if err!=nil{t.Fatalf("real PG18 preadmission read: %v",err)}
    if ready,_,e:=c1V1Decide(demand,prior,c1V1Proof{});e!=nil||ready{
        t.Fatalf("unaccepted external raw evidence admitted: %t %v",ready,e)
    }
    if _,err:=tx.Exec(ctx,`
INSERT INTO fi.ingest_journal(attempt_id,event_sequence,source_id,generation_id,transfer_sha256,
 outcome,stage,records_seen,records_committed,ingest_version)
VALUES ('ci-v1-volume-accepted',1,$1,'ci-disposable-usn-volume-origin',$2,
 'Accepted','GenerationAccepted',3,3,'ci-only')
`,sourceID,rawDigest[:]);err!=nil{t.Fatal(err)}
    accepted,err:=c1V1AcceptedProof(ctx,tx,sourceID,demand)
    if err!=nil{t.Fatalf("real PG18 accepted-origin read: %v",err)}
    if ready,local,e:=c1V1Decide(demand,accepted,c1V1Proof{});e!=nil||!ready||local{
        t.Fatalf("accepted external raw evidence not admitted: %t %t %v",ready,local,e)
    }
    // An interval with several observations must count original occurrences
    // once, while proving each distinct requested File-ID/USN independently.
    absent:=demand
    absent.identity.FileReferenceNumber="0"
    combined,err:=c1V1AcceptedIntervalProof(ctx,tx,sourceID,[]c1V1Demand{demand,demand,absent})
    if err!=nil{t.Fatalf("real PG18 grouped admission: %v",err)}
    if combined.events!=accepted.events||combined.headers!=accepted.headers||
        combined.triggers[c1V1Event{demand.identity,demand.triggers[0]}]!=2||
        combined.triggers[c1V1Event{absent.identity,absent.triggers[0]}]!=0{
        t.Fatalf("grouped proof changed original counts: %+v",combined)
    }
    if ready,_,e:=c1V1Decide(absent,combined,c1V1Proof{});ready||e==nil{
        t.Fatalf("grouped proof admitted absent File-ID: %t %v",ready,e)
    }
    digest:=sha256.Sum256([]byte("fi real postgres18 independently observed outcome fixture"))
    var observedRecordID int64
    err=tx.QueryRow(ctx,`
INSERT INTO fi.source_record(
 source_batch_id,record_ordinal,version,record_kind,scope_id,
 written_at,record_bytes,record_sha256,ingest_version)
VALUES ($1,1,$2,'USNSelectiveObservation',$3,$4,512,$5,$6)
RETURNING source_record_id
`,batchID,SpoolRecordVersion,payload.GovernedScopeID,time.Now().UTC(),
        digest[:],IngestVersion).Scan(&observedRecordID)
    if err!=nil{t.Fatalf("create disposable signed selective source: %v",err)}

    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_wrong_digest");err!=nil{t.Fatal(err)}
    wrong:=payload
    wrong.SourceBatchSHA256=fmt.Sprintf("%x",secondDigest)
    if err:=projectUSNSelectiveObservation(ctx,tx,sourceID,observedRecordID,wrong.GovernedScopeID,wrong);err==nil{
        t.Fatal("v1 A accepted selective observation without exact volume digest")
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_wrong_digest");err!=nil{t.Fatal(err)}
    // Use the common production-shaped File fixture and bind its current
    // snapshot to the exact original USN volume/root/File-ID. Exercise the
    // native bulk path before restoring the original unavailable fixture.
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_observed_bulk");err!=nil{t.Fatal(err)}
    file,err:=backlogFileObservation(1,payload.ObservedAt)
    if err!=nil{t.Fatal(err)}
    file.NTFS.VolumeIdentity=payload.VolumeIdentity
    file.NTFS.ObjectIdentity=payload.FileIdentity
    file.NTFS.GovernedRoot.ScopeID=payload.GovernedScopeID
    file.NTFS.GovernedRoot.VolumeIdentity=payload.VolumeIdentity
    file.NTFS.GovernedRoot.ObjectIdentity=payload.RootIdentity
    file.NTFS.ParentBinding.ObjectIdentity=&file.NTFS.GovernedRoot.ObjectIdentity
    observed:=payload
    observed.Status="Observed"
    observed.ReasonCode=""
    observed.NTFS=&file.NTFS
    observed.ContentHashes=&file.ContentHashes
    bulk:=newFileObservationBulkState()
    bulkCtx:=context.WithValue(ctx,fileObservationBulkContextKey{},bulk)
    bulkCtx=context.WithValue(bulkCtx,fileObservationBulkBytesContextKey{},4096)
    bulkCtx=context.WithValue(bulkCtx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
    bulkCtx=context.WithValue(bulkCtx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
    rawObserved,err:=json.Marshal(observed)
    if err!=nil{t.Fatal(err)}
    rawUnavailable,err:=json.Marshal(payload)
    if err!=nil{t.Fatal(err)}
    rows:=[]privateP6Record{
        {prepared:SourceRecord{Record:spool.Record{RecordKind:"USNSelectiveObservation",ScopeID:observed.GovernedScopeID,Payload:rawObserved}}},
        {prepared:SourceRecord{Record:spool.Record{RecordKind:"USNSelectiveObservation",ScopeID:payload.GovernedScopeID,Payload:rawUnavailable}}},
    }
    // Both demand the same root/File-ID. Preparation must deduplicate the
    // natural keys without constructing an NTFS file for unavailable status.
    coordinator:=&privateP6SQLCoordinator{tx:privateProjectionTx{Tx:tx,schema:"fi",canonicalDirect:true},sourceID:sourceID}
    prepared,_,err:=coordinator.prepareUSNIdentities(bulkCtx,rows,[]int64{observedRecordID,observedRecordID})
    if err!=nil{t.Fatalf("selective prefetch: %v",err)}
    if len(prepared)!=2||prepared[0].proof==nil||prepared[1].proof!=nil{
        t.Fatal("selective identity prefetch fabricated or lost observation proof")
    }
    cache:=bulkCtx.Value(ntfsObjectCacheContextKey{}).(*ntfsObjectCache)
    volumeID,err:=ensureNTFSVolume(bulkCtx,tx,sourceID,observed.VolumeIdentity)
    if err!=nil{t.Fatal(err)}
    for _,identity:=range []records.NTFSObjectIdentity{observed.RootIdentity,observed.FileIdentity}{
        if id,found,err:=cache.lookup(volumeID,identity);err!=nil||!found||id<=0{
            t.Fatalf("identity prefetch did not prime exact relational key: %d %t %v",id,found,err)
        }
    }
    p:=prepared[0]
    if err:=projectValidatedUSNSelectiveObservation(bulkCtx,tx,sourceID,observedRecordID,observed.GovernedScopeID,p.value,p.proof);err!=nil{
        t.Fatalf("valid observed selective source rejected: %v",err)
    }
    if len(bulk.records)!=1||bulk.records[0].sourceRecordID!=observedRecordID||
        bulk.records[0].validatedSource==nil||bulk.records[0].validatedSource.descriptors==nil{
        t.Fatal("selective bulk lost signed source identity or original descriptor proof")
    }
    var fileRows int64
    if err:=tx.QueryRow(ctx,"SELECT count(*) FROM fi.file_observation WHERE source_record_id=$1",observedRecordID).Scan(&fileRows);err!=nil||fileRows!=0{
        t.Fatalf("nested file not deferred to bulk: count=%d err=%v",fileRows,err)
    }
    if err:=bulk.flush(bulkCtx,tx);err!=nil{t.Fatalf("selective nested bulk flush: %v",err)}
    var metadata,security,sacl,streams int64
    if err:=tx.QueryRow(ctx,`SELECT
        (SELECT count(*) FROM fi.file_observation WHERE source_record_id=$1),
        (SELECT count(*) FROM fi.file_metadata_observation WHERE source_record_id=$1),
        (SELECT count(*) FROM fi.security_observation WHERE source_record_id=$1),
        (SELECT count(*) FROM fi.sacl_observation WHERE source_record_id=$1),
        (SELECT count(*) FROM fi.stream_observation WHERE source_record_id=$1)
    `,observedRecordID).Scan(&fileRows,&metadata,&security,&sacl,&streams);err!=nil{
        t.Fatal(err)
    }
    if fileRows!=1||metadata!=1||security!=1||sacl!=1||streams!=1{
        t.Fatalf("selective bulk child coverage incomplete: %d %d %d %d %d",fileRows,metadata,security,sacl,streams)
    }
    if err:=verifyC1CanonicalUSNCaptures(ctx,tx,observationGenerationID);err!=nil{
        t.Fatalf("B rejected successful selective bulk evidence: %v",err)
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_observed_bulk");err!=nil{t.Fatal(err)}
    // Exercise two distinct signed observation rows in the new set-based
    // canonical projector, including nested File evidence and duplicate
    // trigger values that must be counted separately for each observation.
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_group");err!=nil{t.Fatal(err)}
    // A distinct governed scope can independently observe the same original
    // File-ID/USN; B correctly rejects duplicate interval/root/scope/File-ID.
    secondPrepared:=prepared[1]
    secondPrepared.value.GovernedScopeID=payload.GovernedScopeID+"-second"
    secondPrepared.value.RootIdentity=payload.FileIdentity
    if err:=validateUSNSelectiveObservation(secondPrepared.value.GovernedScopeID,secondPrepared.value);err!=nil{t.Fatal(err)}
    var secondObservationID int64
    if err:=tx.QueryRow(ctx,`
INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,
 written_at,record_bytes,record_sha256,ingest_version)
VALUES ($1,2,$2,'USNSelectiveObservation',$3,$4,512,$5,$6)
RETURNING source_record_id
`,batchID,SpoolRecordVersion,secondPrepared.value.GovernedScopeID,time.Now().UTC(),digest[:],IngestVersion).Scan(&secondObservationID);err!=nil{t.Fatal(err)}
    groupCtx:=context.WithValue(ctx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
    groupCtx=context.WithValue(groupCtx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
    canonical:=privateProjectionTx{Tx:tx,schema:"fi",canonicalDirect:true}
    group:=[]c1SelectiveBulkItem{
        {id:observedRecordID,scope:observed.GovernedScopeID,prepared:prepared[0],bytes:4096},
        {id:secondObservationID,scope:secondPrepared.value.GovernedScopeID,prepared:secondPrepared,bytes:512},
    }
    groupNested:=newFileObservationBulkState()
    if err:=c1ProjectSelectiveBulk(groupCtx,canonical,sourceID,group,groupNested);err!=nil{t.Fatalf("group projector: %v",err)}
    if err:=groupNested.flush(groupCtx,canonical);err!=nil{t.Fatalf("group nested file: %v",err)}
    var groupParents,groupTriggers,groupFiles int64
    checkGroup:=func(){
        t.Helper()
        if err:=tx.QueryRow(ctx,`SELECT
          (SELECT count(*) FROM fi.usn_selective_observation WHERE source_record_id=ANY($1::bigint[])),
          (SELECT count(*) FROM fi.usn_selective_observation_trigger WHERE source_record_id=ANY($1::bigint[])),
          (SELECT count(*) FROM fi.file_observation WHERE source_record_id=ANY($1::bigint[]))
        `,[]int64{observedRecordID,secondObservationID}).Scan(&groupParents,&groupTriggers,&groupFiles);err!=nil{t.Fatal(err)}
    }
    checkGroup()
    if groupParents!=2||groupTriggers!=4||groupFiles!=1{
        t.Fatalf("group projection changed exact evidence: %d %d %d",groupParents,groupTriggers,groupFiles)
    }
    if err:=verifyUSNSelectiveObservationsComplete(ctx,tx,observationGenerationID);err!=nil{t.Fatalf("B rejected group: %v",err)}
    // Roll back the complete fixture, recreate its second ledger row, and
    // verify that one excessive trigger multiplicity blocks the whole group.
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_group");err!=nil{t.Fatal(err)}
    if err:=tx.QueryRow(ctx,`
INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,
 written_at,record_bytes,record_sha256,ingest_version)
VALUES ($1,2,$2,'USNSelectiveObservation',$3,$4,512,$5,$6)
RETURNING source_record_id
`,batchID,SpoolRecordVersion,secondPrepared.value.GovernedScopeID,time.Now().UTC(),digest[:],IngestVersion).Scan(&secondObservationID);err!=nil{t.Fatal(err)}
    groupCtx=context.WithValue(ctx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
    groupCtx=context.WithValue(groupCtx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
    group[1].id=secondObservationID
    group[1].prepared.value.TriggerUSNs=[]string{payload.TriggerUSNs[0],payload.TriggerUSNs[0],payload.TriggerUSNs[0]}
    groupNested=newFileObservationBulkState()
    if err:=c1ProjectSelectiveBulk(groupCtx,canonical,sourceID,group,groupNested);err==nil{
        t.Fatal("group accepted unproven trigger multiplicity")
    }
    checkGroup()
    if groupParents!=0||groupTriggers!=0||groupFiles!=0||len(groupNested.records)!=0{
        t.Fatal("failed group inserted partial observation evidence")
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_group");err!=nil{t.Fatal(err)}
    if err:=projectUSNSelectiveObservation(ctx,tx,sourceID,
        observedRecordID,payload.GovernedScopeID,payload);err!=nil{
        t.Fatalf("real postgres18 source-bound selective outcome rejected: %v",err)
    }
    if err:=verifyUSNSelectiveObservationsComplete(ctx,tx,observationGenerationID);err!=nil{
        t.Fatalf("independent B could not verify exact source-bound outcome: %v",err)
    }
    // Reproduce C220: a projected USN selective record passed B's group proof
    // but a second incomplete CASE map caused the final whole-generation
    // proof to claim that this exact, committed typed root was missing.
    if err:=verifyGenerationProjectionCoverage(ctx,tx,observationGenerationID);err!=nil{
        t.Fatalf("B final relational proof rejected a valid USN selective observation: %v",err)
    }
    // The actual direct C1 Accepted path must invoke this same read-only
    // signed-generation gate, not merely rely on a projector unit test.
    if err:=c1VerifyDirectCanonicalUSNInSnapshot(
        ctx,tx,sourceID,"ci-disposable-usn-later-observation",
    );err!=nil{
        t.Fatalf("real direct C1 source-bound USN acceptance gate rejected valid evidence: %v",err)
    }
    // A wider SQL object sequence cannot match an integer raw sequence.
    // The guarded indexed lookup must reject rather than overflow or round.
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_wide_sequence");err!=nil{t.Fatal(err)}
    if _,err:=tx.Exec(ctx,`
UPDATE fi.ntfs_object SET sequence_number=2147483648
WHERE ntfs_object_id=(SELECT file_ntfs_object_id FROM fi.usn_selective_observation WHERE source_record_id=$1)
`,observedRecordID);err!=nil{t.Fatal(err)}
    if err:=verifyC1V1AcceptedOrigins(ctx,tx,observationGenerationID);err==nil{
        t.Fatal("B accepted an unrepresentable original sequence")
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_wide_sequence");err!=nil{t.Fatal(err)}
    if err:=verifyC1V1AcceptedOrigins(ctx,tx,observationGenerationID);err!=nil{
        t.Fatalf("B rejected restored exact sequence: %v",err)
    }
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_unaccepted_origin");err!=nil{t.Fatal(err)}
    if _,err:=tx.Exec(ctx,"DELETE FROM fi.ingest_journal WHERE source_id=$1 AND generation_id='ci-disposable-usn-volume-origin'",sourceID);err!=nil{t.Fatal(err)}
    if err:=c1VerifyDirectCanonicalUSNInSnapshot(ctx,tx,sourceID,"ci-disposable-usn-later-observation");err==nil{
        t.Fatal("B publication gate admitted external source without Accepted")
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_unaccepted_origin");err!=nil{t.Fatal(err)}
    var status,reason string
    var triggers int64
    err=tx.QueryRow(ctx,`
SELECT o.observation_status,o.reason_code,count(t.trigger_ordinal)
FROM fi.usn_selective_observation o
JOIN fi.usn_selective_observation_trigger t ON t.source_record_id=o.source_record_id
WHERE o.source_record_id=$1
GROUP BY o.observation_status,o.reason_code
`,observedRecordID).Scan(&status,&reason,&triggers)
    if err!=nil||status!="Unavailable"||reason!="OriginalFileIDNoLongerExists"||triggers!=2{
        t.Fatalf("real postgres18 outcome not durable: status=%s reason=%s triggers=%d err=%v",
            status,reason,triggers,err)
    }

    // The new set-based insert MUST fail closed when one member of an
    // otherwise real original File-ID trigger set never existed. The entire
    // returned error is handled by rolling back the owning SQL transaction.
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_missing_trigger");err!=nil{t.Fatal(err)}
    var rejectedRecordID int64
    if err:=tx.QueryRow(ctx,`
INSERT INTO fi.source_record(
 source_batch_id,record_ordinal,version,record_kind,scope_id,
 written_at,record_bytes,record_sha256,ingest_version)
VALUES ($1,2,$2,'USNSelectiveObservation',$3,$4,512,$5,$6)
RETURNING source_record_id
`,batchID,SpoolRecordVersion,payload.GovernedScopeID,time.Now().UTC(),
        digest[:],IngestVersion).Scan(&rejectedRecordID);err!=nil{t.Fatal(err)}
    missing:=payload
    missing.TriggerUSNs=[]string{payload.TriggerUSNs[0],"105"}
    if err:=projectUSNSelectiveObservation(ctx,tx,sourceID,
        rejectedRecordID,missing.GovernedScopeID,missing);err==nil{
        t.Fatal("set-based SQL admitted an original USN trigger absent from signed source")
    }
    // The one-statement parent/trigger insertion must not leave a
    // partial observation even before the caller rolls back its savepoint.
    var rejectedParents,rejectedTriggers int64
    if err:=tx.QueryRow(ctx,`SELECT
      (SELECT count(*) FROM fi.usn_selective_observation WHERE source_record_id=$1),
      (SELECT count(*) FROM fi.usn_selective_observation_trigger WHERE source_record_id=$1)
    `,rejectedRecordID).Scan(&rejectedParents,&rejectedTriggers);err!=nil{t.Fatal(err)}
    if rejectedParents!=0||rejectedTriggers!=0{
        t.Fatalf("unproven trigger left partial evidence: parents=%d triggers=%d",rejectedParents,rejectedTriggers)
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_missing_trigger");err!=nil{t.Fatal(err)}
    var remaining int64
    if err:=tx.QueryRow(ctx,`
SELECT count(*) FROM fi.usn_selective_observation
WHERE source_record_id=$1
`,rejectedRecordID).Scan(&remaining);err!=nil{t.Fatal(err)}
    if remaining!=0{t.Fatal("rejected partial observation survived owning transaction rollback")}
    if err:=verifyUSNSelectiveObservationsComplete(ctx,tx,observationGenerationID);err!=nil{
        t.Fatalf("rejected trigger poisoned legitimate signed observation: %v",err)
    }

    // Changing the apparent sender of the later signed generation must
    // not launder a valid original USN into a different source identity.
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_wrong_source");err!=nil{t.Fatal(err)}
    if _,err:=tx.Exec(ctx,`
UPDATE fi.recorded_generation SET source_id='ci-forged-other-usn-source'
WHERE recorded_generation_id=$1
`,observationGenerationID);err!=nil{t.Fatal(err)}
    if err:=verifyUSNSelectiveObservationsComplete(ctx,tx,observationGenerationID);err==nil{
        t.Fatal("independent B accepted USN observation from a different signed sender")
    }
    if err:=c1VerifyDirectCanonicalUSNInSnapshot(
        ctx,tx,"ci-forged-other-usn-source","ci-disposable-usn-later-observation",
    );err==nil{
        t.Fatal("direct C1 accepted cross-source USN observation masquerading as a new sender")
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_wrong_source");err!=nil{t.Fatal(err)}

    // Not even an exact total can hide a changed historical trigger.
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_trigger_tamper");err!=nil{t.Fatal(err)}
    if _,err:=tx.Exec(ctx,`
UPDATE fi.usn_selective_observation_trigger SET usn=105
WHERE source_record_id=$1
`,observedRecordID);err!=nil{t.Fatal(err)}
    if err:=verifyUSNSelectiveObservationsComplete(ctx,tx,observationGenerationID);err==nil{
        t.Fatal("independent B accepted forged original NTFS USN trigger")
    }
    if err:=c1VerifyDirectCanonicalUSNInSnapshot(
        ctx,tx,sourceID,"ci-disposable-usn-later-observation",
    );err==nil{
        t.Fatal("direct C1 would publish Accepted with forged original USN evidence")
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_trigger_tamper");err!=nil{t.Fatal(err)}

    // A malicious child may claim a THIRD same-value USN where original
    // signed custody has only TWO. Matching ordinals and total cannot hide it.
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_trigger_duplicate");err!=nil{t.Fatal(err)}
    if _,err:=tx.Exec(ctx,`
INSERT INTO fi.usn_selective_observation_trigger(source_record_id,trigger_ordinal,usn)
SELECT source_record_id,3,usn
FROM fi.usn_selective_observation_trigger
WHERE source_record_id=$1 AND trigger_ordinal=1
`,observedRecordID);err!=nil{t.Fatal(err)}
    if _,err:=tx.Exec(ctx,`
UPDATE fi.usn_selective_observation SET trigger_count=3
WHERE source_record_id=$1
`,observedRecordID);err!=nil{t.Fatal(err)}
    if err:=verifyUSNSelectiveObservationsComplete(ctx,tx,observationGenerationID);err==nil{
        t.Fatal("independent B accepted repeated original USN trigger with forged count/ordinals")
    }
    if err:=verifyC1CanonicalUSNCaptures(ctx,tx,observationGenerationID);err==nil{
        t.Fatal("combined accepted-origin proof admitted repeated original USN trigger")
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_trigger_duplicate");err!=nil{t.Fatal(err)}

    // Database CHECK permits an observed row with booleans; B must require
    // an actual relational NTFS FileObservation, not just a status label.
    if _,err:=tx.Exec(ctx,"SAVEPOINT fi_selective_snapshot_tamper");err!=nil{t.Fatal(err)}
    if _,err:=tx.Exec(ctx,`
UPDATE fi.usn_selective_observation
SET observation_status='Observed',reason_code='',error_text='',
    has_ntfs_observation=true,has_content_hashes=true
WHERE source_record_id=$1
`,observedRecordID);err!=nil{t.Fatal(err)}
    if err:=verifyUSNSelectiveObservationsComplete(ctx,tx,observationGenerationID);err==nil{
        t.Fatal("independent B accepted invented NTFS file/hash observation")
    }
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_selective_snapshot_tamper");err!=nil{t.Fatal(err)}
    if err:=verifyUSNSelectiveObservationsComplete(ctx,tx,observationGenerationID);err!=nil{
        t.Fatalf("valid original outcome not restored after injection: %v",err)
    }
    if err:=verifyC1CanonicalUSNCaptures(ctx,tx,observationGenerationID);err!=nil{
        t.Fatalf("combined accepted-origin proof rejected restored valid evidence: %v",err)
    }
}
