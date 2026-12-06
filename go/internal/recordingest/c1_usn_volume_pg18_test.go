//go:build fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 _ "embed"
 "os"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/jackc/pgx/v5"
)

//go:embed usn_scoped_raw_equivalence.sql
var scopedRawEquivalenceSQL string

// The disposable native PostgreSQL18 acceptance runner calls this immediately
// after applying all canonical SHA-pinned migrations. No row survives: this
// entire fixture belongs to a transaction rolled back on completion.
func proveOriginalVolumeUSNPostgres18(t *testing.T,ctx context.Context,admin *pgx.Conn){
 t.Helper()
 tx,err:=admin.Begin(ctx)
 if err!=nil{t.Fatal(err)}
 defer tx.Rollback(context.Background())
 fixture:=testUSNScopedCapturePayload()
 second:=fixture.Included[0].Source
 second.SourceInfoRaw="1"
 original:=records.USNReadBatch{
  ObservedAt:fixture.CapturedAt,CollectionMethod:fixture.CollectionMethod,
  ScopeID:fixture.CaptureScopeID,VolumeIdentity:fixture.VolumeIdentity,
  JournalID:fixture.JournalID,StartUSN:fixture.StartUSN,
  NextUSN:fixture.NextUSN,Records:[]records.USNChangeObservation{
   fixture.Included[0].Source,second,
  },
 }
 buf,err:=json.Marshal(original)
 if err!=nil{t.Fatal(err)}
 digest:=sha256.Sum256(buf)
 h:=usnVolumeHeaderPayload{
  Version:usnOriginalVolumeVersion,ObservedAt:original.ObservedAt,
  CollectionMethod:original.CollectionMethod,CaptureScopeID:original.ScopeID,
  JournalID:original.JournalID,VolumeIdentity:original.VolumeIdentity,
  StartUSN:original.StartUSN,NextUSN:original.NextUSN,
  SourceBatchSHA256:hex.EncodeToString(digest[:]),SourceRecordCount:2,
 }
 // Two independent "generations" under the identical source identity.
 // Their rows can be committed in either order; verified interval coverage
 // must never be confused with single-transaction header visibility.
 sourceID:="ci-disposable-volume-usn-original"
 stamp:=time.Now().UTC()
 fake:=sha256.Sum256([]byte("fi native original volume USN test"))
 addBatch:=func(label string,recordCount int)int64{
  t.Helper()
  var generationID int64
  // The two disposable generations have distinct transfer and receipt
  // identities. Reusing a fixture SHA across generations would rightly
  // violate canonical custody uniqueness before the USN test even begins.
  transfer:=sha256.Sum256([]byte("original-usn-transfer/"+label))
  receipt:=sha256.Sum256([]byte("original-usn-receipt/"+label))
  err:=tx.QueryRow(ctx,`
INSERT INTO fi.recorded_generation
 (receipt_version,descriptor_version,source_id,generation_id,canonical_version,
  data_encoding,artifact_count,source_bytes,canonical_bytes,canonical_sha256,
  encoded_data_bytes,encoded_data_sha256,metadata_bytes,metadata_sha256,
  transfer_bytes,transfer_sha256,batch_count,data_bytes,record_count,
  receipt_bytes,receipt_sha256,ingest_version)
VALUES ('ci/1','ci/1',$1,$2,'fi-canonical/0.1','none',2,2048,2048,$3,
        2048,$3,120,$3,2168,$5,1,2048,$4,120,$6,'ci-only')
RETURNING recorded_generation_id
`,sourceID,label,fake[:],recordCount,transfer[:],receipt[:]).Scan(&generationID)
  if err!=nil{t.Fatal(err)}
  var batchID int64
  err=tx.QueryRow(ctx,`
INSERT INTO fi.source_batch
 (recorded_generation_id,manifest_artifact_name,data_artifact_name,
  manifest_version,batch_id,target_batch_size,record_count,data_bytes,
  data_sha256,data_file,collector_executable_path,collector_executable_sha256,
  created_at,completed_at,manifest_bytes,manifest_sha256)
VALUES ($1,$2,$3,'fi-spool-manifest/0.1',$4,512,$5,2048,$6,
        $3,'CI-FICollector.exe',$6,$7,$7,120,$6)
RETURNING source_batch_id
`,generationID,label+".manifest.json",label+".jsonl",
   label,recordCount,fake[:],stamp).Scan(&batchID)
  if err!=nil{t.Fatal(err)}
  return batchID
 }
 headerBatch:=addBatch("ci-volume-source-header",1)
 eventBatch:=addBatch("ci-volume-source-events",3)
 sourceRecord:=func(batchID int64,ordinal int,kind string)int64{
  t.Helper()
  var id int64
  err:=tx.QueryRow(ctx,`
INSERT INTO fi.source_record
 (source_batch_id,record_ordinal,version,record_kind,scope_id,
  written_at,record_bytes,record_sha256,ingest_version)
VALUES ($1,$2,$3,$4,$5,$6,512,$7,$8)
RETURNING source_record_id
`,batchID,ordinal,SpoolRecordVersion,kind,h.CaptureScopeID,
   stamp,fake[:],IngestVersion).Scan(&id)
  if err!=nil{t.Fatal(err)}
  return id
 }
 headRecord:=sourceRecord(headerBatch,1,"USNVolumeHeader")
 eventRecord1:=sourceRecord(eventBatch,1,"USNVolumeChange")
 eventRecord0:=sourceRecord(eventBatch,2,"USNVolumeChange")
 duplicate:=sourceRecord(eventBatch,3,"USNVolumeChange")
 makeEvent:=func(ordinal int,change records.USNChangeObservation)usnVolumeChangePayload{
  return usnVolumeChangePayload{
   Version:usnOriginalVolumeVersion,CaptureScopeID:h.CaptureScopeID,
   JournalID:h.JournalID,StartUSN:h.StartUSN,NextUSN:h.NextUSN,
   SourceBatchSHA256:h.SourceBatchSHA256,SourceRecordCount:h.SourceRecordCount,
   RecordOrdinal:ordinal,Change:change,
  }
 }
 // Prove two original signed USN volume events survive a SINGLE bounded
 // native PostgreSQL 18 COPY transaction, before their earlier header.
 // Neither byte source, ordinal nor database identity may be synthesized.
 copyState:=&usnVolumeChangeCopyState{}
 copyCtx:=context.WithValue(ctx,usnVolumeChangeCopyContextKey{},copyState)
 if err:=projectUSNVolumeChange(copyCtx,tx,sourceID,eventRecord1,h.CaptureScopeID,
  makeEvent(1,second));err!=nil{t.Fatal(err)}
 if err:=projectUSNVolumeChange(copyCtx,tx,sourceID,eventRecord0,h.CaptureScopeID,
  makeEvent(0,fixture.Included[0].Source));err!=nil{t.Fatal(err)}
 if len(copyState.rows)!=2||copyState.committed!=0||copyState.calls!=0{
  t.Fatalf("volume changes were prematurely written, or not both buffered")
 }
 // A buffered uncommitted COPY record is NOT authoritative database evidence.
 var unmatched int64
 err=tx.QueryRow(ctx,`SELECT coalesce(sum(observed_changes),0)
   FROM fi.usn_volume_unmatched_changes
   WHERE source_id=$1 AND capture_scope_id=$2`,sourceID,h.CaptureScopeID).Scan(&unmatched)
 if err!=nil||unmatched!=0{
  t.Fatalf("FI USN volume COPY made unflushed facts SQL visible: %d %v",unmatched,err)
 }
 if err:=copyState.flush(ctx,tx);err!=nil{
  t.Fatalf("native PostgreSQL18 2-row original USN COPY rejected: %v",err)
 }
 if copyState.committed!=2||copyState.calls!=1||len(copyState.rows)!=0{
  t.Fatalf("USN volume exact two-row COPY acknowledgment incomplete: rows=%d calls=%d",
   copyState.committed,copyState.calls)
 }
 err=tx.QueryRow(ctx,`SELECT coalesce(sum(observed_changes),0)
   FROM fi.usn_volume_unmatched_changes
   WHERE source_id=$1 AND capture_scope_id=$2`,sourceID,h.CaptureScopeID).Scan(&unmatched)
 if err!=nil||unmatched!=2{
  t.Fatalf("original signed USN COPY changes lost without prior header: %d %v",unmatched,err)
 }
 metadata:=&usnMetadataCopyState{}
 metadataCtx:=context.WithValue(ctx,usnMetadataCopyContextKey{},metadata)
 if err:=projectUSNVolumeHeader(metadataCtx,tx,sourceID,headRecord,h.CaptureScopeID,h);err!=nil{
  t.Fatalf("native PostgreSQL18 cannot prepare signed original USN header: %v",err)
 }
 var visibleHeaders int
 if err:=tx.QueryRow(ctx,"SELECT count(*) FROM fi.usn_volume_header WHERE source_record_id=$1",headRecord).Scan(&visibleHeaders);err!=nil||visibleHeaders!=0{t.Fatalf("buffered header prematurely visible: %d %v",visibleHeaders,err)}
 if err:=metadata.flush(ctx,tx,true);err!=nil{t.Fatal(err)}
 if metadata.headerCalls!=1||metadata.headerRows!=1{t.Fatal("missing exact header COPY acknowledgement")}
 var count int64
 var complete bool
 check:=func(want int64,expected bool){
  t.Helper()
  err=tx.QueryRow(ctx,`
 SELECT committed_event_records,all_source_ordinals_present
 FROM fi.usn_volume_interval_coverage WHERE source_record_id=$1
 `,headRecord).Scan(&count,&complete)
  if err!=nil||count!=want||complete!=expected{
   t.Fatalf("native SoR incorrectly claimed original USN interval coverage %d/%d complete=%t expected=%t err=%v",
    count,want,complete,expected,err)
  }
 }
 check(2,true)
 // Cross-generation raw/scoped equivalence is not inferred from a USN
 // number. Two different events at the same USN must match exact ordinals.
 if _,err:=tx.Exec(ctx,"SAVEPOINT scoped_raw_equivalence");err!=nil{t.Fatal(err)}
 scopedBatch:=addBatch("ci-scoped-raw-equivalence",1)
 scopedRecord:=sourceRecord(scopedBatch,1,"USNScopedCapture")
 if _,err:=tx.Exec(ctx,"UPDATE fi.source_record SET scope_id=$1 WHERE source_record_id=$2",fixture.GovernedScopeID,scopedRecord);err!=nil{t.Fatal(err)}
 scoped:=fixture
 scoped.Included=append(scoped.Included,usnScopedChangePayload{Source:second,Class:"Unresolved",Reason:"test"})
 scoped.SourceRecordCount=2
 scoped.IncludedRecordCount=2
 scoped.UnresolvedRecordCount=1
 scoped.SourceBatchSHA256=h.SourceBatchSHA256
 if err:=projectUSNScopedCapture(ctx,tx,sourceID,scopedRecord,scoped.GovernedScopeID,scoped);err!=nil{t.Fatal(err)}
 audit:=func(want string,matched,identical int64){
  t.Helper()
  var id,rows,gotMatched,gotIdentical int64
  var expected int
  var header bool
  var status string
  err:=tx.QueryRow(ctx,scopedRawEquivalenceSQL,scopedRecord).Scan(&id,&expected,&header,&rows,&gotMatched,&gotIdentical,&status)
  if err!=nil||id!=scopedRecord||expected!=2||rows!=2||gotMatched!=matched||gotIdentical!=identical||status!=want||header!=(want!="NoExactHeader"){
   t.Fatalf("scoped/raw audit expected %s/%d/%d got %s/%d/%d header=%t rows=%d err=%v",want,matched,identical,status,gotMatched,gotIdentical,header,rows,err)
  }
 }
 audit("RelationallyEquivalent",2,2)
 proveNormalizedUSNArrivalOrders(t,ctx,tx,scopedRecord,[]int64{eventRecord0,eventRecord1})
 if _,err:=tx.Exec(ctx,"SAVEPOINT scoped_raw_fault");err!=nil{t.Fatal(err)}
 if _,err:=tx.Exec(ctx,"UPDATE fi.usn_volume_change SET source_info_raw=7 WHERE source_record_id=$1",eventRecord1);err!=nil{t.Fatal(err)}
 audit("FactMismatch",2,1)
 if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT scoped_raw_fault");err!=nil{t.Fatal(err)}
 if _,err:=tx.Exec(ctx,"DELETE FROM fi.usn_volume_change WHERE source_record_id=$1",eventRecord1);err!=nil{t.Fatal(err)}
 audit("RawIncomplete",1,1)
 if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT scoped_raw_fault");err!=nil{t.Fatal(err)}
 if _,err:=tx.Exec(ctx,"UPDATE fi.usn_scoped_capture SET source_batch_sha256=$1 WHERE source_record_id=$2",fake[:],scopedRecord);err!=nil{t.Fatal(err)}
 audit("NoExactHeader",0,0)
 if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT scoped_raw_equivalence");err!=nil{t.Fatal(err)}
 check(2,true)
 // First-release /1 intervals are complete even without an exclusion receipt,
 // but absence of a signed receipt must NOT be reported as proof of no omissions.
 var coverageStatus string
 var receiptAttested bool
 readAttestation:=func(expectedStatus string,expectedAttested bool){
  t.Helper()
  err=tx.QueryRow(ctx,`SELECT coverage_status,retained_and_exclusion_attested
 FROM fi.usn_volume_source_coverage WHERE source_record_id=$1`,headRecord).
    Scan(&coverageStatus,&receiptAttested)
  if err!=nil||coverageStatus!=expectedStatus||receiptAttested!=expectedAttested{
   t.Fatalf("FI /1 USN SQL view status=%q attested=%t expected=%q/%t error=%v",
    coverageStatus,receiptAttested,expectedStatus,expectedAttested,err)
  }
 }
 readAttestation("RetainedCompleteNoExclusionReceipt",false)
 // Simulate C:'s independently signed, verified-custody omission receipt
 // on an original FI v1 source interval. Never infer omitted NTFS bytes.
 receiptBatch:=addBatch("ci-volume-source-exclusion",1)
 receiptRecord:=sourceRecord(receiptBatch,1,"USNCustodyExclusion")
 receipt:=records.USNCustodyExclusionReceipt{
  Version:records.USNCustodyExclusionVersion,ObservedAt:h.ObservedAt,
  CaptureScopeID:h.CaptureScopeID,JournalID:h.JournalID,
  VolumeIdentity:h.VolumeIdentity,StartUSN:h.StartUSN,NextUSN:h.NextUSN,
  OriginalReadSHA256:hex.EncodeToString(fake[:]),
  RetainedBatchSHA256:h.SourceBatchSHA256,
  ExcludedRecordsSHA256:hex.EncodeToString(fake[:]),
  OriginalRecordCount:3,RetainedRecordCount:2,ExcludedRecordCount:1,
  Policy:records.USNCustodyExclusionVerified,
  CustodyRootIdentity:&records.NTFSObjectIdentity{
   MethodVersion:"ntfs-file-id/1",FileReferenceNumber:"5",SequenceNumber:"1",
  },
  NativeWitnessSHA256:hex.EncodeToString(fake[:]),
  BeforeStateSHA256:hex.EncodeToString(fake[:]),
  AfterStateSHA256:hex.EncodeToString(fake[:]),
 }
 if err:=projectUSNCustodyExclusion(ctx,tx,sourceID,receiptRecord,
    h.CaptureScopeID,receipt);err!=nil{t.Fatalf("disposable v1 receipt: %v",err)}
 readAttestation("RetainedCompleteReceiptAttested",true)
 // Check the legacy row receives no second root and keeps the v1
 // receipt version. The live projector can still use its old INSERT.
 var legacyVersion string
 var poolAbsent bool
 err=tx.QueryRow(ctx,`SELECT receipt_version,
 sender_pool_root_identity_method IS NULL AND sender_pool_root_file_reference_number IS NULL
 AND sender_pool_root_file_sequence_number IS NULL
 FROM fi.usn_custody_exclusion WHERE source_record_id=$1`,receiptRecord).Scan(&legacyVersion,&poolAbsent)
 if err!=nil||legacyVersion!=records.USNCustodyExclusionVersion||!poolAbsent{t.Fatalf("legacy receipt changed: %q %t %v",legacyVersion,poolAbsent,err)}
 // Only the disposable fixture is temporarily substituted under a
 // savepoint. Production migration 0013 never updates a signed row.
 if _,err:=tx.Exec(ctx,"SAVEPOINT fi_multi_root_receipt");err!=nil{t.Fatal(err)}
 if _,err:=tx.Exec(ctx,`DELETE FROM fi.usn_custody_exclusion WHERE source_record_id=$1`,receiptRecord);err!=nil{t.Fatal(err)}
 multi:=receipt
 multi.Version=records.USNCustodyExclusionMultiRootVersion
 multi.Policy=records.USNCustodyExclusionMultiRoot
 multi.SenderPoolRootIdentity=&records.NTFSObjectIdentity{MethodVersion:receipt.CustodyRootIdentity.MethodVersion,FileReferenceNumber:"6",SequenceNumber:"2"}
 if err:=projectUSNCustodyExclusion(ctx,tx,sourceID,receiptRecord,h.CaptureScopeID,multi);err!=nil{t.Fatalf("native multi-root projection: %v",err)}
 var version,policy,primary,poolMethod,poolNumber string
 var poolSequence int
 err=tx.QueryRow(ctx,`SELECT receipt_version,policy,custody_root_file_reference_number::text,
 sender_pool_root_identity_method,sender_pool_root_file_reference_number::text,
 sender_pool_root_file_sequence_number
 FROM fi.usn_custody_exclusion WHERE source_record_id=$1`,receiptRecord).
 Scan(&version,&policy,&primary,&poolMethod,&poolNumber,&poolSequence)
 if err!=nil||version!=multi.Version||policy!=multi.Policy||primary!="5"||poolMethod!=multi.SenderPoolRootIdentity.MethodVersion||poolNumber!="6"||poolSequence!=2{
  t.Fatalf("multi-root identity readback: %q %q %q %q %q %d %v",version,policy,primary,poolMethod,poolNumber,poolSequence,err)
 }
 readAttestation("RetainedCompleteReceiptAttested",true)
 for _,clause:=range []string{
  "sender_pool_root_file_reference_number=custody_root_file_reference_number",
  "sender_pool_root_file_sequence_number=NULL",
  "receipt_version='fi-usn-source-exclusion/1'",
  "native_witness_sha256=NULL",
 }{
  if _,err:=tx.Exec(ctx,"SAVEPOINT fi_invalid_multi_root");err!=nil{t.Fatal(err)}
  if _,err:=tx.Exec(ctx,"UPDATE fi.usn_custody_exclusion SET "+clause+" WHERE source_record_id=$1",receiptRecord);err==nil{t.Fatalf("SQL accepted invalid dual-root receipt: %s",clause)}
  if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_invalid_multi_root");err!=nil{t.Fatal(err)}
  if _,err:=tx.Exec(ctx,"RELEASE SAVEPOINT fi_invalid_multi_root");err!=nil{t.Fatal(err)}
 }
 if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_multi_root_receipt");err!=nil{t.Fatal(err)}
 readAttestation("RetainedCompleteReceiptAttested",true)
 // Exercise v3 with and without a sender pool on the real engine.
 // Compare native COPY against the original SQL projection for both
 // nullable and populated custody-root identities.
 for _,withPool:=range []bool{false,true}{
  if _,err:=tx.Exec(ctx,"SAVEPOINT fi_expanded_receipt");err!=nil{t.Fatal(err)}
  if _,err:=tx.Exec(ctx,"DELETE FROM fi.usn_custody_exclusion WHERE source_record_id=$1",receiptRecord);err!=nil{t.Fatal(err)}
  expanded:=receipt
  expanded.Version=records.USNCustodyExclusionExpandedVersion
  expanded.Policy=records.USNCustodyExclusionExpanded
  if withPool{expanded.SenderPoolRootIdentity=multi.SenderPoolRootIdentity}
  if err:=projectUSNCustodyExclusion(ctx,tx,sourceID,receiptRecord,h.CaptureScopeID,expanded);err!=nil{t.Fatalf("native expanded projection pool=%t: %v",withPool,err)}
  var originalJSON,copiedJSON string
  if err:=tx.QueryRow(ctx,"SELECT to_jsonb(x)::text FROM fi.usn_custody_exclusion x WHERE source_record_id=$1",receiptRecord).Scan(&originalJSON);err!=nil{t.Fatal(err)}
  if _,err:=tx.Exec(ctx,"DELETE FROM fi.usn_custody_exclusion WHERE source_record_id=$1",receiptRecord);err!=nil{t.Fatal(err)}
  copied:=&usnMetadataCopyState{}
  copyCtx:=context.WithValue(ctx,usnMetadataCopyContextKey{},copied)
  if err:=projectUSNCustodyExclusion(copyCtx,tx,sourceID,receiptRecord,h.CaptureScopeID,expanded);err!=nil{t.Fatal(err)}
  if err:=copied.flush(ctx,tx,false);err!=nil{t.Fatal(err)}
  if err:=tx.QueryRow(ctx,"SELECT to_jsonb(x)::text FROM fi.usn_custody_exclusion x WHERE source_record_id=$1",receiptRecord).Scan(&copiedJSON);err!=nil{t.Fatal(err)}
  if originalJSON!=copiedJSON||copied.exclusionRows!=1||copied.exclusionCalls!=1{t.Fatal("expanded receipt COPY differs from INSERT")}
  var version,policy string
  var absent bool
  err:=tx.QueryRow(ctx,`SELECT receipt_version,policy,
   sender_pool_root_identity_method IS NULL AND sender_pool_root_file_reference_number IS NULL AND sender_pool_root_file_sequence_number IS NULL
   FROM fi.usn_custody_exclusion WHERE source_record_id=$1`,receiptRecord).Scan(&version,&policy,&absent)
  if err!=nil||version!=expanded.Version||policy!=expanded.Policy||absent==withPool{t.Fatalf("expanded readback pool=%t version=%s policy=%s absent=%t err=%v",withPool,version,policy,absent,err)}
  readAttestation("RetainedCompleteReceiptAttested",true)
  clauses:=[]string{"native_witness_sha256=NULL","receipt_version='fi-usn-source-exclusion/1'","sender_pool_root_file_reference_number=5"}
  if withPool{clauses=append(clauses,"sender_pool_root_file_sequence_number=NULL")}
  for _,clause:=range clauses{
   if _,err:=tx.Exec(ctx,"SAVEPOINT fi_invalid_expanded");err!=nil{t.Fatal(err)}
   if _,err:=tx.Exec(ctx,"UPDATE fi.usn_custody_exclusion SET "+clause+" WHERE source_record_id=$1",receiptRecord);err==nil{t.Fatalf("SQL accepted invalid expanded receipt: %s",clause)}
   if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_invalid_expanded");err!=nil{t.Fatal(err)}
   if _,err:=tx.Exec(ctx,"RELEASE SAVEPOINT fi_invalid_expanded");err!=nil{t.Fatal(err)}
  }
  if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_expanded_receipt");err!=nil{t.Fatal(err)}
  if _,err:=tx.Exec(ctx,"RELEASE SAVEPOINT fi_expanded_receipt");err!=nil{t.Fatal(err)}
 }
 if path:=os.Getenv("FI_WINDOWS_EXPANDED_EXCLUSION_FIXTURE");path!=""{
  emitted:=readActualWindowsExpandedReceipt(t,path)
  batch:=addBatch("ci-volume-expanded-windows-wire",1)
  var record int64
  err:=tx.QueryRow(ctx,`INSERT INTO fi.source_record
   (source_batch_id,record_ordinal,version,record_kind,scope_id,written_at,record_bytes,record_sha256,ingest_version)
   VALUES($1,1,$2,'USNCustodyExclusion',$3,$4,512,$5,$6) RETURNING source_record_id`,batch,SpoolRecordVersion,emitted.CaptureScopeID,stamp,fake[:],IngestVersion).Scan(&record)
  if err!=nil{t.Fatal(err)}
  if err:=projectUSNCustodyExclusion(ctx,tx,sourceID,record,emitted.CaptureScopeID,emitted);err!=nil{t.Fatalf("actual Windows expanded receipt PostgreSQL projection: %v",err)}
  var matched bool
  err=tx.QueryRow(ctx,`SELECT receipt_version=$2 AND policy=$3 AND start_usn=$4::numeric AND next_usn=$5::numeric AND journal_id=$6::numeric
   AND original_record_count=$7 AND retained_record_count=$8 AND excluded_record_count=$9
   AND encode(original_read_sha256,'hex')=$10 AND encode(retained_batch_sha256,'hex')=$11
   AND encode(excluded_records_sha256,'hex')=$12 AND encode(native_witness_sha256,'hex')=$13
   AND encode(before_state_sha256,'hex')=$14 AND encode(after_state_sha256,'hex')=$15
   AND sender_pool_root_identity_method IS NULL AND sender_pool_root_file_reference_number IS NULL AND sender_pool_root_file_sequence_number IS NULL
   FROM fi.usn_custody_exclusion WHERE source_record_id=$1`,record,emitted.Version,emitted.Policy,emitted.StartUSN,emitted.NextUSN,emitted.JournalID,emitted.OriginalRecordCount,emitted.RetainedRecordCount,emitted.ExcludedRecordCount,emitted.OriginalReadSHA256,emitted.RetainedBatchSHA256,emitted.ExcludedRecordsSHA256,emitted.NativeWitnessSHA256,emitted.BeforeStateSHA256,emitted.AfterStateSHA256).Scan(&matched)
  if err!=nil||!matched{t.Fatalf("actual Windows v3 PostgreSQL readback mismatch: %v",err)}
 }
 // The SQL view must fail closed if a matching receipt contradicts the
 // retained source count, even though its own arithmetic remains valid.
 if _,err:=tx.Exec(ctx,"SAVEPOINT fi_v1_receipt_mismatch");err!=nil{t.Fatal(err)}
 if _,err:=tx.Exec(ctx,`UPDATE fi.usn_custody_exclusion
  SET retained_record_count=1,original_record_count=2
  WHERE source_record_id=$1`,receiptRecord);err!=nil{t.Fatal(err)}
 readAttestation("ReceiptMismatch",false)
 if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_v1_receipt_mismatch");err!=nil{t.Fatal(err)}
 readAttestation("RetainedCompleteReceiptAttested",true)
 // PostgreSQL must also reject a duplicate ordinal in the COPY path;
 // a failed COPY does not create a publishable typed root.
 if _,err:=tx.Exec(ctx,"SAVEPOINT fi_original_duplicate_copy");err!=nil{t.Fatal(err)}
 invalidCopy:=&usnVolumeChangeCopyState{}
 invalidCtx:=context.WithValue(ctx,usnVolumeChangeCopyContextKey{},invalidCopy)
 if err:=projectUSNVolumeChange(invalidCtx,tx,sourceID,duplicate,h.CaptureScopeID,
  makeEvent(1,second));err!=nil{t.Fatal(err)}
 if err:=invalidCopy.flush(ctx,tx);err==nil{
  t.Fatal("native COPY accepted duplicate signed original USN ordinal")
 }
 if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_original_duplicate_copy");err!=nil{t.Fatal(err)}
 check(2,true)
 if _,err:=tx.Exec(ctx,"SAVEPOINT fi_original_duplicate");err!=nil{t.Fatal(err)}
 if err:=projectUSNVolumeChange(ctx,tx,sourceID,duplicate,h.CaptureScopeID,
  makeEvent(1,second));err==nil{
  t.Fatal("duplicate source ordinal inserted as a second original NTFS event")
 }
 if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT fi_original_duplicate");err!=nil{t.Fatal(err)}
 check(2,true)
 var distinct int64
 if err:=tx.QueryRow(ctx,`
SELECT count(*) FROM fi.usn_volume_change
WHERE source_id=$1 AND capture_scope_id=$2 AND usn=$3::numeric
`,sourceID,h.CaptureScopeID,fixture.Included[0].Source.USN).Scan(&distinct);err!=nil||distinct!=2{
  t.Fatalf("original USN duplicate numeric timestamp/USN events were improperly collapsed: %d %v",distinct,err)
 }
}
