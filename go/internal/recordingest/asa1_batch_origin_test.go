//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import(
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/base64"
    "encoding/json"
    "errors"
    "os"
    "strings"
    "strconv"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
    "github.com/jackc/pgx/v5"
)

// Only run in explicitly authorized disposable CI database named fi.
// No live fixture, no reset or DROP of an existing schema.
func TestASA1BatchRegistrationPostgres18(t *testing.T){
    dsn:=os.Getenv("FI_ASA1_DISPOSABLE_PG_DSN")
    if dsn==""{t.Skip("requires isolated PostgreSQL18 fixture")}
    if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("FI_ASA1_DISPOSABLE_PG")!="1"{t.Fatal("disposable CI guard required")}
    ctx,cancel:=context.WithTimeout(context.Background(),time.Minute)
    defer cancel()
    conn,err:=pgx.Connect(ctx,dsn)
    if err!=nil{t.Fatal(err)}
    defer conn.Close(context.Background())
    var db,version string
    var empty bool
    if err=conn.QueryRow(ctx,`SELECT current_database(),current_setting('server_version_num'),to_regnamespace('fi') IS NULL`).Scan(&db,&version,&empty);err!=nil{t.Fatal(err)}
    if db!="fi"||!strings.HasPrefix(version,"18")||!empty{t.Fatal("requires empty isolated fi database on PostgreSQL18")}
    exec:=func(q string){t.Helper();if _,err:=conn.Exec(ctx,q);err!=nil{t.Fatal(err)}}
    exec("CREATE ROLE fi_owner; CREATE ROLE fi_ingest; CREATE ROLE fi_c1_writer; CREATE ROLE fi_c1_publisher")
    exec(sorPostgreSQLDatabaseMigration0001Asset)
    // Use actual USN schema rather than mock tables for dependency proof.
    for _,asset:=range sorPostgreSQLDatabaseMigrationAssets()[1:14]{exec(asset.SQL)}
    exec(asa1BatchOriginCandidate)
    // Rollback without native evidence is reversible.
    exec(asa1BatchOriginRollback)
    exec(asa1BatchOriginCandidate)
    e:=transportgeneration.BatchInventoryEntry{BatchID:"fixture",DataBytes:180,DataSHA256:strings.Repeat("1",64),ManifestBytes:200,ManifestSHA256:strings.Repeat("2",64)}
    signed:=transportgeneration.SignedBatchInventory{Inventory:transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:"test.invalid",EnvelopeID:"test",Batches:[]transportgeneration.BatchInventoryEntry{e}}}
    raw,_:=json.Marshal(signed);ph:=sha256.Sum256(raw)
    r:=generationrecorder.RollingRecordedReceipt{Version:generationrecorder.RollingRecordedVersion,Original:transportgeneration.RollingOriginalReceipt{Version:"fi-rolling-original/1",SourceID:"test.invalid",Entry:e,ProofSHA256:hex.EncodeToString(ph[:])},Records:18,DataBytes:180}
    receipt:=func(r generationrecorder.RollingRecordedReceipt)generationrecorder.RollingReadyEntry{raw,_:=json.Marshal(r);h:=sha256.Sum256(append(raw,'\n'));return generationrecorder.RollingReadyEntry{Receipt:r,ReceiptSHA256:hex.EncodeToString(h[:])}}
    m:=spool.Manifest{Version:spool.ManifestVersion,BatchID:e.BatchID,TargetBatchSize:18,RecordCount:18,DataBytes:180,DataSHA256:e.DataSHA256,DataFile:"batch-fixture.jsonl",Collector:spool.CollectorIdentity{ExecutablePath:"fixture.exe",ExecutableSHA256:strings.Repeat("3",64)},CreatedAt:"2026-12-08T12:00:00.123456Z",CompletedAt:"2026-12-08T12:00:01.123456Z"}
    input:=generationrecorder.RollingPreparedInput{Ready:receipt(r),Manifest:m,SignedInventory:signed}
    run:=func(in generationrecorder.RollingPreparedInput,commit bool)(asa1BatchRegistration,error){
        t.Helper()
        tx,err:=conn.Begin(ctx);if err!=nil{t.Fatal(err)}
        defer tx.Rollback(context.Background())
        result,err:=registerASA1BatchTx(ctx,tx,in)
        if err==nil&&commit{err=tx.Commit(ctx)}
        return result,err
    }
    first,err:=run(input,true)
    if err!=nil||first.SQLBatchID<1||first.Existing{t.Fatalf("fresh: %+v %v",first,err)}
    retry,err:=run(input,true)
    if err!=nil||retry.SQLBatchID!=first.SQLBatchID||!retry.Existing{t.Fatalf("exact retry: %+v %v",retry,err)}
    conflict:=input;conflict.Manifest.Collector.ExecutablePath="different.exe"
    if _,err=run(conflict,false);err==nil{t.Fatal("conflicting manifest admitted")}
    bad:=input;bad.Ready.ReceiptSHA256=strings.Repeat("4",64)
    if _,err=run(bad,false);err==nil{t.Fatal("wrong receipt digest admitted")}
    var n int
    if err=conn.QueryRow(ctx,"SELECT count(*) FROM fi.source_batch WHERE rolling_source_id='test.invalid'").Scan(&n);err!=nil||n!=1{t.Fatalf("parent count %d: %v",n,err)}
    if _,err=conn.Exec(ctx,asa1BatchOriginRollback);err==nil{t.Fatal("rollback with existing native evidence allowed")}
    exec(asa1AcceptedOriginCandidate)
    exec(asa1AcceptedOriginRollback)
    exec(asa1AcceptedOriginCandidate)
    // Exercise original-bound ordered source proof with a separate
    // read-only PostgreSQL snapshot and a same-count field mutation.
    accumulator,err:=newASA1SourceAccumulator(input)
    if err!=nil{t.Fatal(err)}
    for ordinal:=int64(1);ordinal<=18;ordinal++{
        raw:=[]byte("012345678\n")
        var source SourceRecord
        source.Record=spool.Record{Version:SpoolRecordVersion,RecordKind:"CollectorIdentity",ScopeID:"proof-scope"}
        source.privateASA1Support=&records.ProcessIdentityObservation{ObservedAt:"2026-12-08T12:00:00.123456789Z",CollectionMethod:records.ProcessIdentityCollectionMethod,Computer:records.ComputerIdentity{NetBIOSName:"TEST"},Token:records.ProcessTokenObservation{User:records.TokenPrincipalObservation{SID:"S-1-5-18"},TokenTypeRaw:"1",TokenTypeName:"Primary",ElevationTypeRaw:"2",ElevationTypeName:"Full"}}
        source.WrittenAtUTC=time.Date(2026,12,8,12,0,0,123456789,time.UTC)
        source.RecordBytes=len(raw)
        source.RecordDigest=sha256.Sum256(raw)
        if err=accumulator.add(rollingPreparedRecord{ordinal:ordinal,source:source});err!=nil{t.Fatal(err)}
        _,err=conn.Exec(ctx,`INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,written_at,record_bytes,record_sha256,ingest_version)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8,'test')`,first.SQLBatchID,ordinal,source.Record.Version,source.Record.RecordKind,source.Record.ScopeID,source.WrittenAtUTC,source.RecordBytes,source.RecordDigest[:])
        if err!=nil{t.Fatal(err)}
    }
    sourceEvidence,err:=accumulator.finish()
    if err!=nil{t.Fatal(err)}
    proveSource:=func()error{
        t.Helper()
        tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if err!=nil{return err}
        defer tx.Rollback(context.Background())
        return verifyASA1SourceSnapshot(ctx,tx,first.SQLBatchID,sourceEvidence)
    }
    if err=proveSource();err!=nil{t.Fatalf("exact source proof: %v",err)}
    for _,mutation:=range []struct{change,restore string}{
        {"scope_id='different-scope'","scope_id='proof-scope'"},
        {"record_kind='FileObservation'","record_kind='CollectorIdentity'"},
        {"written_at=written_at+interval '1 microsecond'","written_at=written_at-interval '1 microsecond'"},
        {"record_sha256=decode(repeat('f',64),'hex')","record_sha256=decode('"+hex.EncodeToString(sha256SumFixture())+"','hex')"},
    }{
        // Admin fault injection in disposable CI only.
        if _,err=conn.Exec(ctx,"UPDATE fi.source_record SET "+mutation.change+" WHERE source_batch_id=$1 AND record_ordinal=1",first.SQLBatchID);err!=nil{t.Fatal(err)}
        if err=proveSource();err==nil{t.Fatalf("source mutation passed: %s",mutation.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi.source_record SET "+mutation.restore+" WHERE source_batch_id=$1 AND record_ordinal=1",first.SQLBatchID);err!=nil{t.Fatal(err)}
    }
    if err=proveSource();err!=nil{t.Fatal(err)}
    // Dispose of only synthetic fixture rows before the USN tests.
    if _,err=conn.Exec(ctx,"DELETE FROM fi.source_record WHERE source_batch_id=$1",first.SQLBatchID);err!=nil{t.Fatal(err)}
    var allowed bool
    if err=conn.QueryRow(ctx,`SELECT NOT has_table_privilege('fi_c1_writer','fi.asa1_batch_acceptance','INSERT')
      AND has_table_privilege('fi_c1_publisher','fi.asa1_batch_acceptance','INSERT')
      AND NOT has_table_privilege('fi_c1_publisher','fi.asa1_batch_acceptance','UPDATE')`).Scan(&allowed);err!=nil||!allowed{t.Fatal("acceptance role isolation",err)}
    // Structural SQL fixture only: admin seeds raw evidence, NOT a B pass.
    // A separate native batch is the selective consumer.
    var childID int64
    err=conn.QueryRow(ctx,`INSERT INTO fi.source_batch
       (rolling_source_id,batch_id,rolling_receipt_sha256,rolling_inventory_sha256,manifest_version,
        target_batch_size,record_count,data_bytes,data_sha256,data_file,collector_executable_path,
        collector_executable_sha256,created_at,completed_at,manifest_bytes,manifest_sha256,
        manifest_artifact_name,data_artifact_name)
       SELECT rolling_source_id,'consumer',decode(repeat('a',64),'hex'),rolling_inventory_sha256,manifest_version,
        target_batch_size,record_count,data_bytes,data_sha256,'batch-consumer.jsonl',collector_executable_path,
        collector_executable_sha256,created_at,completed_at,manifest_bytes,manifest_sha256,
        'batch-consumer.manifest.json','batch-consumer.jsonl'
       FROM fi.source_batch WHERE source_batch_id=$1 RETURNING source_batch_id`,first.SQLBatchID).Scan(&childID)
    if err!=nil{t.Fatal(err)}
    var volumeID int64
    err=conn.QueryRow(ctx,`INSERT INTO fi.ntfs_volume(source_id,identity_method_version,volume_guid,volume_serial)
      VALUES('test.invalid','volume-method','volume-guid',123) RETURNING ntfs_volume_id`).Scan(&volumeID)
    if err!=nil{t.Fatal(err)}
    parent:=func(ordinal int,kind string)int64{
        t.Helper()
        var id int64
        err:=conn.QueryRow(ctx,`INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,written_at,record_bytes,record_sha256,ingest_version)
           VALUES($1,$2,'fi-spool-record/0.1',$3,'volume-test',now(),10,decode(repeat('b',64),'hex'),'test') RETURNING source_record_id`,first.SQLBatchID,ordinal,kind).Scan(&id)
        if err!=nil{t.Fatal(err)}
        return id
    }
    hID,cID:=parent(1,"USNVolumeHeader"),parent(2,"USNVolumeChange")
    _,err=conn.Exec(ctx,`INSERT INTO fi.usn_volume_header(source_record_id,source_id,captured_at,collection_method,capture_scope_id,ntfs_volume_id,journal_id,start_usn,next_usn,source_batch_sha256,source_record_count)
       VALUES($1,'test.invalid','2026-12-08T12:00:00.123456Z','WindowsNTFSUSNJournalV0','volume-test',$2,1,100,200,decode(repeat('c',64),'hex'),1)`,hID,volumeID)
    if err!=nil{t.Fatal(err)}
    _,err=conn.Exec(ctx,`INSERT INTO fi.usn_volume_change(source_record_id,source_id,capture_scope_id,journal_id,start_usn,next_usn,source_batch_sha256,source_record_count,change_ordinal,file_identity_method,file_reference_number,file_sequence_number,parent_identity_method,parent_reference_number,parent_sequence_number,usn,event_timestamp,major_version,minor_version,reason_raw,source_info_raw,security_id,file_attributes_raw,file_name_utf16le)
       VALUES($1,'test.invalid','volume-test',1,100,200,decode(repeat('c',64),'hex'),1,0,'file-method',42,2,'file-method',1,1,104,'2026-12-08T12:00:00.123456Z',2,0,0,0,0,0,decode('6100','hex'))`,cID)
    if err!=nil{t.Fatal(err)}
    // B independently derives typed values from original payload; the
    // candidate's numeric COPY fields are deliberately left empty.
    rawProof:=newASA1RawUSNAccumulator(input.Ready.ReceiptSHA256,"test.invalid")
    var rawSource SourceRecord
    rawSource.Record=spool.Record{RecordKind:"USNVolumeChange",ScopeID:"volume-test"}
    rawSource.privateC1ValidatedUSNChange=&usnVolumeChangeCopyCandidate{payload:usnVolumeChangePayload{
        CaptureScopeID:"volume-test",JournalID:"1",StartUSN:"100",NextUSN:"200",
        SourceBatchSHA256:strings.Repeat("c",64),SourceRecordCount:1,RecordOrdinal:0,
        Change:records.USNChangeObservation{MajorVersion:"2",MinorVersion:"0",
            FileIdentity:records.NTFSObjectIdentity{MethodVersion:"file-method",FileReferenceNumber:"42",SequenceNumber:"2"},
            ParentIdentity:records.NTFSObjectIdentity{MethodVersion:"file-method",FileReferenceNumber:"1",SequenceNumber:"1"},
            USN:"104",Timestamp:"2026-12-08T12:00:00.123456789Z",ReasonRaw:"0",SourceInfoRaw:"0",
            SecurityID:"0",FileAttributesRaw:"0",FileNameUTF16LEBase64URL:"YQA"},
    }}
    if err=rawProof.add(rollingPreparedRecord{ordinal:2,source:rawSource});err!=nil{t.Fatal(err)}
    rawEvidence:=rawProof.finish()
    verifyRaw:=func()error{
        t.Helper()
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e}
        defer tx.Rollback(context.Background())
        return verifyASA1RawUSNSnapshot(ctx,tx,first.SQLBatchID,input.Ready.ReceiptSHA256,"test.invalid",rawEvidence)
    }
    if err=verifyRaw();err!=nil{t.Fatalf("exact raw typed proof: %v",err)}
    for _,mutation:=range []struct{change,restore string}{
        {"file_reference_number=43","file_reference_number=42"},
        {"parent_reference_number=2","parent_reference_number=1"},
        {"file_sequence_number=3","file_sequence_number=2"},
        {"reason_raw=256","reason_raw=0"},
        {"source_info_raw=1","source_info_raw=0"},
        {"security_id=1","security_id=0"},
        {"file_attributes_raw=1","file_attributes_raw=0"},
        {"file_name_utf16le=decode('6200','hex')","file_name_utf16le=decode('6100','hex')"},
        {"event_timestamp=event_timestamp+interval '1 microsecond'","event_timestamp=event_timestamp-interval '1 microsecond'"},
        {"journal_id=2","journal_id=1"},
        {"source_record_id="+strconv.FormatInt(hID,10),"source_record_id="+strconv.FormatInt(cID,10)},
    }{
        // Disposable CI fault injection only. Each probe preserves count.
        if _,err=conn.Exec(ctx,"UPDATE fi.usn_volume_change SET "+mutation.change+" WHERE source_record_id=$1",cID);err!=nil{t.Fatal(err)}
        if err=verifyRaw();err==nil{t.Fatalf("typed mutation passed: %s",mutation.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi.usn_volume_change SET "+mutation.restore+" WHERE source_id='test.invalid'");err!=nil{t.Fatal(err)}
    }
    if err=verifyRaw();err!=nil{t.Fatal(err)}
    headerProof:=newASA1USNMetadataAccumulator(input.Ready.ReceiptSHA256,"test.invalid")
    var headerSource SourceRecord
    headerSource.Record=spool.Record{RecordKind:"USNVolumeHeader",ScopeID:"volume-test"}
    headerSource.privateC1ValidatedUSNHeader=&usnVolumeHeaderPayload{Version:"fi-usn-volume-source/1",ObservedAt:"2026-12-08T12:00:00.123456789Z",CollectionMethod:"WindowsNTFSUSNJournalV0",CaptureScopeID:"volume-test",JournalID:"1",VolumeIdentity:records.VolumeIdentity{MethodVersion:"volume-method",VolumeGUID:"volume-guid",VolumeSerial:"123"},StartUSN:"100",NextUSN:"200",SourceBatchSHA256:strings.Repeat("c",64),SourceRecordCount:1}
    if err=headerProof.add(rollingPreparedRecord{ordinal:1,source:headerSource});err!=nil{t.Fatal(err)}
    headerEvidence:=headerProof.finish().Headers
    proveHeader:=func()error{
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e}
        defer tx.Rollback(context.Background())
        return verifyASA1USNMetadataRows(ctx,tx,first.SQLBatchID,input.Ready.ReceiptSHA256,"test.invalid","header","USNVolumeHeader",asa1USNHeaderReadbackSQL,12,headerEvidence)
    }
    if err=proveHeader();err!=nil{t.Fatal(err)}
    for _,mutation:=range []struct{change,restore string}{
        {"source_record_count=2","source_record_count=1"},
        {"source_contract_version='fi-usn-volume-source/2'","source_contract_version='fi-usn-volume-source/1'"},
        {"journal_id=2","journal_id=1"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi.usn_volume_header SET "+mutation.change+" WHERE source_record_id=$1",hID);err!=nil{t.Fatal(err)}
        if err=proveHeader();err==nil{t.Fatalf("header corruption passed: %s",mutation.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi.usn_volume_header SET "+mutation.restore+" WHERE source_record_id=$1",hID);err!=nil{t.Fatal(err)}
    }
    if _,err=conn.Exec(ctx,"UPDATE fi.ntfs_volume SET volume_serial=124 WHERE ntfs_volume_id=$1",volumeID);err!=nil{t.Fatal(err)}
    if err=proveHeader();err==nil{t.Fatal("wrong physical volume identity passed")}
    if _,err=conn.Exec(ctx,"UPDATE fi.ntfs_volume SET volume_serial=123 WHERE ntfs_volume_id=$1",volumeID);err!=nil{t.Fatal(err)}
    if err=proveHeader();err!=nil{t.Fatal(err)}
    demand:=c1V1Demand{interval:c1V1Interval{"volume-test","1","100","200",strings.Repeat("c",64)},volume:records.VolumeIdentity{MethodVersion:"volume-method",VolumeGUID:"volume-guid",VolumeSerial:"123"},identity:records.NTFSObjectIdentity{MethodVersion:"file-method",FileReferenceNumber:"42",SequenceNumber:"2"},triggers:[]string{"104"},counts:map[string]int64{"104":1}}
    check:=func(batch int64,d c1V1Demand)error{
        t.Helper()
        tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if err!=nil{t.Fatal(err)}
        defer tx.Rollback(context.Background())
        return asa1CheckSelectiveInterval(ctx,tx,"test.invalid",batch,[]c1V1Demand{d})
    }
    // Upgrade the fixture's selective FK to the original volume header.
    exec(sorPostgreSQLDatabaseMigration0015Asset)
    var objectID int64
    err=conn.QueryRow(ctx,`INSERT INTO fi.ntfs_object(ntfs_volume_id,identity_method_version,file_reference_number,sequence_number)
      VALUES($1,'file-method',42,2) RETURNING ntfs_object_id`,volumeID).Scan(&objectID)
    if err!=nil{t.Fatal(err)}
    // Structural fixtures exercise every field and relationship independently
    // of the SQL projector; actual producer validation has separate tests.
    at:=time.Date(2026,12,8,12,0,4,0,time.UTC)
    volume:=records.VolumeIdentity{MethodVersion:"volume-method",VolumeGUID:"volume-guid",VolumeSerial:"123"}
    identity:=records.NTFSObjectIdentity{MethodVersion:"file-method",FileReferenceNumber:"42",SequenceNumber:"2"}
    exclusionID:=parent(3,"USNCustodyExclusion")
    scopedID:=parent(4,"USNScopedCapture")
    // Scoped source_record envelope has governed scope, unlike raw volume.
    exec("UPDATE fi.source_record SET scope_id='governed-test' WHERE source_record_id="+strconv.FormatInt(scopedID,10))
    _,err=conn.Exec(ctx,`INSERT INTO fi.usn_custody_exclusion(source_record_id,source_id,observed_at,capture_scope_id,ntfs_volume_id,journal_id,start_usn,next_usn,original_read_sha256,retained_batch_sha256,excluded_records_sha256,original_record_count,retained_record_count,excluded_record_count,policy)
      VALUES($1,'test.invalid',$2,'volume-test',$3,1,100,200,decode(repeat('c',64),'hex'),decode(repeat('c',64),'hex'),decode(repeat('d',64),'hex'),1,1,0,'None')`,exclusionID,at,volumeID)
    if err!=nil{t.Fatal(err)}
    _,err=conn.Exec(ctx,`INSERT INTO fi.usn_scoped_capture(source_record_id,captured_at,collection_method,capture_scope_id,governed_scope_id,ntfs_volume_id,root_ntfs_object_id,journal_id,start_usn,next_usn,source_batch_sha256,source_record_count,included_record_count,governed_record_count,unresolved_record_count,proven_outside_record_count)
      VALUES($1,$2,'WindowsNTFSUSNJournalV0','volume-test','governed-test',$3,$4,1,100,200,decode(repeat('c',64),'hex'),1,1,1,0,0)`,scopedID,at,volumeID,objectID)
    if err!=nil{t.Fatal(err)}
    _,err=conn.Exec(ctx,`INSERT INTO fi.usn_scoped_change(source_record_id,change_ordinal,file_ntfs_object_id,parent_ntfs_object_id,usn,event_timestamp,major_version,minor_version,scope_class,scope_reason,reason_raw,source_info_raw,security_id,file_attributes_raw,file_name_utf16le)
      VALUES($1,1,$2,$2,104,$3,2,0,'Governed','fixture',0,0,0,0,decode('6100','hex'))`,scopedID,objectID,at)
    if err!=nil{t.Fatal(err)}
    // Exercise the normalized writer's actual origin check on the exact
    // registered native batch before B acceptance. Legacy SQL must still
    // reject it, as must a different batch, source or scope. All fixture
    // relations and mutations below are rolled back.
    func(){
        tx,e:=conn.Begin(ctx);if e!=nil{t.Fatal(e)}
        defer tx.Rollback(context.Background())
        if _,e=tx.Exec(ctx,`CREATE SCHEMA fi_ci_usn_normalized;
          CREATE TABLE fi_ci_usn_normalized.interval(id bigint PRIMARY KEY,source_id text,capture_scope_id text,journal_id numeric,start_usn numeric,next_usn numeric,digest bytea,record_count integer);
          INSERT INTO fi_ci_usn_normalized.interval VALUES(1,'test.invalid','volume-test',1,100,200,decode(repeat('c',64),'hex'),1);
          CREATE TEMP TABLE fi_usn_normalized_stage(source_record_id bigint,interval_id bigint,ordinal integer,scope_class text,scope_reason text) ON COMMIT DROP;`);e!=nil{t.Fatal(e)}
        native:=context.WithValue(ctx,asa1ProjectionBatchKey{},first.SQLBatchID)
        wrong:=context.WithValue(ctx,asa1ProjectionBatchKey{},first.SQLBatchID+1)
        for _,raw:=range []bool{true,false}{
            if _,e=tx.Exec(ctx,"TRUNCATE pg_temp.fi_usn_normalized_stage");e!=nil{t.Fatal(e)}
            if raw{_,e=tx.Exec(ctx,"INSERT INTO pg_temp.fi_usn_normalized_stage VALUES($1,1,0,NULL,NULL)",cID)}else{_,e=tx.Exec(ctx,"INSERT INTO pg_temp.fi_usn_normalized_stage VALUES($1,1,0,'Governed','fixture')",scopedID)}
            if e!=nil{t.Fatal(e)}
            check:=func(c context.Context,want bool){
                t.Helper()
                bad,e:=normalizedUSNDisposable.originConflict(c,tx,raw)
                if e!=nil||bad!=want{t.Fatalf("normalized native origin raw=%v conflict=%v want=%v: %v",raw,bad,want,e)}
            }
            check(native,false)
            check(wrong,true)
            check(ctx,true)
            if _,e=tx.Exec(ctx,"UPDATE fi_ci_usn_normalized.interval SET source_id='wrong.invalid'");e!=nil{t.Fatal(e)}
            check(native,true)
            if _,e=tx.Exec(ctx,"UPDATE fi_ci_usn_normalized.interval SET source_id='test.invalid',capture_scope_id='volume-wrong'");e!=nil{t.Fatal(e)}
            check(native,true)
            if _,e=tx.Exec(ctx,"UPDATE fi_ci_usn_normalized.interval SET capture_scope_id='volume-test'");e!=nil{t.Fatal(e)}
        }
    }()
    var exclusion,scoped SourceRecord
    exclusion.Record=spool.Record{RecordKind:"USNCustodyExclusion",ScopeID:"volume-test"}
    exclusion.privateC1ValidatedUSNExclusion=&records.USNCustodyExclusionReceipt{Version:records.USNCustodyExclusionVersion,ObservedAt:at.Format(time.RFC3339Nano),CaptureScopeID:"volume-test",JournalID:"1",VolumeIdentity:volume,StartUSN:"100",NextUSN:"200",OriginalReadSHA256:strings.Repeat("c",64),RetainedBatchSHA256:strings.Repeat("c",64),ExcludedRecordsSHA256:strings.Repeat("d",64),OriginalRecordCount:1,RetainedRecordCount:1,Policy:"None"}
    scoped.Record=spool.Record{RecordKind:"USNScopedCapture",ScopeID:"governed-test"}
    scoped.privateC1ValidatedUSNScoped=&usnScopedCapturePayload{CaptureScopeID:"volume-test",GovernedScopeID:"governed-test",RootIdentity:identity,CapturedAt:at.Format(time.RFC3339Nano),CollectionMethod:"WindowsNTFSUSNJournalV0",JournalID:"1",VolumeIdentity:volume,StartUSN:"100",NextUSN:"200",SourceBatchSHA256:strings.Repeat("c",64),SourceRecordCount:1,IncludedRecordCount:1,GovernedRecordCount:1,
        Included:[]usnScopedChangePayload{{Class:"Governed",Reason:"fixture",Source:records.USNChangeObservation{MajorVersion:"2",MinorVersion:"0",FileIdentity:identity,ParentIdentity:identity,USN:"104",Timestamp:at.Format(time.RFC3339Nano),ReasonRaw:"0",SourceInfoRaw:"0",SecurityID:"0",FileAttributesRaw:"0",FileNameUTF16LEBase64URL:"YQA"}}}}
    additional:=newASA1USNAdditionalAccumulator(input.Ready.ReceiptSHA256,"test.invalid")
    if err=additional.add(rollingPreparedRecord{ordinal:3,source:exclusion});err!=nil{t.Fatal(err)}
    if err=additional.add(rollingPreparedRecord{ordinal:4,source:scoped});err!=nil{t.Fatal(err)}
    additionalEvidence:=additional.finish()
    proveAdditional:=func()error{
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e}
        defer tx.Rollback(context.Background())
        return verifyASA1USNAdditionalSnapshot(ctx,tx,first.SQLBatchID,input.Ready.ReceiptSHA256,"test.invalid",additionalEvidence)
    }
    if err=proveAdditional();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{table,change,restore string;id int64}{
        {"usn_custody_exclusion","original_read_sha256=decode(repeat('a',64),'hex')","original_read_sha256=decode(repeat('c',64),'hex')",exclusionID},
        {"usn_custody_exclusion","excluded_records_sha256=decode(repeat('a',64),'hex')","excluded_records_sha256=decode(repeat('d',64),'hex')",exclusionID},
        {"usn_scoped_capture","next_usn=201","next_usn=200",scopedID},
        {"usn_scoped_change","scope_reason='wrong'","scope_reason='fixture'",scopedID},
        {"usn_scoped_change","file_name_utf16le=decode('6200','hex')","file_name_utf16le=decode('6100','hex')",scopedID},
        {"usn_scoped_change","change_ordinal=2","change_ordinal=1",scopedID},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.change+" WHERE source_record_id=$1",m.id);err!=nil{t.Fatal(err)}
        if err=proveAdditional();err==nil{t.Fatalf("USN additional corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.restore+" WHERE source_record_id=$1",m.id);err!=nil{t.Fatal(err)}
    }
    if err=proveAdditional();err!=nil{t.Fatal(err)}
    conservation:=func(batch int64)(asa1USNIntervalSummary,error){
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return asa1USNIntervalSummary{},e}
        defer tx.Rollback(context.Background())
        return verifyASA1USNConservationSnapshot(ctx,tx,batch,"test.invalid")
    }
    s,err:=conservation(first.SQLBatchID)
    if err!=nil||s.Intervals!=1||s.Attested!=1{t.Fatalf("complete attested interval: %+v %v",s,err)}
    // Other registered but unaccepted batches cannot complete a proof.
    for _,move:=range []struct{id int64;want asa1USNIntervalSummary}{
        {exclusionID,asa1USNIntervalSummary{Intervals:1,ReceiptMissing:1}},
        {cID,asa1USNIntervalSummary{Intervals:1,RetainedIncomplete:1}},
        {hID,asa1USNIntervalSummary{Intervals:1,HeaderMissing:1}},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi.source_record SET source_batch_id=$1 WHERE source_record_id=$2",childID,move.id);err!=nil{t.Fatal(err)}
        s,err=conservation(first.SQLBatchID)
        if err!=nil||s!=move.want{t.Fatalf("incomplete interval classification: %+v wanted %+v %v",s,move.want,err)}
        if _,err=conn.Exec(ctx,"UPDATE fi.source_record SET source_batch_id=$1 WHERE source_record_id=$2",first.SQLBatchID,move.id);err!=nil{t.Fatal(err)}
    }
    // A complete-looking count with the wrong declared count or digest
    // must fail rather than be called a separate complete interval.
    for _,m:=range []struct{change,restore string}{
        {"source_record_count=2","source_record_count=1"},
        {"source_batch_sha256=decode(repeat('a',64),'hex')","source_batch_sha256=decode(repeat('c',64),'hex')"},
        {"usn=200","usn=104"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi.usn_volume_change SET "+m.change+" WHERE source_record_id=$1",cID);err!=nil{t.Fatal(err)}
        if _,err=conservation(first.SQLBatchID);err==nil{t.Fatalf("contradictory interval passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi.usn_volume_change SET "+m.restore+" WHERE source_record_id=$1",cID);err!=nil{t.Fatal(err)}
    }
    // Exercise the actual Security COPY writer with a typed fixture.
    // This is structural relational fault injection, not a signed event fixture.
    securityID:=parent(5,"WindowsSecurityEvent")
    securityAt:=time.Date(2026,12,8,12,0,6,123456000,time.UTC)
    v:=records.WindowsSecurityEventObservation{ObservedAt:securityAt.Format(time.RFC3339Nano),
        TimeCreated:securityAt.Add(-time.Second).Format(time.RFC3339Nano),CollectionMethod:"fixture",
        Channel:"Security",Provider:"Microsoft-Windows-Security-Auditing",EventID:"4663",
        EventRecordID:"18446744073709551615",Computer:"fixture",AuditResult:"Success",ScopeBasis:"PathMatched",
        SubjectUserName:"user",ObjectName:"file",RawXML:"<Event/>",
        MatchedScopes:[]records.WindowsSecurityMatchedScope{{ScopeID:"scope-1",GovernedRoot:"root-1"},{ScopeID:"scope-2",GovernedRoot:"root-2"}},
        Fields:[]records.WindowsSecurityEventField{{Name:"Name",Value:"first"},{Name:"Name",Value:""}},
    }
    var securitySource SourceRecord
    securitySource.Record=spool.Record{RecordKind:"WindowsSecurityEvent",ScopeID:"volume-test"}
    p:=securityBulkRecord{value:v,observedAt:securityAt,timeCreated:securityAt.Add(-time.Second),eventID:4663,
        eventRecordID:usnVolumeNumeric(^uint64(0)),sourceRecordID:securityID,sourceBatchID:first.SQLBatchID,ordinal:5,prepared:securitySource}
    security:=newASA1SecurityAccumulator(input.Ready.ReceiptSHA256)
    if err=security.add(rollingPreparedRecord{ordinal:5,source:securitySource,selectedSinglePass:true,security:&p});err!=nil{t.Fatal(err)}
    securityEvidence:=security.finish()
    txSecurity,err:=conn.Begin(ctx)
    if err!=nil{t.Fatal(err)}
    err=copySecurityBulkWithParents(context.WithValue(ctx,privateP6SourceAlreadyInsertedKey{},true),txSecurity,first.SQLBatchID,[]securityBulkRecord{p},&ingestStageProfile{},[]int64{securityID})
    if err!=nil{_ =txSecurity.Rollback(context.Background());t.Fatal(err)}
    if err=txSecurity.Commit(ctx);err!=nil{t.Fatal(err)}
    proveSecurity:=func()error{
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e}
        defer tx.Rollback(context.Background())
        return verifyASA1SecuritySnapshot(ctx,tx,first.SQLBatchID,input.Ready.ReceiptSHA256,securityEvidence)
    }
    if err=proveSecurity();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{table,change,restore,where string}{
        {"windows_security_event","subject_user_name='wrong'","subject_user_name='user'",""},
        {"windows_security_event","event_record_id=1","event_record_id=18446744073709551615",""},
        {"windows_security_event","version=''","version=NULL",""},
        {"windows_security_event","raw_xml_sha256=decode(repeat('a',64),'hex')","raw_xml_sha256=decode('"+func()string{h:=sha256.Sum256([]byte(v.RawXML));return hex.EncodeToString(h[:])}()+"','hex')",""},
        {"windows_security_event_scope","governed_root='wrong'","governed_root='root-1'"," AND scope_ordinal=1"},
        {"windows_security_event_field","value='wrong'","value=''"," AND field_ordinal=2"},
        {"windows_security_event_field","field_ordinal=3","field_ordinal=2"," AND name='Name' AND value=''"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.change+" WHERE source_record_id=$1"+m.where,securityID);err!=nil{t.Fatal(err)}
        if err=proveSecurity();err==nil{t.Fatalf("Security corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.restore+" WHERE source_record_id=$1"+m.where,securityID);err!=nil{t.Fatal(err)}
    }
    if err=proveSecurity();err!=nil{t.Fatal(err)}
    // B coverage is derived from the typed original, not COPY row values.
    coverageID:=parent(6,"WindowsSecurityCoverage")
    coverageAt:=time.Date(2026,12,8,12,0,3,123456000,time.UTC)
    policy:=records.WindowsSecurityAuditPolicyObservation{SubcategoryGUID:"{11111111-1111-1111-1111-111111111111}",AuditingInformation:"Success",SuccessEnabled:true}
    cv:=records.WindowsSecurityCoverageObservation{ObservedAt:coverageAt.Format(time.RFC3339Nano),CollectionMethod:records.WindowsSecurityCollectionMethod,SecurityLogReadable:true,Status:records.WindowsSecurityCoverageReady,
        FileSystemPolicy:policy,HandleManipulationPolicy:policy,DetailedFileSharePolicy:policy,AuditPolicyChangePolicy:policy,
        Roots:[]records.WindowsSecurityRootAuditCoverage{{ScopeID:"root-a",GovernedRoot:"root-1",SACLState:"Present",RecommendedChangeAuditPresent:true},{ScopeID:"root-b",GovernedRoot:"root-2",SACLState:"Error",ReasonCode:"NotKnown"}}}
    cv.AuditPolicyChangePolicy.ReasonCode="fixture"
    coverageSource:=SourceRecord{Record:spool.Record{RecordKind:"WindowsSecurityCoverage",ScopeID:"volume-test"},RecordBytes:100,PrivateFamilyP3Coverage:&privateFamilyP3CoverageValue{value:cv,observedAt:coverageAt}}
    ca:=newASA1CoverageAccumulator(input.Ready.ReceiptSHA256)
    if err=ca.add(rollingPreparedRecord{ordinal:6,source:coverageSource});err!=nil{t.Fatal(err)}
    gapID:=parent(7,"WindowsSecurityContinuityGap")
    gapValue:=records.WindowsSecurityContinuityGapObservation{ObservedAt:coverageAt.Format("2006-01-02T15:04:05.000000000Z"),CollectionMethod:records.WindowsSecurityCollectionMethod,Channel:"Security",ScopeID:"volume-test",ReasonCode:"SecurityLogRecordsOverwritten",
        CheckpointEventRecordID:"9223372036854775808",CurrentOldestEventRecordID:"9223372036854775810",CurrentNewestEventRecordID:"9223372036854775820",
        CoverageState:records.WindowsSecurityContinuityGapCoverageIncomplete,ReconciliationAction:records.WindowsSecurityContinuityGapReconcileCurrentStateBaseline}
    if err=records.ValidateWindowsSecurityContinuityGapObservation(gapValue);err!=nil{t.Fatal(err)}
    gapSource:=SourceRecord{Record:spool.Record{RecordKind:"WindowsSecurityContinuityGap",ScopeID:"volume-test"},privateASA1SecurityGap:&gapValue}
    if err=ca.add(rollingPreparedRecord{ordinal:7,source:gapSource});err!=nil{t.Fatal(err)}
    ce:=ca.finish()
    ctxCoverage,err:=conn.Begin(ctx)
    if err!=nil{t.Fatal(err)}
    cb:=newSecurityCoverageBulkState(&ingestStageProfile{})
    if err=cb.add(ctx,ctxCoverage,coverageID,coverageSource);err==nil{err=cb.flush(ctx,ctxCoverage)}
    if err!=nil{_ =ctxCoverage.Rollback(context.Background());t.Fatal(err)}
    if err=ProjectSourceRecord(ctx,ctxCoverage,"test.invalid",gapID,gapSource);err!=nil{_ =ctxCoverage.Rollback(context.Background());t.Fatal(err)}
    if err=ctxCoverage.Commit(ctx);err!=nil{t.Fatal(err)}
    proveCoverage:=func()error{
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e};defer tx.Rollback(context.Background())
        return verifyASA1CoverageSnapshot(ctx,tx,first.SQLBatchID,input.Ready.ReceiptSHA256,ce)
    }
    if err=proveCoverage();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{table,change,restore,where string}{
        {"windows_security_coverage","security_log_readable=false","security_log_readable=true",""},
        {"windows_security_audit_policy","success_enabled=false","success_enabled=true"," AND policy_kind='FileSystem'"},
        {"windows_security_audit_policy","reason_code='changed'","reason_code='fixture'"," AND policy_kind='AuditPolicyChange'"},
        {"windows_security_root_coverage","governed_root='wrong'","governed_root='root-1'"," AND root_ordinal=1"},
        {"windows_security_root_coverage","root_ordinal=3","root_ordinal=2"," AND scope_id='root-b'"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.change+" WHERE source_record_id=$1"+m.where,coverageID);err!=nil{t.Fatal(err)}
        if err=proveCoverage();err==nil{t.Fatalf("Coverage corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.restore+" WHERE source_record_id=$1"+m.where,coverageID);err!=nil{t.Fatal(err)}
    }
    if err=proveCoverage();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{change,restore string}{
        {"checkpoint_event_record_id=9223372036854775809","checkpoint_event_record_id=9223372036854775808"},
        {"current_oldest_event_record_id=9223372036854775811","current_oldest_event_record_id=9223372036854775810"},
        {"current_newest_event_record_id=9223372036854775821","current_newest_event_record_id=9223372036854775820"},
        {"scope_id='wrong'","scope_id='volume-test'"},
        {"reason_code='SecurityLogResetOrCleared'","reason_code='SecurityLogRecordsOverwritten'"},
        {"observed_at=observed_at+interval '1 second'","observed_at=observed_at-interval '1 second'"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi.windows_security_continuity_gap SET "+m.change+" WHERE source_record_id=$1",gapID);err!=nil{t.Fatal(err)}
        if err=proveCoverage();err==nil{t.Fatalf("Security continuity gap corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi.windows_security_continuity_gap SET "+m.restore+" WHERE source_record_id=$1",gapID);err!=nil{t.Fatal(err)}
    }
    if err=proveCoverage();err!=nil{t.Fatal(err)}
    // Original-derived File proof uses the real identity and parent COPY path.
    fileID:=parent(8,"FileObservation")
    if _,err=conn.Exec(ctx,"UPDATE fi.source_record SET scope_id=$1 WHERE source_record_id=$2",backlogFileScope,fileID);err!=nil{t.Fatal(err)}
    fv,err:=backlogFileObservation(10,"2026-12-08T12:00:03.123456000Z")
    if err!=nil{t.Fatal(err)}
    // Nonempty DACL and SACL with two exact ordered SID ACEs each.
    daclRaw,err:=hex.DecodeString("0100048000000000000000000000000014000000020030000200000000001400010000000101000000000005120000000100140002000000010100000000000513000000")
    if err!=nil{t.Fatal(err)}
    saclRaw,err:=hex.DecodeString("0100108000000000000000001400000000000000020030000200000002401400010000000101000000000005120000000280140002000000010100000000000513000000")
    if err!=nil{t.Fatal(err)}
    fv.NTFS.Security,err=records.ParseSecurityDescriptor(daclRaw)
    if err!=nil{t.Fatal(err)}
    fv.NTFS.SACL,err=records.ParseSACLDescriptor(saclRaw)
    if err!=nil{t.Fatal(err)}
    fv.NTFS.ObservationStatus=records.ObservationChangedDuringCollection
    fv.NTFS.Warnings=[]records.ObservationWarning{{Code:"MetadataChangedDuringCollection",Detail:"fixture"}}
    fp,err:=validateSourceFileObservation(fv.NTFS)
    if err!=nil{t.Fatal(err)}
    fileSource:=SourceRecord{Record:spool.Record{RecordKind:"FileObservation",ScopeID:backlogFileScope},privateC1ValidatedFile:fp,RecordBytes:100}
    fa:=newASA1FileAccumulator(input.Ready.ReceiptSHA256,"test.invalid")
    if err=fa.add(rollingPreparedRecord{ordinal:8,source:fileSource});err!=nil{t.Fatal(err)}
    fe:=fa.finish()
    fce:=fa.children.finish()
    txFile,err:=conn.Begin(ctx)
    if err!=nil{t.Fatal(err)}
    br,err:=fileBulkRecordFromValidatedSource("test.invalid",fileID,8,fp,fv.NTFS.ContentHashes,100)
    if err!=nil{_ =txFile.Rollback(context.Background());t.Fatal(err)}
    pp,mm,err:=prepareFileObservationBulk(ctx,txFile,br)
    preparedFile:=[]fileObservationBulkPrepared{{record:br,parent:pp,metadata:mm}}
    if err==nil{err=copyFileBulkRelationalRows(ctx,txFile,preparedFile,nil)}
    aceState:=newACECopyState()
    childCtx:=context.WithValue(ctx,aceCopyContextKey{},aceState)
    if err==nil{err=copyFileObservationBulkChildren(childCtx,txFile,preparedFile,nil)}
    if err==nil{err=aceState.flushAll(childCtx,txFile)}
    if err!=nil{_ =txFile.Rollback(context.Background());t.Fatal(err)}
    if err=txFile.Commit(ctx);err!=nil{t.Fatal(err)}
    proveFile:=func()error{
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e};defer tx.Rollback(context.Background())
        return verifyASA1FileSnapshot(ctx,tx,first.SQLBatchID,input.Ready.ReceiptSHA256,"test.invalid",fe)
    }
    if err=proveFile();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{table,change,restore string}{
        {"file_metadata_observation","logical_size=17","logical_size=16"},
        {"file_metadata_observation","raw_attributes=33","raw_attributes=32"},
        {"file_observation","resolved_path_utf16le=requested_path_utf16le||decode('6100','hex')","resolved_path_utf16le=requested_path_utf16le"},
        {"file_metadata_observation","last_write_time=last_write_time+interval '1 second'","last_write_time=last_write_time-interval '1 second'"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.change+" WHERE source_record_id=$1",fileID);err!=nil{t.Fatal(err)}
        if err=proveFile();err==nil{t.Fatalf("File corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.restore+" WHERE source_record_id=$1",fileID);err!=nil{t.Fatal(err)}
    }
    if _,err=conn.Exec(ctx,"UPDATE fi.ntfs_object SET file_reference_number=1011 WHERE ntfs_object_id=(SELECT ntfs_object_id FROM fi.file_observation WHERE source_record_id=$1)",fileID);err!=nil{t.Fatal(err)}
    if err=proveFile();err==nil{t.Fatal("wrong resolved File identity passed")}
    if _,err=conn.Exec(ctx,"UPDATE fi.ntfs_object SET file_reference_number=1010 WHERE ntfs_object_id=(SELECT ntfs_object_id FROM fi.file_observation WHERE source_record_id=$1)",fileID);err!=nil{t.Fatal(err)}
    if err=proveFile();err!=nil{t.Fatal(err)}
    proveFileChildren:=func()error{
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e};defer tx.Rollback(context.Background())
        return verifyASA1FileChildrenSnapshot(ctx,tx,first.SQLBatchID,input.Ready.ReceiptSHA256,fce)
    }
    if err=proveFileChildren();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{table,change,restore string}{
        {"content_hash_observation","sha256=decode(repeat('a',64),'hex')","sha256=decode('"+fv.ContentHashes.SHA256+"','hex')"},
        {"content_prefix_observation","prefix_bytes=set_byte(prefix_bytes,0,65)","prefix_bytes=set_byte(prefix_bytes,0,48)"},
        {"stream_observation","logical_size=17","logical_size=16"},
        {"stream_observation","stream_ordinal=2","stream_ordinal=1"},
        {"observation_warning","detail='wrong'","detail='fixture'"},
        {"observation_warning","detail=NULL","detail='fixture'"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.change+" WHERE source_record_id=$1",fileID);err!=nil{t.Fatal(err)}
        if err=proveFileChildren();err==nil{t.Fatalf("File child corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.restore+" WHERE source_record_id=$1",fileID);err!=nil{t.Fatal(err)}
    }
    if err=proveFileChildren();err!=nil{t.Fatal(err)}
    if _,err=conn.Exec(ctx,"DELETE FROM fi.observation_warning WHERE source_record_id=$1",fileID);err!=nil{t.Fatal(err)}
    if err=proveFileChildren();err==nil{t.Fatal("missing warning passed")}
    if _,err=conn.Exec(ctx,"INSERT INTO fi.observation_warning(source_record_id,warning_ordinal,code,detail) VALUES($1,1,'MetadataChangedDuringCollection','fixture')",fileID);err!=nil{t.Fatal(err)}
    if err=proveFileChildren();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{table,change,restore,where string}{
        {"security_observation","control=32768","control=32772",""},
        {"sacl_observation","control=32768","control=32784",""},
        {"security_observation","raw_descriptor=set_byte(raw_descriptor,1,1)","raw_descriptor=set_byte(raw_descriptor,1,0)",""},
        {"sacl_observation","raw_descriptor=set_byte(raw_descriptor,1,1)","raw_descriptor=set_byte(raw_descriptor,1,0)",""},
        {"security_ace","access_mask=3","access_mask=1"," AND ace_ordinal=0"},
        {"sacl_ace","access_mask=3","access_mask=1"," AND ace_ordinal=0"},
        {"security_ace","raw_ace=set_byte(raw_ace,4,3)","raw_ace=set_byte(raw_ace,4,1)"," AND ace_ordinal=0"},
        {"sacl_ace","ace_ordinal=2","ace_ordinal=1"," AND sid='S-1-5-19'"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.change+" WHERE source_record_id=$1"+m.where,fileID);err!=nil{t.Fatal(err)}
        if err=proveFileChildren();err==nil{t.Fatalf("File security corruption passed: %s %s",m.table,m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.restore+" WHERE source_record_id=$1"+m.where,fileID);err!=nil{t.Fatal(err)}
    }
    if err=proveFileChildren();err!=nil{t.Fatal(err)}
    if _,err=conn.Exec(ctx,"DELETE FROM fi.reparse_observation WHERE source_record_id=$1",fileID);err!=nil{t.Fatal(err)}
    if err=proveFileChildren();err==nil{t.Fatal("missing reparse observation passed")}
    // Restore through the normal projector in a fresh transaction.
    restoreReparse,err:=conn.Begin(ctx)
    if err!=nil{t.Fatal(err)}
    if err=projectReparseObservation(ctx,restoreReparse,fileID,fv.NTFS.Reparse);err!=nil{_ =restoreReparse.Rollback(context.Background());t.Fatal(err)}
    if err=restoreReparse.Commit(ctx);err!=nil{t.Fatal(err)}
    if err=proveFileChildren();err!=nil{t.Fatal(err)}
    // Use the original decoder and actual projector for all supporting rows.
    support:=newASA1SupportAccumulator(input.Ready.ReceiptSHA256,"test.invalid")
    cvSupport:=records.ProcessIdentityObservation{ObservedAt:"2026-12-08T12:00:03.123456000Z",CollectionMethod:records.ProcessIdentityCollectionMethod,
        Computer:records.ComputerIdentity{NetBIOSName:"TEST",DNSHostName:"test"},
        Token:records.ProcessTokenObservation{User:records.TokenPrincipalObservation{SID:"S-1-5-18",AccountName:"SYSTEM",NameUseRaw:"5",NameUseName:"WellKnownGroup"},
        TokenTypeRaw:"1",TokenTypeName:"Primary",ElevationTypeRaw:"2",ElevationTypeName:"Full",Elevated:true,
        Groups:[]records.TokenGroupObservation{{Index:"0",Principal:records.TokenPrincipalObservation{SID:"S-1-5-32-544"},AttributesRaw:"4",Enabled:true},{Index:"1",Principal:records.TokenPrincipalObservation{SID:"S-1-5-32-545"},AttributesRaw:"1",Mandatory:true}},
        Privileges:[]records.TokenPrivilegeObservation{{Index:"0",LUIDLow:"4294967295",LUIDHigh:"-1",Name:"FixturePrivilege",AttributesRaw:"2",Enabled:true}}}}
    // Exact binary SID/GUID bindings and nonempty relationship vectors.
    rawText:=func(h string)string{
        t.Helper()
        raw,e:=hex.DecodeString(h);if e!=nil{t.Fatal(e)}
        return base64.RawURLEncoding.EncodeToString(raw)
    }
    sid18,sid19:=rawText("010100000000000512000000"),rawText("010100000000000513000000")
    disabled:=false
    observedSupport:="2026-12-08T12:00:03.123456000Z"
    directory:=records.DirectoryPrincipalSnapshot{ObservedAt:observedSupport,CollectionMethod:records.DirectoryPrincipalCollectionMethod,
        DomainDNSName:"example.test",ServerDNSName:"dc.example.test",NamingContext:"DC=example,DC=test",
        RequestedSIDs:[]string{"S-1-5-18","S-1-5-20"},NotFoundSIDs:[]string{"S-1-5-20"},
        Principals:[]records.DirectoryPrincipalObservation{
            {SID:"S-1-5-18",SIDRawBase64URL:sid18,ObjectGUID:"00000000-0000-0000-0000-000000000001",ObjectGUIDRawBase64URL:rawText("00000000000000000000000000000001"),DistinguishedName:"CN=User,DC=example,DC=test",SAMAccountName:"user",ObjectClasses:[]string{"top","user"},UserAccountControlRaw:"512",AccountDisabled:&disabled,PrimaryGroupIDRaw:"513"},
            {SID:"S-1-5-19",SIDRawBase64URL:sid19,ObjectGUID:"00000000-0000-0000-0000-000000000002",ObjectGUIDRawBase64URL:rawText("00000000000000000000000000000002"),DistinguishedName:"CN=Group,DC=example,DC=test",ObjectClasses:[]string{"top","group"}},
        },Memberships:[]records.DirectoryMembershipObservation{{MemberSID:"S-1-5-18",GroupSID:"S-1-5-19",Source:records.DirectoryMembershipSourceGroupMember}}}
    local:=records.LocalPrincipalSnapshot{ObservedAt:observedSupport,CollectionMethod:records.LocalPrincipalCollectionMethod,ComputerName:"TEST",
        Users:[]records.LocalUserObservation{{SID:"S-1-5-18",SIDRawBase64URL:sid18,NameDisplay:"User",NameUTF16LEBase64URL:backlogFileUTF16Path("User"),FlagsRaw:"512"}},
        Groups:[]records.LocalGroupObservation{{SID:"S-1-5-19",SIDRawBase64URL:sid19,NameDisplay:"Group",NameUTF16LEBase64URL:backlogFileUTF16Path("Group"),MembershipState:records.LocalMembershipComplete}},
        Memberships:[]records.LocalGroupMembershipObservation{{GroupSID:"S-1-5-19",MemberSID:"S-1-5-18",MemberSIDRawBase64URL:sid18,SIDNameUseRaw:"1",SIDNameUseName:"User"}}}
    share:=records.SMBShareSnapshot{ObservedAt:observedSupport,CollectionMethod:records.SMBShareCollectionWindowsNetShareEnum502,
        Shares:[]records.SMBShareObservation{{NameDisplay:"Fixture",NameUTF16LEBase64URL:backlogFileUTF16Path("Fixture"),TypeRaw:"0",TypeName:records.SMBShareTypeDiskTree,LocalPathDisplay:"C:/fixture",LocalPathUTF16LEBase64URL:backlogFileUTF16Path("C:/fixture"),PermissionsRaw:"0",MaxUsesRaw:"4294967295",CurrentUses:"1",Security:fv.NTFS.Security}}}
    cases:=[]struct{kind string;value any}{
        {"CollectorIdentity",cvSupport},
        {"NTFSCollectionError",ntfsCollectionErrorPayload{PathDisplay:"C:/fixture",PathUTF16LEBase64URL:backlogFileUTF16Path("C:/fixture"),Error:"access denied"}},
        {"SupportingSourceCollectionError",supportingSourceCollectionErrorPayload{Source:"Directory",Error:"offline"}},
        {"DirectoryPrincipalSnapshot",directory},
        {"LocalPrincipalSnapshot",local},
        {"SMBShareSnapshot",share},
    }
    supportIDs:=make([]int64,len(cases))
    txSupport,err:=conn.Begin(ctx)
    if err!=nil{t.Fatal(err)}
    for i,c:=range cases{
        // parent() uses the connection outside the transaction, so
        // insert source parents through this same disposable transaction.
        ordinal:=int64(9+i)
        err=txSupport.QueryRow(ctx,`INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,written_at,record_bytes,record_sha256,ingest_version)
            VALUES($1,$2,'fi-spool-record/0.1',$3,'volume-test',now(),10,decode(repeat('b',64),'hex'),'test') RETURNING source_record_id`,first.SQLBatchID,ordinal,c.kind).Scan(&supportIDs[i])
        if err!=nil{_ =txSupport.Rollback(context.Background());t.Fatal(err)}
        payload,e:=json.Marshal(c.value);if e!=nil{t.Fatal(e)}
        src:=SourceRecord{Record:spool.Record{RecordKind:c.kind,ScopeID:"volume-test",Payload:payload}}
        if err=prepareASA1Support(&src);err!=nil{t.Fatal(err)}
        if err=support.add(rollingPreparedRecord{ordinal:ordinal,source:src});err!=nil{t.Fatal(err)}
        if err=ProjectSourceRecord(ctx,txSupport,"test.invalid",supportIDs[i],src);err!=nil{t.Fatal(err)}
    }
    // Native baseline observation and the existing sealed Windows receipt fixture.
    baselineSource,err:=privateC1PrepareBaselineOnce(c1BaselinePreparationFixture(t))
    if err!=nil{t.Fatal(err)}
    basePayload:=baselineSource.privateC1ValidatedBaseline
    baseScope:=baselineSource.Record.ScopeID
    errorPayload:=serverBaselineCollectionErrorPayload{Version:serverBaselineErrorVersion,RunID:basePayload.RunID,SourceVolumeScopeID:baseScope,Root:basePayload.Root,ObservedAt:observedSupport,
        Error:ntfsCollectionErrorPayload{PathDisplay:"C:/fixture",PathUTF16LEBase64URL:backlogFileUTF16Path("C:/fixture"),Error:"denied"}}
    receiptScope,receiptPayload:=serverBaselineWindowsPublication(t)
    errorRaw,err:=json.Marshal(errorPayload);if err!=nil{t.Fatal(err)}
    receiptRaw,err:=json.Marshal(receiptPayload);if err!=nil{t.Fatal(err)}
    baselineSources:=[]SourceRecord{baselineSource,
        {Record:spool.Record{RecordKind:"ServerBaselineCollectionError",ScopeID:baseScope,Payload:errorRaw}},
        {Record:spool.Record{RecordKind:"ServerBaselineReceipt",ScopeID:receiptScope,Payload:receiptRaw}}}
    var baselineIDs [3]int64
    for i,src:=range baselineSources{
        ordinal:=int64(15+i)
        err=txSupport.QueryRow(ctx,`INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,written_at,record_bytes,record_sha256,ingest_version)
            VALUES($1,$2,'fi-spool-record/0.1',$3,$4,now(),10,decode(repeat('b',64),'hex'),'test') RETURNING source_record_id`,first.SQLBatchID,ordinal,src.Record.RecordKind,src.Record.ScopeID).Scan(&baselineIDs[i])
        if err!=nil{t.Fatal(err)}
        if err=prepareASA1Support(&src);err!=nil{t.Fatal(err)}
        if err=support.add(rollingPreparedRecord{ordinal:ordinal,source:src});err!=nil{t.Fatal(err)}
        if i==0{
            v:=src.privateC1ValidatedBaseline
            volume,e:=ensureNTFSVolume(ctx,txSupport,"test.invalid",v.Evidence.NTFS.VolumeIdentity);if e!=nil{t.Fatal(e)}
            object,e:=ensureNTFSObject(ctx,txSupport,volume,v.Evidence.NTFS.ObjectIdentity);if e!=nil{t.Fatal(e)}
            copyState:=&serverBaselineObservationCopyState{}
            copyCtx:=context.WithValue(ctx,serverBaselineObservationCopyKey{},copyState)
            if err=writeResolvedServerBaselineObservation(copyCtx,txSupport,baselineIDs[i],src.Record.ScopeID,*v,volume,object);err!=nil{t.Fatal(err)}
            if err=copyState.flush(copyCtx,txSupport);err!=nil{t.Fatal(err)}
        }else if err=ProjectSourceRecord(ctx,txSupport,"test.invalid",baselineIDs[i],src);err!=nil{t.Fatal(err)}
    }
    gapUSN:=records.USNContinuityGapObservation{ObservedAt:observedSupport,CollectionMethod:records.WindowsUSNCollectionMethod,
        ScopeID:baseScope,GovernedRoot:"C:/fixture",ReasonCode:"JournalChanged",CheckpointJournalID:"18446744073709551615",CheckpointNextUSN:"100",
        CurrentJournalID:"18446744073709551614",CurrentFirstUSN:"200",CurrentLowestValidUSN:"190",CurrentNextUSN:"300",
        CoverageState:records.USNContinuityGapCoverageIncomplete,ReconciliationAction:records.USNContinuityGapReconcileBaselineAndCatchUp}
    gapRawUSN,err:=json.Marshal(gapUSN);if err!=nil{t.Fatal(err)}
    gapSrcUSN:=SourceRecord{Record:spool.Record{RecordKind:"USNContinuityGap",ScopeID:baseScope,Payload:gapRawUSN}}
    if err=prepareASA1Support(&gapSrcUSN);err!=nil{t.Fatal(err)}
    wrongGap:=gapSrcUSN;wrongGap.Record.ScopeID="wrong-scope"
    if err=prepareASA1Support(&wrongGap);err==nil{t.Fatal("USN gap rebound to wrong envelope")}
    var gapUSNID int64
    err=txSupport.QueryRow(ctx,`INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,written_at,record_bytes,record_sha256,ingest_version)
         VALUES($1,18,'fi-spool-record/0.1','USNContinuityGap',$2,now(),10,decode(repeat('b',64),'hex'),'test') RETURNING source_record_id`,first.SQLBatchID,baseScope).Scan(&gapUSNID)
    if err!=nil{t.Fatal(err)}
    if err=support.add(rollingPreparedRecord{ordinal:18,source:gapSrcUSN});err!=nil{t.Fatal(err)}
    if err=ProjectSourceRecord(ctx,txSupport,"test.invalid",gapUSNID,gapSrcUSN);err!=nil{t.Fatal(err)}
    if err=txSupport.Commit(ctx);err!=nil{t.Fatal(err)}
    supportEvidence:=support.finish()
    proveSupport:=func()error{
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e};defer tx.Rollback(context.Background())
        return verifyASA1SupportSnapshot(ctx,tx,first.SQLBatchID,input.Ready.ReceiptSHA256,supportEvidence)
    }
    if err=proveSupport();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{table,change,restore,where string;id int}{
        {"collector_identity","computer_dns_domain='wrong'","computer_dns_domain=NULL","",0},
        {"collector_token_group","attributes_raw=5","attributes_raw=4"," AND group_ordinal=0",0},
        {"collector_token_group","group_ordinal=2","group_ordinal=1"," AND principal_sid='S-1-5-32-545'",0},
        {"collector_token_privilege","luid_high=0","luid_high=-1","",0},
        {"ntfs_collection_error","error_text='wrong'","error_text='access denied'","",1},
        {"supporting_source_collection_error","source='wrong'","source='Directory'","",2},
        {"directory_principal","sam_account_name='wrong'","sam_account_name='user'"," AND principal_ordinal=1",3},
        {"directory_principal_class","object_class='wrong'","object_class='user'"," AND principal_ordinal=1 AND class_ordinal=2",3},
        {"directory_principal_snapshot","server_dns_name='wrong'","server_dns_name='dc.example.test'","",3},
        {"local_user","flags_raw=513","flags_raw=512","",4},
        {"local_group","comment_display='wrong'","comment_display=NULL","",4},
        {"local_group_membership","sid_name_use_raw=2","sid_name_use_raw=1","",4},
        {"smb_share","current_uses=2","current_uses=1","",5},
        {"smb_share_ace","access_mask=3","access_mask=1"," AND ace_ordinal=0",5},
        {"smb_share_ace","ace_ordinal=2","ace_ordinal=1"," AND sid='S-1-5-19'",5},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.change+" WHERE source_record_id=$1"+m.where,supportIDs[m.id]);err!=nil{t.Fatal(err)}
        if err=proveSupport();err==nil{t.Fatalf("support corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.restore+" WHERE source_record_id=$1"+m.where,supportIDs[m.id]);err!=nil{t.Fatal(err)}
    }
    if err=proveSupport();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{table,change,restore string;id int}{
        {"server_baseline_observation","ntfs_evidence=ntfs_evidence||'{\"unexpected\":null}'::jsonb","ntfs_evidence=ntfs_evidence-'unexpected'",0},
        {"server_baseline_observation","content_hash_evidence=content_hash_evidence||'{\"unexpected\":null}'::jsonb","content_hash_evidence=content_hash_evidence-'unexpected'",0},
        {"server_baseline_collection_error","error_text='wrong'","error_text='denied'",1},
        {"server_baseline_receipt","original_receipt=original_receipt||'{\"unexpected\":null}'::jsonb","original_receipt=original_receipt-'unexpected'",2},
        {"server_baseline_receipt","tasks_processed=51","tasks_processed=50",2},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.change+" WHERE source_record_id=$1",baselineIDs[m.id]);err!=nil{t.Fatal(err)}
        if err=proveSupport();err==nil{t.Fatalf("baseline corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+m.table+" SET "+m.restore+" WHERE source_record_id=$1",baselineIDs[m.id]);err!=nil{t.Fatal(err)}
    }
    if err=proveSupport();err!=nil{t.Fatal(err)}
    for _,m:=range []struct{change,restore string}{
        {"current_next_usn=301","current_next_usn=300"},
        {"checkpoint_journal_id=18446744073709551613","checkpoint_journal_id=18446744073709551615"},
        {"reason_code='wrong'","reason_code='JournalChanged'"},
        {"governed_root='wrong'","governed_root='C:/fixture'"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi.usn_continuity_gap SET "+m.change+" WHERE source_record_id=$1",gapUSNID);err!=nil{t.Fatal(err)}
        if err=proveSupport();err==nil{t.Fatalf("USN gap corruption passed: %s",m.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi.usn_continuity_gap SET "+m.restore+" WHERE source_record_id=$1",gapUSNID);err!=nil{t.Fatal(err)}
    }
    if err=proveSupport();err!=nil{t.Fatal(err)}
    var observationID int64
    err=conn.QueryRow(ctx,`INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,written_at,record_bytes,record_sha256,ingest_version)
      VALUES($1,1,'fi-spool-record/0.1','USNSelectiveObservation','governed-test',now(),10,decode(repeat('f',64),'hex'),'test') RETURNING source_record_id`,childID).Scan(&observationID)
    if err!=nil{t.Fatal(err)}
    project:=func(eligible bool,batchID int64){
        t.Helper()
        for _,bulk:=range []bool{false,true}{
            tx,e:=conn.Begin(ctx)
            if e!=nil{t.Fatal(e)}
            func(){
                defer tx.Rollback(context.Background())
                var parents,triggers int64
                if bulk{
                    payload,e:=json.Marshal([]c1SelectiveBulkInput{{ID:observationID,Capture:"volume-test",Scope:"governed-test",Volume:volumeID,Root:objectID,Object:objectID,Journal:"1",Start:"100",End:"200",Digest:strings.Repeat("c",64),At:time.Now().UTC(),Status:"Unavailable",Reason:"fixture",Triggers:[]string{"104"}}})
                    if e!=nil{t.Fatal(e)}
                    var proven bool
                    e=tx.QueryRow(ctx,asa1SelectiveBulkSQL,"test.invalid",string(payload),int64(1),batchID).Scan(&proven,&parents,&triggers)
                    if e!=nil||proven!=eligible{t.Fatalf("bulk eligible=%t proven=%t: %v",eligible,proven,e)}
                }else{
                    digest,_:=hex.DecodeString(strings.Repeat("c",64))
                    e=tx.QueryRow(ctx,asa1SelectiveSingleSQL,observationID,"test.invalid","volume-test","governed-test",volumeID,objectID,objectID,"1","100","200",digest,time.Now().UTC(),"Unavailable","fixture","",false,false,1,[]string{"104"},batchID).Scan(&parents,&triggers)
                    if e!=nil{t.Fatal(e)}
                }
                want:=int64(0);if eligible{want=1}
                if parents!=want||triggers!=want{t.Fatalf("projection bulk=%t eligible=%t parents=%d triggers=%d",bulk,eligible,parents,triggers)}
            }()
        }
    }
    project(false,childID)
    if err=check(childID,demand);!errors.Is(err,errC1V1DependencyDeferred){t.Fatalf("unaccepted external origin: %v",err)}
    if err=check(first.SQLBatchID,demand);err!=nil{t.Fatalf("current committed origin: %v",err)}
    // Simulated B marker with wrong receipt must not satisfy external
    // proof. Admin writes fixtures only, no production publish API.
    marker:=func(valid bool){
        t.Helper()
        digest:="decode(repeat('d',64),'hex')"
        if valid{digest="rolling_receipt_sha256"}
        _,err:=conn.Exec(ctx,`INSERT INTO fi.asa1_batch_acceptance(source_batch_id,receipt_sha256,inventory_sha256,records_committed,independent_proof_sha256,proof_version)
          SELECT source_batch_id,`+digest+`,rolling_inventory_sha256,record_count,decode(repeat('e',64),'hex'),'fi-asa1-independent-b/1'
          FROM fi.source_batch WHERE source_batch_id=$1`,first.SQLBatchID)
        if err!=nil{t.Fatal(err)}
    }
    marker(false)
    if err=check(childID,demand);!errors.Is(err,errC1V1DependencyDeferred){t.Fatalf("mismatched receipt authorized: %v",err)}
    // Disposable fixture correction only.
    if _,err=conn.Exec(ctx,"DELETE FROM fi.asa1_batch_acceptance WHERE source_batch_id=$1",first.SQLBatchID);err!=nil{t.Fatal(err)}
    // Structural publication fixture only. No claim that this synthetic
    // mixed batch has passed the complete cryptographic B runtime.
    publication:=asa1Acceptance{SQLBatchID:first.SQLBatchID,Ready:input.Ready,Proof:sha256.Sum256([]byte("fixture-independent-proof"))}
    // Use exact native publisher statement and a distinct post-COMMIT read.
    txPublish,err:=conn.Begin(ctx);if err!=nil{t.Fatal(err)}
    if err=insertASA1AcceptanceTx(ctx,txPublish,publication);err!=nil{t.Fatal(err)}
    if err=txPublish.Commit(ctx);err!=nil{t.Fatal(err)}
    if err=readASA1Acceptance(ctx,conn,publication);err!=nil{t.Fatal(err)}
    // Restart classification exercises the real indexed SQL query.
    // No A or B replay, no new marker. A changed receipt and a
    // registered unaccepted batch must not become retirement authority.
    classify:=func(items []asa1AItem)([]asa1RestartMarker,error){
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly});if e!=nil{return nil,e}
        defer tx.Rollback(context.Background())
        result,e:=classifyASA1Restart(ctx,tx,items);if e!=nil{return nil,e}
        return result,tx.Commit(ctx)
    }
    fresh:=r;fresh.Original.Entry.BatchID="fresh"
    partial:=r;partial.Original.Entry.BatchID="consumer"
    restartItems:=[]asa1AItem{{name:"accepted",ready:input.Ready},{name:"fresh",ready:receipt(fresh)}}
    restarted,eRestart:=classify(restartItems)
    if eRestart!=nil||len(restarted)!=1||restarted[0].name!="accepted"||restarted[0].acceptance!=publication{t.Fatalf("restart accepted classification: %+v %v",restarted,eRestart)}
    if _,eRestart=classify([]asa1AItem{{name:"partial",ready:receipt(partial)}});eRestart==nil||!strings.Contains(eRestart.Error(),"registered unaccepted"){t.Fatalf("partial restart admitted: %v",eRestart)}
    changed:=r;changed.Original.Entry.DataSHA256=strings.Repeat("f",64)
    if _,eRestart=classify([]asa1AItem{{name:"conflict",ready:receipt(changed)}});eRestart==nil{t.Fatal("changed accepted original admitted")}
    wrongPublication:=publication;wrongPublication.Proof[0]^=1
    if err=readASA1Acceptance(ctx,conn,wrongPublication);err==nil{t.Fatal("wrong proof readback passed")}
    txDuplicate,err:=conn.Begin(ctx);if err!=nil{t.Fatal(err)}
    if err=insertASA1AcceptanceTx(ctx,txDuplicate,publication);err==nil{t.Fatal("duplicate marker inserted")}
    _=txDuplicate.Rollback(ctx)
    project(true,childID)
    project(false,first.SQLBatchID)
    // Persist a single disposable selective observation using the real
    // native write statement and independently compare header linkage,
    // root/file identity and ordered trigger values.
    selectiveAt:=time.Date(2026,12,8,12,0,3,123456000,time.UTC)
    digest,_:=hex.DecodeString(strings.Repeat("c",64))
    var headers,triggerRows int64
    err=conn.QueryRow(ctx,asa1SelectiveSingleSQL,observationID,"test.invalid","volume-test","governed-test",volumeID,objectID,objectID,"1","100","200",digest,selectiveAt,"Unavailable","fixture","",false,false,1,[]string{"104"},childID).Scan(&headers,&triggerRows)
    if err!=nil||headers!=1||triggerRows!=1{t.Fatalf("selective fixture: %v",err)}
    var selectiveSource SourceRecord
    selectiveSource.Record=spool.Record{RecordKind:"USNSelectiveObservation",ScopeID:"governed-test"}
    object:=records.NTFSObjectIdentity{MethodVersion:"file-method",FileReferenceNumber:"42",SequenceNumber:"2"}
    selectiveSource.privateC1ValidatedUSNSelective=&c1PreparedSelective{value:usnSelectiveObservationPayload{
        CaptureScopeID:"volume-test",GovernedScopeID:"governed-test",JournalID:"1",
        VolumeIdentity:records.VolumeIdentity{MethodVersion:"volume-method",VolumeGUID:"volume-guid",VolumeSerial:"123"},
        RootIdentity:object,FileIdentity:object,SourceBatchSHA256:strings.Repeat("c",64),
        StartUSN:"100",NextUSN:"200",TriggerUSNs:[]string{"104"},ObservedAt:selectiveAt.Format(time.RFC3339Nano),Status:"Unavailable",ReasonCode:"fixture",
    }}
    selectiveProof:=newASA1USNMetadataAccumulator(input.Ready.ReceiptSHA256,"test.invalid")
    if err=selectiveProof.add(rollingPreparedRecord{ordinal:1,source:selectiveSource});err!=nil{t.Fatal(err)}
    selectiveEvidence:=selectiveProof.finish()
    proveSelective:=func()error{
        tx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if e!=nil{return e}
        defer tx.Rollback(context.Background())
        return verifyASA1USNMetadataSnapshot(ctx,tx,childID,input.Ready.ReceiptSHA256,"test.invalid",selectiveEvidence)
    }
    if err=proveSelective();err!=nil{t.Fatal(err)}
    for _,mutation:=range []struct{table,change,restore string}{
        {"usn_selective_observation","reason_code='changed'","reason_code='fixture'"},
        {"usn_selective_observation","next_usn=201","next_usn=200"},
        {"usn_selective_observation_trigger","usn=105","usn=104"},
        {"usn_selective_observation_trigger","trigger_ordinal=2","trigger_ordinal=1"},
    }{
        if _,err=conn.Exec(ctx,"UPDATE fi."+mutation.table+" SET "+mutation.change+" WHERE source_record_id=$1",observationID);err!=nil{t.Fatal(err)}
        if err=proveSelective();err==nil{t.Fatalf("selective corruption passed: %s",mutation.change)}
        if _,err=conn.Exec(ctx,"UPDATE fi."+mutation.table+" SET "+mutation.restore+" WHERE source_record_id=$1",observationID);err!=nil{t.Fatal(err)}
    }
    if _,err=conn.Exec(ctx,"UPDATE fi.ntfs_object SET file_reference_number=43 WHERE ntfs_object_id=$1",objectID);err!=nil{t.Fatal(err)}
    if err=proveSelective();err==nil{t.Fatal("wrong root/file identity passed")}
    if _,err=conn.Exec(ctx,"UPDATE fi.ntfs_object SET file_reference_number=42 WHERE ntfs_object_id=$1",objectID);err!=nil{t.Fatal(err)}
    if err=proveSelective();err!=nil{t.Fatal(err)}
    s,err=conservation(childID)
    if err!=nil||s.Attested!=1{t.Fatalf("accepted external conservation: %+v %v",s,err)}
    // Count, digest and header linkage may still match while the original
    // event's File-ID or USN does not support the claimed trigger.
    if _,err=conn.Exec(ctx,"UPDATE fi.usn_volume_change SET usn=105 WHERE source_record_id=$1",cID);err!=nil{t.Fatal(err)}
    if _,err=conservation(childID);err==nil{t.Fatal("wrong original trigger occurrence passed")}
    if _,err=conn.Exec(ctx,"UPDATE fi.usn_volume_change SET usn=104 WHERE source_record_id=$1",cID);err!=nil{t.Fatal(err)}
    if _,err=conn.Exec(ctx,"INSERT INTO fi.usn_selective_observation_trigger(source_record_id,trigger_ordinal,usn) VALUES($1,2,104)",observationID);err!=nil{t.Fatal(err)}
    if _,err=conservation(childID);err==nil{t.Fatal("duplicate demand with only one occurrence passed")}
    if _,err=conn.Exec(ctx,"DELETE FROM fi.usn_selective_observation_trigger WHERE source_record_id=$1 AND trigger_ordinal=2",observationID);err!=nil{t.Fatal(err)}
    if _,err=conn.Exec(ctx,"DELETE FROM fi.asa1_batch_acceptance WHERE source_batch_id=$1",first.SQLBatchID);err!=nil{t.Fatal(err)}
    if _,err=conservation(childID);err==nil{t.Fatal("unaccepted external trigger passed")}
    marker(true)
    if _,err=conservation(childID);err!=nil{t.Fatal(err)}
    if err=check(childID,demand);err!=nil{t.Fatalf("exact accepted origin: %v",err)}
    demand.counts=map[string]int64{"104":2}
    if err=check(childID,demand);err==nil||errors.Is(err,errC1V1DependencyDeferred){t.Fatalf("missing occurrence in complete interval not rejected: %v",err)}
    if _,err=conn.Exec(ctx,asa1AcceptedOriginRollback);err==nil{t.Fatal("rollback with accepted batch allowed")}
}

func sha256SumFixture()[]byte{h:=sha256.Sum256([]byte("012345678\n"));return h[:]}
