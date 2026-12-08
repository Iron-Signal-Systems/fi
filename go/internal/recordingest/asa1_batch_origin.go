//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/jackc/pgx/v5"
)

// Candidate only: not installed by any normal migration or runtime.
const asa1BatchOriginCandidate = `-- ASA-1 development candidate; offline disposable database only.
-- Preserve the canonical source_batch_id and all downstream foreign keys.
-- No FIGT generation is invented. Legacy and rolling origins are exclusive.
ALTER TABLE fi.source_batch
    ALTER COLUMN recorded_generation_id DROP NOT NULL,
    ADD COLUMN rolling_source_id text,
    ADD COLUMN rolling_receipt_sha256 bytea,
    ADD COLUMN rolling_inventory_sha256 bytea,
    ADD CONSTRAINT source_batch_origin_ck CHECK (
        (recorded_generation_id IS NOT NULL AND rolling_source_id IS NULL
          AND rolling_receipt_sha256 IS NULL AND rolling_inventory_sha256 IS NULL)
        OR
        (recorded_generation_id IS NULL AND rolling_source_id IS NOT NULL
          AND length(rolling_source_id)>0
          AND rolling_receipt_sha256 IS NOT NULL AND octet_length(rolling_receipt_sha256)=32
          AND rolling_inventory_sha256 IS NOT NULL AND octet_length(rolling_inventory_sha256)=32)
    );
CREATE UNIQUE INDEX source_batch_rolling_source_batch_uq
    ON fi.source_batch (rolling_source_id,batch_id)
    WHERE rolling_source_id IS NOT NULL;
-- The inventory digest is shared by all batches of an envelope, never unique.
-- Receipt digest is bound to exact source/batch through the receipt format.
CREATE UNIQUE INDEX source_batch_rolling_receipt_uq
    ON fi.source_batch (rolling_receipt_sha256)
    WHERE rolling_receipt_sha256 IS NOT NULL;
`
const asa1BatchOriginRollback = `-- Offline candidate rollback; never remove an existing rolling origin.
DO $rollback$
BEGIN
    IF EXISTS(SELECT 1 FROM fi.source_batch WHERE recorded_generation_id IS NULL) THEN
        RAISE EXCEPTION 'ASA-1 rollback refused: native batch evidence exists';
    END IF;
END
$rollback$;
DROP INDEX fi.source_batch_rolling_receipt_uq;
DROP INDEX fi.source_batch_rolling_source_batch_uq;
ALTER TABLE fi.source_batch
    DROP CONSTRAINT source_batch_origin_ck,
    DROP COLUMN rolling_inventory_sha256,
    DROP COLUMN rolling_receipt_sha256,
    DROP COLUMN rolling_source_id,
    ALTER COLUMN recorded_generation_id SET NOT NULL;
`

type asa1BatchRegistration struct{
    SQLBatchID int64
    Existing bool
}

func asa1Digest(raw string)([]byte,error){
    p,err:=hex.DecodeString(raw)
    if err!=nil||len(p)!=32||hex.EncodeToString(p)!=raw{return nil,errors.New("ASA-1: invalid canonical digest")}
    return p,nil
}

// registerASA1BatchTx writes exactly one canonical source_batch parent.
// Call ONLY on isolated candidate schema with legacy writers stopped,
// under the future singleton ownership and per-batch lifecycle lock.
// It does not acquire ownership, commit, authorize replay or prove B.
// Existing=true is reconciliation required, never a second SQL write.
// Caller must fail closed on uncertain COMMIT and reconcile exact identity.
func registerASA1BatchTx(ctx context.Context,tx pgx.Tx,input generationrecorder.RollingPreparedInput)(asa1BatchRegistration,error){
    var result asa1BatchRegistration
    if ctx==nil||tx==nil{return result,errors.New("ASA-1: transaction required")}
    r:=input.Ready.Receipt
    if err:=r.Validate();err!=nil{return result,err}
    raw,err:=json.Marshal(r)
    if err!=nil{return result,err}
    h:=sha256.Sum256(append(raw,'\n'))
    if hex.EncodeToString(h[:])!=input.Ready.ReceiptSHA256{return result,errors.New("ASA-1: exact READY receipt digest required")}
    proof,err:=json.Marshal(input.SignedInventory)
    if err!=nil{return result,err}
    ph:=sha256.Sum256(proof)
    if hex.EncodeToString(ph[:])!=r.Original.ProofSHA256||input.SignedInventory.Inventory.SourceID!=r.Original.SourceID{return result,errors.New("ASA-1: original inventory binding mismatch")}
    found:=false
    for _,entry:=range input.SignedInventory.Inventory.Batches{if entry==r.Original.Entry{found=true;break}}
    if !found{return result,errors.New("ASA-1: original batch missing from inventory")}
    m,e:=input.Manifest,r.Original.Entry
    if m.Version==""||m.BatchID!=e.BatchID||m.DataFile!="batch-"+e.BatchID+".jsonl"||m.DataBytes<1||uint64(m.DataBytes)!=e.DataBytes||m.RecordCount<1||uint64(m.RecordCount)!=r.Records||m.TargetBatchSize<m.RecordCount||int64(m.TargetBatchSize)>2147483647||m.DataSHA256!=e.DataSHA256||m.Collector.ExecutablePath==""{
        return result,errors.New("ASA-1: exact collector manifest required")
    }
    data,err:=asa1Digest(e.DataSHA256);if err!=nil{return result,err}
    manifest,err:=asa1Digest(e.ManifestSHA256);if err!=nil{return result,err}
    collector,err:=asa1Digest(m.Collector.ExecutableSHA256);if err!=nil{return result,err}
    created,err:=time.Parse(time.RFC3339Nano,m.CreatedAt);if err!=nil{return result,err}
    completed,err:=time.Parse(time.RFC3339Nano,m.CompletedAt);if err!=nil{return result,err}
    // Exact legacy overlap is forbidden, rather than silently doubling
    // relational evidence. Cross-origin race is excluded by offline
    // ownership; production mixed-origin exclusion remains outstanding.
    var legacy bool
    if err=tx.QueryRow(ctx,`SELECT EXISTS(
      SELECT 1 FROM fi.source_batch b JOIN fi.recorded_generation g
        ON g.recorded_generation_id=b.recorded_generation_id
      WHERE g.source_id=$1 AND b.batch_id=$2)`,r.Original.SourceID,e.BatchID).Scan(&legacy);err!=nil{return result,err}
    if legacy{return result,errors.New("ASA-1: legacy source/batch already exists; explicit reconciliation required")}
    args:=[]any{r.Original.SourceID,e.BatchID,h[:],ph[:],m.Version,m.TargetBatchSize,int64(m.RecordCount),m.DataBytes,data,m.DataFile,m.Collector.ExecutablePath,collector,created,completed,int64(e.ManifestBytes),manifest,"batch-"+e.BatchID+".manifest.json"}
    // No UPDATE/UPSERT, no second source identity, no raw payload storage.
    err=tx.QueryRow(ctx,`INSERT INTO fi.source_batch
      (rolling_source_id,batch_id,rolling_receipt_sha256,rolling_inventory_sha256,
       manifest_version,target_batch_size,record_count,data_bytes,data_sha256,
       data_file,collector_executable_path,collector_executable_sha256,created_at,
       completed_at,manifest_bytes,manifest_sha256,manifest_artifact_name,data_artifact_name)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$10)
      ON CONFLICT (rolling_source_id,batch_id) WHERE rolling_source_id IS NOT NULL DO NOTHING
      RETURNING source_batch_id`,args...).Scan(&result.SQLBatchID)
    if err==nil{return result,nil}
    if !errors.Is(err,pgx.ErrNoRows){return asa1BatchRegistration{},err}
    // The stable identity exists: compare every persisted manifest fact,
    // never reinterpret an exact duplicate as authorization to replay.
    err=tx.QueryRow(ctx,`SELECT source_batch_id FROM fi.source_batch
      WHERE rolling_source_id=$1 AND batch_id=$2 AND recorded_generation_id IS NULL
      AND rolling_receipt_sha256=$3 AND rolling_inventory_sha256=$4
      AND manifest_version=$5 AND target_batch_size=$6 AND record_count=$7
      AND data_bytes=$8 AND data_sha256=$9 AND data_file=$10
      AND collector_executable_path=$11 AND collector_executable_sha256=$12
      AND created_at=$13 AND completed_at=$14 AND manifest_bytes=$15
      AND manifest_sha256=$16 AND manifest_artifact_name=$17 AND data_artifact_name=$10`,args...).Scan(&result.SQLBatchID)
    if err!=nil{return asa1BatchRegistration{},fmt.Errorf("ASA-1: stable source/batch conflict or uncertain registration: %w",err)}
    result.Existing=true
    return result,nil
}
