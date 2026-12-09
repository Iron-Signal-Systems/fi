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
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/jackc/pgx/v5"
)

const (
 serverBaselinePublicationVersion="fi-server-baseline-publication/1"
 serverBaselineReceiptVersion="fi-server-baseline-receipt/1"
 serverBaselineDelegatedReceiptVersion="fi-server-baseline-receipt/2"
 serverBaselineAttemptVersion="fi-server-baseline-attempt/1"
)
type serverBaselineReceiptSource struct {
 CaptureScopeID string `json:"capture_scope_id"`
 Root string `json:"root"`
 VolumeIdentity records.VolumeIdentity `json:"volume_identity"`
}
type serverBaselineAttempt struct {
 Version string `json:"version"`
 Source serverBaselineReceiptSource `json:"source"`
 RunID string `json:"run_id"`
 StartedUTC string `json:"started_utc"`
 Mode string `json:"mode"`
}
type serverBaselineSealedReceipt struct {
 Version string `json:"version"`
 Attempt serverBaselineAttempt `json:"attempt"`
 FinishedUTC string `json:"finished_utc"`
 Outcome string `json:"outcome"`
 NotPointInTimeSnapshot bool `json:"not_point_in_time_snapshot"`
 FileObservations int64 `json:"file_observations"`
 CollectionErrors int64 `json:"collection_errors"`
 DelegatedNamespaces int64 `json:"delegated_namespaces,omitempty"`
 HashErrors int64 `json:"hash_errors"`
 TasksProcessed int64 `json:"tasks_processed"`
 VerifiedBatches int64 `json:"verified_batches"`
 ManifestCatalogSHA256 string `json:"manifest_catalog_sha256"`
 ManifestCatalogPath string `json:"manifest_catalog_path"`
 JournalTaskHead int64 `json:"journal_task_head"`
 JournalTaskTail int64 `json:"journal_task_tail"`
 IncompleteObservations int64 `json:"incomplete_observations"`
}
type serverBaselinePublicationPayload struct {
 Version string `json:"version"`
 ReceiptSHA256 string `json:"receipt_sha256"`
 Receipt json.RawMessage `json:"receipt"`
}

func validateServerBaselineReceipt(scope string,p serverBaselinePublicationPayload)(
 serverBaselineSealedReceipt,[]byte,[]byte,error,
){
 var r serverBaselineSealedReceipt
 if p.Version!=serverBaselinePublicationVersion||len(p.Receipt)==0{
  return r,nil,nil,errors.New("unreviewed signed server baseline publication")
 }
 if !strings.HasPrefix(p.ReceiptSHA256,"sha256:")||len(p.ReceiptSHA256)!=71{
  return r,nil,nil,errors.New("server baseline original signed receipt digest malformed")
 }
 originalDigest,err:=hex.DecodeString(strings.TrimPrefix(p.ReceiptSHA256,"sha256:"))
 if err!=nil||len(originalDigest)!=32||strings.ToLower(p.ReceiptSHA256)!=p.ReceiptSHA256{
  return r,nil,nil,errors.New("server baseline receipt hash not lowercase sha256")
 }
 // The Windows issuer saves json.Marshal(receipt) + an exact final newline
 // before creating the separately signed FI spool publication.
 payload:=append(append([]byte(nil),p.Receipt...),byte('\n'))
 actual:=sha256.Sum256(payload)
 if !strings.EqualFold(hex.EncodeToString(actual[:]),hex.EncodeToString(originalDigest)){
  return r,nil,nil,errors.New("published baseline receipt does not match original durable file SHA256")
 }
 if err:=decodeStrictPayload(p.Receipt,&r);err!=nil{return r,nil,nil,err}
 if (r.Version!=serverBaselineReceiptVersion&&r.Version!=serverBaselineDelegatedReceiptVersion)||
    (r.Version==serverBaselineDelegatedReceiptVersion)!=(r.DelegatedNamespaces>0)||
    r.DelegatedNamespaces<0||r.DelegatedNamespaces>r.TasksProcessed||
    r.Attempt.Version!=serverBaselineAttemptVersion||
    r.Attempt.Source.CaptureScopeID!=scope||
    r.Attempt.RunID==""||r.Attempt.Source.Root==""||
    (r.Attempt.Mode!="Initial"&&r.Attempt.Mode!="ExplicitReevaluation")||
    !r.NotPointInTimeSnapshot{
  return r,nil,nil,errors.New("server baseline receipt is not a verified per-volume traversal attempt")
 }
 if err:=validateUSNOriginalVolumeScope(scope,r.Attempt.Source.VolumeIdentity);err!=nil{
  return r,nil,nil,err
 }
 start,err:=time.Parse(time.RFC3339Nano,r.Attempt.StartedUTC);if err!=nil{return r,nil,nil,err}
 end,err:=time.Parse(time.RFC3339Nano,r.FinishedUTC)
 if err!=nil||end.Before(start){return r,nil,nil,errors.New("baseline completion time precedes original run")}
 if r.FileObservations<0||r.IncompleteObservations<0||r.CollectionErrors<0||
    r.HashErrors<0||r.VerifiedBatches<0||r.TasksProcessed<=0||
    r.JournalTaskHead!=r.JournalTaskTail||r.JournalTaskHead<0||
    r.ManifestCatalogPath==""{
  return r,nil,nil,errors.New("server baseline receipt has uncommitted or invalid traversal evidence")
 }
 catalogDigest,err:=hex.DecodeString(r.ManifestCatalogSHA256)
 if err!=nil||len(catalogDigest)!=32||strings.ToLower(r.ManifestCatalogSHA256)!=r.ManifestCatalogSHA256{
  return r,nil,nil,errors.New("baseline manifest catalog SHA256 malformed")
 }
 complete:=r.FileObservations>0&&r.VerifiedBatches>0&&
  r.CollectionErrors==0&&r.HashErrors==0&&r.IncompleteObservations==0
 expected:="Partial";if complete{expected="TraversalCompleted"}
 if r.Outcome!=expected {
  return r,nil,nil,errors.New("server baseline receipt claims a completeness state contradicted by recorded errors or missing evidence")
 }
 return r,originalDigest,catalogDigest,nil
}
func projectServerBaselineReceipt(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,p serverBaselinePublicationPayload)error{
 r,digest,catalog,err:=validateServerBaselineReceipt(scope,p)
 if err!=nil{return err}
 return writeValidatedServerBaselineReceipt(ctx,tx,sourceID,sourceRecordID,scope,p,r,digest,catalog)
}
type asa1ValidatedBaselineReceipt struct{
 publication serverBaselinePublicationPayload
 sealed serverBaselineSealedReceipt
 digest,catalog []byte
}
func writeValidatedServerBaselineReceipt(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,p serverBaselinePublicationPayload,r serverBaselineSealedReceipt,digest,catalog []byte)error{
 if r.Attempt.Source.CaptureScopeID!=scope{return errors.New("server baseline receipt scope changed")}
 start,err:=time.Parse(time.RFC3339Nano,r.Attempt.StartedUTC);if err!=nil{return err}
 end,err:=time.Parse(time.RFC3339Nano,r.FinishedUTC);if err!=nil{return err}
 // All file/batch acceptance is checked by independent SoR queries. This
 // receipt row is a signed CLAIM and is not a shortcut to "safe" or complete.
 _,err=tx.Exec(ctx,`
INSERT INTO fi.server_baseline_receipt
 (source_record_id,source_id,source_volume_scope_id,run_id,root_path,
  receipt_sha256,started_utc,finished_utc,outcome,not_point_in_time_snapshot,
  file_observations,incomplete_observations,collection_errors,hash_errors,
  tasks_processed,verified_batches,manifest_catalog_sha256,
  manifest_catalog_path,journal_task_head,journal_task_tail,original_receipt)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21::jsonb)
`,sourceRecordID,sourceID,scope,r.Attempt.RunID,r.Attempt.Source.Root,
  digest,start,end,r.Outcome,r.NotPointInTimeSnapshot,
  r.FileObservations,r.IncompleteObservations,r.CollectionErrors,r.HashErrors,
  r.TasksProcessed,r.VerifiedBatches,catalog,r.ManifestCatalogPath,
  r.JournalTaskHead,r.JournalTaskTail,string(p.Receipt))
 if err!=nil{return fmt.Errorf("store signed original server baseline receipt awaiting independent SoR reconciliation: %w",err)}
 return nil
}
