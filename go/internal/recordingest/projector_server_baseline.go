// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/jackc/pgx/v5"
)

const (
 serverBaselineObservationVersion="fi-server-baseline-observation/1"
 serverBaselineErrorVersion="fi-server-baseline-error/1"
 serverBaselineDelegationVersion="fi-server-baseline-error/2"
 serverBaselineDelegationDisposition="GovernedNamespaceDelegatedToIndependentRootCollector"
)

type serverBaselineObservationPayload struct{
 Version string `json:"version"`
 RunID string `json:"run_id"`
 SourceVolumeScopeID string `json:"source_volume_scope_id"`
 Root string `json:"root"`
 Evidence fileObservationPayload `json:"evidence"`
 // Rolling native preparation owns the same immutable evidence bytes A writes.
 preparedNTFSJSON,preparedHashesJSON []byte
}
type serverBaselineCollectionErrorPayload struct{
 Version string `json:"version"`
 RunID string `json:"run_id"`
 SourceVolumeScopeID string `json:"source_volume_scope_id"`
 Root string `json:"root"`
 ObservedAt string `json:"observed_at"`
 Error ntfsCollectionErrorPayload `json:"error"`
}
func validateServerBaselineCommon(scope,version,expected,runID,root string)error{
 if expected!=scope||len(scope)!=39||scope[:7]!="volume-"||
    runID==""||root==""||version!=serverBaselineObservationVersion&&version!=serverBaselineErrorVersion&&version!=serverBaselineDelegationVersion{
  return errors.New("FI server baseline does not have authenticated volume source and independent run authority")
 }
 return nil
}
func validateServerBaselineObservation(scope string,p serverBaselineObservationPayload)error{
 if p.Version!=serverBaselineObservationVersion{return errors.New("unreviewed server baseline evidence version")}
 if err:=validateServerBaselineCommon(scope,p.Version,p.SourceVolumeScopeID,p.RunID,p.Root);err!=nil{return err}
 evidence:=p.Evidence.NTFS
 evidence.ContentHashes=&p.Evidence.ContentHashes
 if err:=ntfs.ValidateObservation(evidence);err!=nil{return err}
 if evidence.GovernedRoot.ScopeID!=scope{
  return errors.New("server-wide source observation was rebound to governed-root policy scope")
 }
 if evidence.GovernedRoot.VolumeIdentity!=evidence.VolumeIdentity{
  return errors.New("server-wide source root and NTFS object have different physical volumes")
 }
 if err:=validateUSNOriginalVolumeScope(scope,evidence.VolumeIdentity);err!=nil{return err}
 return nil
}
func validateServerBaselineCollectionError(scope string,p serverBaselineCollectionErrorPayload)error{
 if p.Version!=serverBaselineErrorVersion&&p.Version!=serverBaselineDelegationVersion{return errors.New("unreviewed server baseline error version")}
 if (p.Version==serverBaselineDelegationVersion)!=(p.Error.Error==serverBaselineDelegationDisposition){
  return errors.New("server baseline delegation disposition and envelope version disagree")
 }
 if err:=validateServerBaselineCommon(scope,p.Version,p.SourceVolumeScopeID,p.RunID,p.Root);err!=nil{return err}
 if p.Error.PathDisplay==""||p.Error.PathUTF16LEBase64URL==""||p.Error.Error==""{
  return errors.New("server baseline collection failure has missing original path or error")
 }
 if _,err:=decodeBase64URL(p.Error.PathUTF16LEBase64URL,true,"server_baseline.error.path");err!=nil{return err}
 if _,err:=time.Parse(time.RFC3339Nano,p.ObservedAt);err!=nil{return err}
 return nil
}
func projectServerBaselineObservation(ctx context.Context,tx pgx.Tx,sourceID string,
 sourceRecordID int64,scope string,p serverBaselineObservationPayload)error{
 if err:=validateServerBaselineObservation(scope,p);err!=nil{return err}
 evidence:=p.Evidence.NTFS
 volumeID,err:=ensureNTFSVolume(ctx,tx,sourceID,evidence.VolumeIdentity)
 if err!=nil{return err}
 objectID,err:=ensureNTFSObject(ctx,tx,volumeID,evidence.ObjectIdentity)
 if err!=nil{return err}
 return writeResolvedServerBaselineObservation(ctx,tx,sourceRecordID,scope,p,volumeID,objectID)
}

// The caller must have validated this exact payload and resolved both NTFS
// identities in the same transaction. The ordinary projector above and C1's
// lock-ordered prefetch both use this identical relational encoder.
func writeResolvedServerBaselineObservation(ctx context.Context,tx pgx.Tx,
 sourceRecordID int64,scope string,p serverBaselineObservationPayload,volumeID,objectID int64)error{
 if ctx==nil||tx==nil||sourceRecordID<=0||volumeID<=0||objectID<=0||p.SourceVolumeScopeID!=scope{
  return errors.New("FI server baseline resolved projection input is incomplete")
 }
 evidence:=p.Evidence.NTFS
 at,err:=time.Parse(time.RFC3339Nano,evidence.ObservedAt)
 if err!=nil{return err}
 ntfsJSON,hashesJSON:=p.preparedNTFSJSON,p.preparedHashesJSON
 if ntfsJSON==nil||hashesJSON==nil{
  ntfsJSON,err=json.Marshal(evidence);if err!=nil{return err}
  hashesJSON,err=json.Marshal(p.Evidence.ContentHashes);if err!=nil{return err}
 }
 // pgx JSONB accepts the encoded byte slices directly. Avoid allocating
 // equally sized strings and then converting them back to wire bytes.
 // Retain the exact established typed JSON representation, including
 // omissions, nulls and canonical field names.
 // The C1 Other handoff opts into bounded COPY only after the original
 // validation, identity lookup and evidence encoding above have succeeded.
 // All other callers retain the independent single-row projector.
 if state,ok:=ctx.Value(serverBaselineObservationCopyKey{}).(*serverBaselineObservationCopyState);ok {
  return state.add(ctx,tx,[]any{sourceRecordID,p.RunID,scope,p.Root,volumeID,objectID,
   at,evidence.ObservationStatus,ntfsJSON,hashesJSON},len(ntfsJSON)+len(hashesJSON)+len(p.RunID)+len(scope)+len(p.Root)+128)
 }
 _,err=tx.Exec(ctx,`
INSERT INTO fi.server_baseline_observation
 (source_record_id,run_id,source_volume_scope_id,root_path,ntfs_volume_id,
  ntfs_object_id,observed_at,observation_status,ntfs_evidence,content_hash_evidence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb)
`,sourceRecordID,p.RunID,scope,p.Root,volumeID,objectID,
  at,evidence.ObservationStatus,ntfsJSON,hashesJSON)
 if err!=nil{return fmt.Errorf("project independent server NTFS baseline: %w",err)}
 return nil
}
func projectServerBaselineCollectionError(ctx context.Context,tx pgx.Tx,
 sourceRecordID int64,scope string,p serverBaselineCollectionErrorPayload)error{
 if err:=validateServerBaselineCollectionError(scope,p);err!=nil{return err}
 return writeValidatedServerBaselineError(ctx,tx,sourceRecordID,scope,p)
}
func writeValidatedServerBaselineError(ctx context.Context,tx pgx.Tx,sourceRecordID int64,scope string,p serverBaselineCollectionErrorPayload)error{
 if p.SourceVolumeScopeID!=scope{return errors.New("server baseline error scope changed")}
 at,err:=time.Parse(time.RFC3339Nano,p.ObservedAt);if err!=nil{return err}
 path,err:=decodeBase64URL(p.Error.PathUTF16LEBase64URL,true,
  "server_baseline.error.path");if err!=nil{return err}
 _,err=tx.Exec(ctx,`
INSERT INTO fi.server_baseline_collection_error
 (source_record_id,run_id,source_volume_scope_id,root_path,observed_at,
  path_display,path_utf16le,error_text)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)
`,sourceRecordID,p.RunID,scope,p.Root,at,
  p.Error.PathDisplay,path,p.Error.Error)
 if err!=nil{return fmt.Errorf("project explicit server baseline collection gap: %w",err)}
 return nil
}
