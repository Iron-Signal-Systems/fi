// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package serverbaseline

import (
 "bufio"
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

const (
 PublicationVersion="fi-server-baseline-publication/1"
 PublicationProofVersion="fi-server-baseline-spool-proof/1"
)
var ErrPublicationUncertain=errors.New("server baseline receipt publication intent exists without a verified completion witness; no duplicate sender publication authorized")

// Publication transports a sealed traversal receipt. It is NOT an assertion
// that the SoR has accepted the observation batches or any restoration is safe.
type Publication struct{
 Version string `json:"version"`
 ReceiptSHA256 string `json:"receipt_sha256"`
 Receipt Receipt `json:"receipt"`
}
type publicationIntent struct{
 Version string `json:"version"`
 RunID string `json:"run_id"`
 ReceiptSHA256 string `json:"receipt_sha256"`
}
type PublicationProof struct{
 Version string `json:"version"`
 RunID string `json:"run_id"`
 ReceiptSHA256 string `json:"receipt_sha256"`
 ManifestPath string `json:"manifest_path"`
 ManifestSHA256 string `json:"manifest_sha256"`
 DataSHA256 string `json:"data_sha256"`
 Status string `json:"status"`
}
func (p Publication) Validate(scope string)error{
 if p.Version!=PublicationVersion||!validReceiptDelegation(p.Receipt)||
    p.Receipt.Attempt.Source.CaptureScopeID!=scope||
    p.Receipt.Attempt.RunID=="" ||
    p.Receipt.Outcome!="Partial"&&p.Receipt.Outcome!="TraversalCompleted"||
    !strings.HasPrefix(p.ReceiptSHA256,"sha256:")||len(p.ReceiptSHA256)!=71{
    return errors.New("unreviewed or incomplete FI server baseline receipt publication")
 }
 return nil
}

// PublishSealedReceipt has a durable intent BEFORE any spool record is
// written. If a crash occurs after the sender can see the new record, a
// subsequent process refuses automatic replay until independent custody
// reconciliation. It never claims C220 SoR acceptance from local spool.
func PublishSealedReceipt(ctx context.Context,stateRoot string,attempt Attempt,
 spoolDir string,collector spool.CollectorIdentity)(PublicationProof,error){
 return publishSealedReceipt(ctx,stateRoot,attempt,spoolDir,collector,func(m []spool.ReleasedBatch)error{return spool.CheckpointReleaseForSpool(spoolDir,m)})
}

// The bounded caller selects its exact native lane and accounts both
// durable publication metadata files before writing.
func PublishSealedReceiptAccounted(ctx context.Context,stateRoot string,attempt Attempt,spoolDir string,collector spool.CollectorIdentity,a capturecapacity.Authority)(PublicationProof,error){
 if !a.Valid(){return PublicationProof{},capturecapacity.ErrAuthority}
 return publishSealedReceiptWithCapacity(ctx,stateRoot,attempt,spoolDir,collector,func(m []spool.ReleasedBatch)error{return spool.CheckpointReleaseForSpool(spoolDir,m)},&a)
}

// Release only after the durable local proof exists. The same proof is
// replayed after a crash between its commit and checkpoint release.
func releaseSealedReceipt(p PublicationProof,spoolDir string,release func([]spool.ReleasedBatch)error)error{
 if release==nil{return errors.New("server baseline checkpoint release callback missing")}
 // The writer returns the kernel-resolved publication directory, which
 // may differ in spelling (Windows volume GUID, extended path or 8.3 name).
 // Compare directory objects, not textual aliases. A retired manifest is
 // allowed, but its original parent must still be the exact spool object.
 if !filepath.IsAbs(p.ManifestPath)||!filepath.IsAbs(spoolDir){
  return errors.New("server baseline receipt requires absolute spool authority")
 }
 actual,err:=os.Stat(filepath.Dir(p.ManifestPath))
 if err!=nil{return fmt.Errorf("read receipt publication directory: %w",err)}
 expected,err:=os.Stat(spoolDir)
 if err!=nil{return fmt.Errorf("read configured producer spool: %w",err)}
 if !actual.IsDir()||!expected.IsDir()||!os.SameFile(actual,expected){
  return errors.New("server baseline receipt escaped exact producer spool")
 }
 member,err:=spool.ReleasedBatchReference(p.ManifestPath,p.ManifestSHA256,p.DataSHA256,1)
 if err!=nil{return err}
 return release([]spool.ReleasedBatch{member})
}

func publishSealedReceipt(ctx context.Context,stateRoot string,attempt Attempt,
 spoolDir string,collector spool.CollectorIdentity,release func([]spool.ReleasedBatch)error)(PublicationProof,error){
 return publishSealedReceiptWithCapacity(ctx,stateRoot,attempt,spoolDir,collector,release,nil)
}
func publishSealedReceiptWithCapacity(ctx context.Context,stateRoot string,attempt Attempt,
 spoolDir string,collector spool.CollectorIdentity,release func([]spool.ReleasedBatch)error,a *capturecapacity.Authority)(PublicationProof,error){
 var zero PublicationProof
 if release==nil{return zero,errors.New("server baseline checkpoint release callback missing")}
 if ctx==nil||ctx.Err()!=nil||spoolDir==""{return zero,errors.New("server baseline publication context and verified FI spool required")}
 receipt,digest,err:=VerifySealedReceipt(stateRoot,attempt)
 if err!=nil{return zero,err}
 publication:=Publication{Version:PublicationVersion,ReceiptSHA256:digest,Receipt:receipt}
 if err:=publication.Validate(attempt.Source.CaptureScopeID);err!=nil{return zero,err}
 stateDir,err:=SourceStateDir(stateRoot,attempt.Source)
 if err!=nil{return zero,err}
 intentPath:=filepath.Join(stateDir,"publication-"+attempt.RunID+".intent.json")
 proofPath:=filepath.Join(stateDir,"publication-"+attempt.RunID+".json")
 var prior PublicationProof
 if err:=readStrictJSON(proofPath,&prior);err==nil{
  if prior.Version!=PublicationProofVersion||prior.RunID!=attempt.RunID||
   prior.ReceiptSHA256!=digest||prior.Status!="LocallyPublishedAwaitingSoR"||
   prior.ManifestPath==""||len(prior.ManifestSHA256)!=64||len(prior.DataSHA256)!=64{
    return zero,errors.New("sealed server baseline publication proof changed")
  }
  var intent publicationIntent
  if err:=readStrictJSON(intentPath,&intent);err!=nil{return zero,err}
  if intent!= (publicationIntent{Version:PublicationVersion,RunID:attempt.RunID,ReceiptSHA256:digest}){
   return zero,errors.New("server baseline publication proof lacks original intent")
  }
  // The original spool might now be sender/receiver custody. Never infer SoR
  // receipt or republish merely because transient source files have moved.
  if err:=releaseSealedReceipt(prior,spoolDir,release);err!=nil{return zero,err}
  return prior,nil
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 if _,err:=os.Lstat(intentPath);err==nil{return zero,ErrPublicationUncertain
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 intent:=publicationIntent{Version:PublicationVersion,RunID:attempt.RunID,ReceiptSHA256:digest}
 if err:=saveBaselineJSON(intentPath,intent,a);err!=nil{return zero,err}
 writer,err:=spool.NewWriter(spoolDir,spool.DefaultBatchSize,collector)
 if err!=nil{return zero,err}
 if err:=writer.Append("ServerBaselineReceipt",attempt.Source.CaptureScopeID,publication);err!=nil{
  _=writer.Abandon();return zero,err
 }
 if err:=writer.Close();err!=nil{return zero,err}
 batches:=writer.FinalizedBatches()
 if len(batches)!=1{return zero,errors.New("server baseline receipt must have exactly one finalized FI spool batch")}
 verified,err:=spool.VerifyManifest(batches[0].ManifestPath)
 if err!=nil||!verified.Verified{return zero,fmt.Errorf("FI server baseline signed local spool not verified: %v",err)}
 if verified.Manifest.RecordCount!=1{return zero,errors.New("FI server baseline receipt batch unexpectedly contains other records")}
 data,err:=os.Open(verified.DataPath)
 if err!=nil{return zero,err}
 decoder:=json.NewDecoder(bufio.NewReader(data))
 decoder.DisallowUnknownFields()
 var recorded spool.Record
 if err:=decoder.Decode(&recorded);err!=nil{_ =data.Close();return zero,err}
 var extra any
 if err:=decoder.Decode(&extra);err!=io.EOF{_ =data.Close();return zero,errors.New("extra FI source records in purported single baseline receipt")}
 if err:=data.Close();err!=nil{return zero,err}
 if recorded.RecordKind!="ServerBaselineReceipt"||recorded.ScopeID!=attempt.Source.CaptureScopeID||
   recorded.Version!=spool.RecordVersion{
  return zero,errors.New("sealed FI publication changed record authority")
 }
 expected,err:=json.Marshal(publication)
 if err!=nil{return zero,err}
 if !bytes.Equal(recorded.Payload,expected){
  return zero,errors.New("FI server baseline spool publication lost exact receipt bytes")
 }
 rawManifest,err:=os.ReadFile(batches[0].ManifestPath)
 if err!=nil{return zero,err}
 manifestSHA:=sha256.Sum256(rawManifest)
 proof:=PublicationProof{
  Version:PublicationProofVersion,RunID:attempt.RunID,ReceiptSHA256:digest,
  ManifestPath:batches[0].ManifestPath,ManifestSHA256:hex.EncodeToString(manifestSHA[:]),
  DataSHA256:verified.Manifest.DataSHA256,Status:"LocallyPublishedAwaitingSoR",
 }
 if err:=saveBaselineJSON(proofPath,proof,a);err!=nil{return zero,err}
 if err:=releaseSealedReceipt(proof,spoolDir,release);err!=nil{return zero,err}
 return proof,nil
}
