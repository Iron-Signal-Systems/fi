// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const rollingActiveInventoryName = "rolling-active-inventory.json"
const rollingActiveInventoryPrefix = ".rolling-active-inventory-open-"
const rollingActiveInventoryVersion = "fi-rolling-active-inventory/1"

type rollingActiveInventory struct {
 Version string
 ClaimSHA256 string
 Signed transportgeneration.SignedBatchInventory
}

// Separate native active custody from compressed FIGT custody. Neither an
// incomplete native receipt nor a native inventory may enter legacy sealing.
func rejectNativeActiveInventory(dir string) error {
 entries,err:=os.ReadDir(dir)
 if err!=nil{return err}
 for _,entry:=range entries{
  n:=entry.Name()
  if n==rollingActiveInventoryName||strings.HasPrefix(n,rollingActiveInventoryPrefix)||n==rollingDeliveryName||strings.HasPrefix(n,".rolling-acknowledgement-open-"){
   return errors.New("FI native active claim cannot enter FIGT sealing")
  }
 }
 return nil
}

func loadRollingActiveClaim(source,root,sourceID string)(string,IndependentClaim,error){
 var zero IndependentClaim
 if sourceID==""{return "",zero,errors.New("FI native active source required")}
 if err:=verifyIndependentClaimRoots(source,root);err!=nil{return "",zero,err}
 dir:=independentClaimDir(root)
 info,err:=os.Lstat(dir)
 if err!=nil{return "",zero,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return "",zero,errors.New("FI native active claim directory invalid")}
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return "",zero,err}
 if c.SourceID!=sourceID{return "",zero,errors.New("FI native active claim source mismatch")}
 if err:=verifyIndependentClaimSource(c,source);err!=nil{return "",zero,err}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return "",zero,err}
 for _,e:=range entries{
  switch e.Name(){
  case "intent.json",rollingActiveInventoryName,rollingDeliveryName:
   if !e.Type().IsRegular(){return "",zero,errors.New("FI native active receipt not regular")}
  default:
   return "",zero,errors.New("FI native active claim has unreviewed or interrupted custody artifacts")
  }
 }
 return dir,c,nil
}

func validateRollingActiveInventory(c IndependentClaim,r rollingActiveInventory,maxData,maxManifest,maxEnvelope uint64)error{
 digest,err:=independentClaimDigest(c)
 if err!=nil{return err}
 if r.Version!=rollingActiveInventoryVersion||r.ClaimSHA256!=digest{return errors.New("FI native active inventory claim digest differs")}
 return validateRollingClaimMembership(c,r.Signed,maxData,maxManifest,maxEnvelope)
}

// Read only the exact released manifest and its data size. The immutable
// claim already binds the producer's signed-data digest; the frame writer
// checks the entire data hash and EOF before completing its wire frame.
// No raw snapshot or compressed generation is created.
func inventoryFromReleasedOriginals(ctx context.Context,source string,c IndependentClaim,maxData,maxManifest,maxEnvelope uint64)(transportgeneration.BatchInventory,error){
 var zero transportgeneration.BatchInventory
 if maxData==0||maxManifest==0||maxManifest>1<<20||maxEnvelope==0{return zero,errors.New("FI native inventory bounds required")}
 if err:=c.validate();err!=nil{return zero,err}
 entries:=make([]transportgeneration.BatchInventoryEntry,0,len(c.Members))
 var total uint64
 for _,m:=range c.Members{
  if err:=ctx.Err();err!=nil{return zero,err}
  if uint64(m.DataBytes)>maxData||uint64(m.DataBytes)>maxEnvelope-total{return zero,errors.New("FI native data exceeds admitted bounds")}
  total+=uint64(m.DataBytes)
  f,err:=openIndependentSnapshotFile(filepath.Join(source,"batch-"+m.BatchID+".manifest.json"))
  if err!=nil{return zero,err}
  raw,e:=io.ReadAll(io.LimitReader(f,int64(maxManifest)+1))
  if err:=errors.Join(e,f.Close());err!=nil{return zero,err}
  n:=uint64(len(raw))
  h:=sha256.Sum256(raw)
  if n==0||n>maxManifest||n>maxEnvelope-total||hex.EncodeToString(h[:])!=m.ManifestSHA256{return zero,errors.New("FI native manifest differs from released claim or bounds")}
  total+=n
  data,err:=openIndependentSnapshotFile(filepath.Join(source,"batch-"+m.BatchID+".jsonl"))
  if err!=nil{return zero,err}
  info,statErr:=data.Stat()
  if err:=errors.Join(statErr,data.Close());err!=nil{return zero,err}
  if info.Size()!=m.DataBytes{return zero,errors.New("FI native original data size differs")}
  entries=append(entries,transportgeneration.BatchInventoryEntry{BatchID:m.BatchID,DataBytes:uint64(m.DataBytes),DataSHA256:m.DataSHA256,ManifestBytes:n,ManifestSHA256:m.ManifestSHA256})
 }
 v:=transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:c.SourceID,EnvelopeID:c.GenerationID,Batches:entries}
 if _,err:=v.SignatureInput();err!=nil{return zero,err}
 return v,nil
}

func readRollingActiveInventory(dir string)(rollingActiveInventory,error){
 var r rollingActiveInventory
 f,err:=openIndependentSnapshotFile(filepath.Join(dir,rollingActiveInventoryName))
 if err!=nil{return r,err}
 raw,e:=io.ReadAll(io.LimitReader(f,rollingClosedInventoryMax+1))
 if err:=errors.Join(e,f.Close());err!=nil{return r,err}
 if len(raw)==0||len(raw)>rollingClosedInventoryMax{return r,errors.New("FI native active inventory outside bound")}
 if err:=json.Unmarshal(raw,&r);err!=nil{return r,err}
 canonical,err:=json.Marshal(r)
 if err!=nil{return r,err}
 if !bytes.Equal(raw,canonical){return r,errors.New("FI native active inventory not canonical")}
 return r,nil
}

// PrepareRollingActiveClaimInventory is the native original path. The
// caller owns the released claim and excludes original retirement until
// delivery/authority handoff. Inventory persistence precedes all network I/O.
func PrepareRollingActiveClaimInventory(ctx context.Context,source,root string,cfg GenerationSealConfig,maxData,maxManifest,maxEnvelope uint64,a *IndependentWorkingAccounting)(transportgeneration.SignedBatchInventory,error){
 var zero transportgeneration.SignedBatchInventory
 if ctx==nil{return zero,errors.New("FI native active context required")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=a.validate();err!=nil{return zero,err}
 dir,c,err:=loadRollingActiveClaim(source,root,cfg.SourceID)
 if err!=nil{return zero,err}
 if prior,err:=readRollingActiveInventory(dir);err==nil{
  if err:=validateRollingActiveInventory(c,prior,maxData,maxManifest,maxEnvelope);err!=nil{return zero,err}
  return prior.Signed,nil
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 if _,err:=os.Lstat(filepath.Join(dir,rollingDeliveryName));!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI native ACK without active inventory")}
 v,err:=inventoryFromReleasedOriginals(ctx,source,c,maxData,maxManifest,maxEnvelope)
 if err!=nil{return zero,err}
 signed,err:=transportgeneration.SignBatchInventory(v,cfg.BatchSigningCertificate,cfg.BatchSigner)
 if err!=nil{return zero,err}
 digest,err:=independentClaimDigest(c)
 if err!=nil{return zero,err}
 r:=rollingActiveInventory{Version:rollingActiveInventoryVersion,ClaimSHA256:digest,Signed:signed}
 if err:=validateRollingActiveInventory(c,r,maxData,maxManifest,maxEnvelope);err!=nil{return zero,err}
 raw,err:=json.Marshal(r)
 if err!=nil{return zero,err}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=persistBoundedAccountedSenderReceipt(dir,rollingActiveInventoryName,rollingActiveInventoryPrefix,raw,rollingClosedInventoryMax,a);err!=nil{return zero,err}
 prior,err:=readRollingActiveInventory(dir)
 if err!=nil{return zero,err}
 if err:=validateRollingActiveInventory(c,prior,maxData,maxManifest,maxEnvelope);err!=nil{return zero,err}
 exact,err:=json.Marshal(prior)
 if err!=nil||!bytes.Equal(raw,exact){return zero,errors.Join(err,errors.New("FI native active inventory readback differs"))}
 return prior.Signed,nil
}

// DeliverRollingActiveClaimSession sends original released pairs directly
// to the authenticated native receiver. No FIGT envelope or temporary
// decoded data. On return the complete native receipt is durable; originals
// remain retained until the separate storage-authority transaction.
func DeliverRollingActiveClaimSession(ctx context.Context,source,root,sourceID string,stream io.ReadWriter,maxData,maxManifest,maxEnvelope,maxWire uint64,a *IndependentWorkingAccounting)error{
 if ctx==nil{return errors.New("FI native active context required")}
 if err:=ctx.Err();err!=nil{return err}
 if err:=a.validate();err!=nil{return err}
 dir,c,err:=loadRollingActiveClaim(source,root,sourceID)
 if err!=nil{return err}
 inventory,err:=readRollingActiveInventory(dir)
 if err!=nil{return err}
 if err:=validateRollingActiveInventory(c,inventory,maxData,maxManifest,maxEnvelope);err!=nil{return err}
 opener,err:=NewRollingOriginalBatchOpener(ctx,source,inventory.Signed.Inventory)
 if err!=nil{return err}
 return deliverRollingInventorySession(ctx,dir,inventory.ClaimSHA256,inventory.Signed,stream,opener,maxWire,a)
}
