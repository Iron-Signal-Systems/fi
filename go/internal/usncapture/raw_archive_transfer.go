// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "context"
 "encoding/json"
 "errors"
 "path/filepath"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// RawArchiveTransferProof is separate from full observation retirement.
// It binds the original processed group, exact compressed replacement,
// sender custody and original working object identities. It does NOT
// attest to observation completion, authorize deletion or grant credits.
// Authority must first freeze the replacement, persist a transfer floor
// and validate all recovery paths before consuming this proof.
type RawArchiveTransferProof struct {
 Version string
 Archive ObservationArchiveWitness
 SourceCustodySHA256 string
 RawBytes uint64
 Files []RetirementFile
 SHA256 string
}

// PrepareRawArchiveTransfer verifies one exact group independently of the
// governed observer cursor. The archive payload must come from a native
// pinned authority read. The caller excludes working cleanup throughout.
func PrepareRawArchiveTransfer(ctx context.Context,source string,before Cursor,payload []byte,verify RetentionCustodyVerifier)(RawArchiveTransferProof,bool,error){
 var zero RawArchiveTransferProof
 if ctx==nil||verify==nil||!filepath.IsAbs(source){return zero,false,ErrRetentionNotAuthorized}
 if err:=ctx.Err();err!=nil{return zero,false,err}
 group,err:=ReadCommittedObservationGroup(source,before)
 if err!=nil||len(group)==0{return zero,false,err}
 receipt,err:=retentionSourceReceipt(source,before)
 if err!=nil{return zero,false,err}
 if !reflect.DeepEqual(groupIDs(group),receipt.Intent.Intervals)||len(receipt.Members)==0{return zero,false,ErrCorrupt}
 w,err:=VerifyObservationArchiveAgainstSource(ctx,source,before,payload)
 if err!=nil{return zero,false,err}
 if w.SourceReceiptSHA256!=receipt.SHA256||w.After.NextUSN!=group[len(group)-1].Batch.NextUSN{return zero,false,ErrCorrupt}
 proof,err:=verify(ctx,RetentionSourceLane,append([]spool.ReleasedBatch(nil),receipt.Members...))
 if err!=nil{return zero,false,err}
 if !proof.Complete{
  if proof.ProofSHA256!=""{return zero,false,ErrCorrupt}
  return zero,false,nil
 }
 if !validCaptureSHA256(proof.ProofSHA256){return zero,false,ErrCorrupt}
 out:=RawArchiveTransferProof{Version:"fi-usn-raw-archive-transfer/1",Archive:w,SourceCustodySHA256:proof.ProofSHA256}
 for _,seg:=range group{
  if err:=ctx.Err();err!=nil{return zero,false,err}
  raw,err:=readRetentionFileIdentity(source,seg.Name)
  if err!=nil{return zero,false,err}
  history,err:=readRetentionFileIdentity(source,filepath.Base(historyPath(source,seg)))
  if err!=nil{return zero,false,err}
  if raw.Bytes>^uint64(0)-out.RawBytes{return zero,false,ErrCorrupt}
  out.RawBytes+=raw.Bytes
  out.Files=append(out.Files,RetirementFile(raw),RetirementFile(history))
 }
 // Read exact bytes again before issuing the candidate, detecting a
 // changed original during custody verification. No recompression.
 again,err:=VerifyObservationArchiveAgainstSource(ctx,source,before,payload)
 if err!=nil||again!=w{return zero,false,errors.Join(err,ErrCorrupt)}
 raw,err:=json.Marshal(out)
 if err!=nil{return zero,false,err}
 out.SHA256=retentionHash(raw)
 if err:=ctx.Err();err!=nil{return zero,false,err}
 return out,true,nil
}
