// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// Construct the exact Windows serverbaseline.PublishSealedReceipt wire shape:
// json.Marshal(Receipt) + one newline is the original sealed receipt file;
// the outer FI spool has its own separately signed generation and record kind.
func serverBaselineWindowsPublication(t *testing.T)(string,serverBaselinePublicationPayload){
 t.Helper()
 volume:=records.VolumeIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",
  VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-555555555555}\`,
  VolumeSerial:"88888"}
 // Independent Windows wire-contract computation. Deliberately avoid a
 // dependency on the Windows-only capture package in backend-usn.
 canonical:="fi-volume-usn-capture/1\x00"+volume.MethodVersion+"\x00"+
  strings.ToLower(volume.VolumeGUID)+"\x00"+volume.VolumeSerial
 scopeDigest:=sha256.Sum256([]byte(canonical))
 scope:="volume-"+hex.EncodeToString(scopeDigest[:16])
 receipt:=serverBaselineSealedReceipt{
  Version:serverBaselineReceiptVersion,
  Attempt:serverBaselineAttempt{
   Version:serverBaselineAttemptVersion,
   Source:serverBaselineReceiptSource{CaptureScopeID:scope,Root:`G:\`,VolumeIdentity:volume},
   RunID:"20261129T150000.000000000Z-aabbccddeeff0011",
   StartedUTC:"2026-11-29T15:00:00Z",
   Mode:"Initial",
  },
  FinishedUTC:"2026-11-29T15:30:00Z",
  Outcome:"TraversalCompleted",
  NotPointInTimeSnapshot:true,
  FileObservations:37,
  CollectionErrors:0,IncompleteObservations:0,HashErrors:0,
  TasksProcessed:50,VerifiedBatches:13,
  ManifestCatalogSHA256:strings.Repeat("a",64),
  ManifestCatalogPath:`C:\ProgramData\FI\state\server-baselines\batch-manifests.jsonl`,
  JournalTaskHead:100,JournalTaskTail:100,
 }
 raw,err:=json.Marshal(receipt)
 if err!=nil{t.Fatal(err)}
 digest:=sha256.Sum256(append(append([]byte(nil),raw...),byte('\n')))
 return scope,serverBaselinePublicationPayload{
  Version:serverBaselinePublicationVersion,
  ReceiptSHA256:"sha256:"+hex.EncodeToString(digest[:]),
  Receipt:raw,
 }
}
func TestWindowsServerBaselineReceiptWireContract(t *testing.T){
 scope,p:=serverBaselineWindowsPublication(t)
 r,original,catalog,err:=validateServerBaselineReceipt(scope,p)
 if err!=nil{t.Fatalf("Windows-formatted sealed receipt rejected: %v",err)}
 if r.Outcome!="TraversalCompleted"||r.FileObservations!=37||
  r.VerifiedBatches!=13||len(original)!=32||len(catalog)!=32{
  t.Fatalf("Windows receipt lost identity or evidence: %+v",r)
 }
}
func TestServerBaselineReceiptRejectsAlteredOriginalBytesAndScope(t *testing.T){
 scope,p:=serverBaselineWindowsPublication(t)
 p.Receipt=append(append([]byte(nil),p.Receipt...),byte(' '))
 if _,_,_,err:=validateServerBaselineReceipt(scope,p);err==nil{
  t.Fatal("modified original Windows receipt accepted under unchanged digest")
 }
 _,p=serverBaselineWindowsPublication(t)
 if _,_,_,err:=validateServerBaselineReceipt("volume-"+strings.Repeat("0",32),p);err==nil{
  t.Fatal("receipt can be rebound to unrelated Windows volume source")
 }
}
func TestServerBaselineReceiptCannotClaimCompleteWithMissingEvidence(t *testing.T){
 scope,p:=serverBaselineWindowsPublication(t)
 var receipt serverBaselineSealedReceipt
 if err:=json.Unmarshal(p.Receipt,&receipt);err!=nil{t.Fatal(err)}
 receipt.IncompleteObservations=1
 // Rehash as if a compromised or buggy issuer self-consistently signed this
 // false completion claim: validation MUST still reject the assertion.
 raw,err:=json.Marshal(receipt)
 if err!=nil{t.Fatal(err)}
 sum:=sha256.Sum256(append(append([]byte(nil),raw...),byte('\n')))
 p.Receipt=raw
 p.ReceiptSHA256="sha256:"+hex.EncodeToString(sum[:])
 if _,_,_,err:=validateServerBaselineReceipt(scope,p);err==nil{
  t.Fatal("partial NTFS evidence was misrepresented as completed traversal")
 }
 receipt.Outcome="Partial"
 raw,err=json.Marshal(receipt)
 if err!=nil{t.Fatal(err)}
 sum=sha256.Sum256(append(append([]byte(nil),raw...),byte('\n')))
 p.Receipt=raw
 p.ReceiptSHA256="sha256:"+hex.EncodeToString(sum[:])
 r,_,_,err:=validateServerBaselineReceipt(scope,p)
 if err!=nil||r.Outcome!="Partial"{
  t.Fatalf("valid explicit partial receipt rejected: %v",err)
 }
}


func TestServerBaselineDelegationReceiptVersionAndFailureAreDistinct(t *testing.T){
 scope,p:=serverBaselineWindowsPublication(t)
 var r serverBaselineSealedReceipt
 if err:=json.Unmarshal(p.Receipt,&r);err!=nil{t.Fatal(err)}
 rehash:=func(){raw,err:=json.Marshal(r);if err!=nil{t.Fatal(err)};sum:=sha256.Sum256(append(append([]byte(nil),raw...),'\n'));p.Receipt=raw;p.ReceiptSHA256="sha256:"+hex.EncodeToString(sum[:])}
 r.Version=serverBaselineDelegatedReceiptVersion;r.DelegatedNamespaces=2;rehash()
 got,_,_,err:=validateServerBaselineReceipt(scope,p)
 if err!=nil||got.DelegatedNamespaces!=2||got.CollectionErrors!=0{t.Fatalf("delegation lost: %+v %v",got,err)}
 r.CollectionErrors=1;rehash()
 if _,_,_,err:=validateServerBaselineReceipt(scope,p);err==nil{t.Fatal("delegation hid genuine failure")}
 r.Outcome="Partial";rehash()
 if _,_,_,err:=validateServerBaselineReceipt(scope,p);err!=nil{t.Fatal(err)}
 r.Version=serverBaselineReceiptVersion;rehash()
 if _,_,_,err:=validateServerBaselineReceipt(scope,p);err==nil{t.Fatal("legacy receipt accepted new semantics")}
}
