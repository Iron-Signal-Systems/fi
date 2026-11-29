// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
  "crypto/sha256"
  "encoding/hex"
  "encoding/json"
  "os"
  "path/filepath"
  "strings"
  "testing"

  "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func signedExcludedQueueFixture(t *testing.T)(*Store,string,Cursor,
    records.USNReadBatch,records.USNCustodyExclusionReceipt,json.RawMessage){
 t.Helper()
 anchor:=exampleAnchor()
 anchor.ScopeID,_=VolumeCaptureScopeID(anchor.VolumeIdentity)
 dir:=filepath.Join(t.TempDir(),"capture")
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 s,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 batch:=exampleBatch(anchor,100,200)
 state:=json.RawMessage(`{"root":"native-file-id-5","directories":[{"directory":"native-file-id-10"}]}`)
 b,_:=json.Marshal(batch)
 hash:=sha256.Sum256(b)
 stateHash:=sha256.Sum256(state)
 receipt:=records.USNCustodyExclusionReceipt{
    Version:records.USNCustodyExclusionVersion,
    ObservedAt:batch.ObservedAt,
    CaptureScopeID:anchor.ScopeID,JournalID:anchor.JournalID,
    VolumeIdentity:anchor.VolumeIdentity,
    StartUSN:"100",NextUSN:"200",
    OriginalReadSHA256:strings.Repeat("a",64),
    RetainedBatchSHA256:hex.EncodeToString(hash[:]),
    ExcludedRecordsSHA256:strings.Repeat("c",64),
    OriginalRecordCount:4,RetainedRecordCount:0,ExcludedRecordCount:4,
    Policy:records.USNCustodyExclusionVerified,
    CustodyRootIdentity:&records.NTFSObjectIdentity{
      MethodVersion:"ntfs-file-id/1",
      FileReferenceNumber:"5",SequenceNumber:"1",
    },
    NativeWitnessSHA256:strings.Repeat("d",64),
    BeforeStateSHA256:strings.Repeat("e",64),
    AfterStateSHA256:hex.EncodeToString(stateHash[:]),
 }
 return s,dir,anchor,batch,receipt,state
}
func TestSignedExcludedSourceEnvelopeAndCursorRecoverTogether(t *testing.T){
 s,dir,anchor,batch,receipt,state:=signedExcludedQueueFixture(t)
 if err:=s.AppendAttested(batch,receipt,state);err!=nil{t.Fatal(err)}
 if s.CaptureCursor().NextUSN!="200"||s.ProcessingCursor().NextUSN!="100"{
    t.Fatal("signed source envelope advanced processed or lost capture cursor")
 }
 recovered,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 seg,pending,err:=recovered.Next()
 if err!=nil||!pending||seg.Exclusion==nil||
    seg.Exclusion.ExcludedRecordCount!=4||
    string(seg.CustodyState)!=string(state){
    t.Fatalf("recovered FI excluded records not bound to durable source: %+v %v",seg,err)
 }
 // Emulate crash after source file fsync but before capture cursor fsync.
 if err:=atomicWrite(filepath.Join(dir,captureName),mustJSON(anchor));err!=nil{t.Fatal(err)}
 recovered,err=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 if recovered.CaptureCursor().NextUSN!="200"{
    t.Fatal("did not reconcile immutable signed source before advancing checkpoint")
 }
}
func TestSignedExcludedSourceRejectsBadStateAndCount(t *testing.T){
 s,_,_,batch,receipt,state:=signedExcludedQueueFixture(t)
 broken:=receipt
 broken.OriginalRecordCount=3
 if err:=s.AppendAttested(batch,broken,state);err==nil{
    t.Fatal("missing original FI-owned records silently accepted")
 }
 broken=receipt
 broken.AfterStateSHA256=strings.Repeat("f",64)
 if err:=s.AppendAttested(batch,broken,state);err==nil{
    t.Fatal("wrong source-linked classifier state accepted")
 }
 if s.CaptureCursor().NextUSN!="100"{
    t.Fatal("rejected exclusion advanced durable USN cursor")
 }
}
func TestSignedExcludedSourceRejectsEnvelopeTampering(t *testing.T){
 s,dir,_,batch,receipt,state:=signedExcludedQueueFixture(t)
 if err:=s.AppendAttested(batch,receipt,state);err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,segmentName(100))
 raw,err:=os.ReadFile(path)
 if err!=nil{t.Fatal(err)}
 var env Envelope
 if err:=json.Unmarshal(raw,&env);err!=nil{t.Fatal(err)}
 env.Exclusion.ExcludedRecordCount++
 edited,_:=json.Marshal(env)
 if err:=os.WriteFile(path,edited,0600);err!=nil{t.Fatal(err)}
 if _,err:=Open(dir,DefaultMaxPendingBytes);err==nil{
    t.Fatal("changed signed exclusion count survived original source recovery")
 }
}

func TestUnfilteredPhysicalNTFSSourceRejectsNativeExclusionEvidence(t *testing.T){
    ordinary,_:=exampleStore(t,DefaultMaxPendingBytes)
    batch:=exampleBatch(exampleAnchor(),100,150)
    if err:=ordinary.Append(batch);err!=nil{t.Fatal(err)}
    if err:=ordinary.VerifyUnfilteredSourceHistory();err!=nil{
        t.Fatalf("ordinary volume USN source unexpectedly denied: %v",err)
    }
    signed,_,_,captured,receipt,state:=signedExcludedQueueFixture(t)
    if err:=signed.AppendAttested(captured,receipt,state);err!=nil{t.Fatal(err)}
    if err:=signed.VerifyUnfilteredSourceHistory();err==nil{
        t.Fatal("FI custody omission was laundered into an ordinary unfiltered NTFS source")
    }
}
