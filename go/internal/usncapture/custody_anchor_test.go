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
)

func TestCustodyNativeAnchorNeverRebasesAndRecoversExactLastState(t *testing.T){
    s,dir:=exampleStore(t,DefaultMaxPendingBytes)
    initial:=json.RawMessage(`{"initial":true,"parent":5}`)
    native:=strings.Repeat("a",64)
    if err:=InitializeCustodyAnchor(dir,exampleAnchor(),initial,native);err!=nil{
        t.Fatal(err)
    }
    if err:=InitializeCustodyAnchor(dir,exampleAnchor(),initial,native);err==nil{
        t.Fatal("repeated source custody initialization silently replaced original ancestry")
    }
    got,witness,err:=s.RecoverCustodySnapshot()
    if err!=nil||string(got)!=string(initial)||witness!=native{
        t.Fatalf("initial source custody not recovered: state=%s witness=%s err=%v",got,witness,err)
    }
    // A non-attested v1 source interval is forbidden in a v2 custody queue.
    if err:=s.Append(exampleBatch(exampleAnchor(),100,150));err!=nil{t.Fatal(err)}
    if _,_,err:=s.RecoverCustodySnapshot();err==nil{
        t.Fatal("legacy unfiltered queue interval passed v2 ownership on recovery")
    }
}
func TestCustodyNativeAnchorRejectsMissingCorruptOrWrongCursor(t *testing.T){
    s,dir:=exampleStore(t,DefaultMaxPendingBytes)
    if _,_,err:=s.RecoverCustodySnapshot();err==nil{
        t.Fatal("uninitialized native ownership accepted as FI source")
    }
    state:=json.RawMessage(`{"root":"ntfs-file-id-5"}`)
    wrong:=exampleAnchor()
    wrong.NextUSN="101"
    if err:=InitializeCustodyAnchor(dir,wrong,state,strings.Repeat("a",64));err==nil{
        t.Fatal("an arbitrary USN cursor was accepted as original source anchor")
    }
    if err:=InitializeCustodyAnchor(dir,exampleAnchor(),state,strings.Repeat("a",64));err!=nil{
        t.Fatal(err)
    }
    path:=filepath.Join(dir,custodyAnchorFile)
    bytes,err:=os.ReadFile(path)
    if err!=nil{t.Fatal(err)}
    var anchor CustodyAnchor
    if err:=json.Unmarshal(bytes,&anchor);err!=nil{t.Fatal(err)}
    anchor.InitialStateSHA256=strings.Repeat("b",64)
    edited,err:=json.Marshal(anchor)
    if err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(path,edited,0600);err!=nil{t.Fatal(err)}
    if _,_,err:=s.RecoverCustodySnapshot();err==nil{
        t.Fatal("tampered original native ancestry state silently accepted")
    }
}

func TestCustodyNativeRecoveryRejectsBrokenIntermediateSourceStateChain(t *testing.T){
 s,dir,anchor,first,firstReceipt,state1:=signedExcludedQueueFixture(t)
 initial:=json.RawMessage(`{"original-native-seed":true}`)
 seedHash:=sha256.Sum256(initial)
 firstReceipt.BeforeStateSHA256=hex.EncodeToString(seedHash[:])
 if err:=InitializeCustodyAnchor(dir,anchor,initial,firstReceipt.NativeWitnessSHA256);err!=nil{t.Fatal(err)}
 if err:=s.AppendNativeAttested(first,firstReceipt,state1,firstReceipt.BeforeStateSHA256);err!=nil{t.Fatal(err)}
 state2:=json.RawMessage(`{"state":2,"directories":[]}`)
 second:=exampleBatch(anchor,200,300)
 secondRaw,err:=json.Marshal(second)
 if err!=nil{t.Fatal(err)}
 secondDigest:=sha256.Sum256(secondRaw)
 state1Digest:=sha256.Sum256(state1)
 state2Digest:=sha256.Sum256(state2)
 secondReceipt:=firstReceipt
 secondReceipt.StartUSN="200"
 secondReceipt.NextUSN="300"
 secondReceipt.RetainedBatchSHA256=hex.EncodeToString(secondDigest[:])
 secondReceipt.BeforeStateSHA256=hex.EncodeToString(state1Digest[:])
 secondReceipt.AfterStateSHA256=hex.EncodeToString(state2Digest[:])
 if err:=s.AppendNativeAttested(second,secondReceipt,state2,secondReceipt.BeforeStateSHA256);err!=nil{t.Fatal(err)}
 recovered,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 got,_,err:=recovered.RecoverCustodySnapshot()
 if err!=nil||string(got)!=string(state2){
   t.Fatalf("correct native chain failed recovery: %s %v",got,err)
 }
 // A segment whose internal SHA/counts still agree but which refers to a
 // different prior ancestry snapshot must never authorize a v2 restart.
 path:=filepath.Join(dir,segmentName(200))
 raw,err:=os.ReadFile(path)
 if err!=nil{t.Fatal(err)}
 var envelope Envelope
 if err:=json.Unmarshal(raw,&envelope);err!=nil{t.Fatal(err)}
 envelope.Exclusion.BeforeStateSHA256=strings.Repeat("f",64)
 modified,err:=json.Marshal(envelope)
 if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(path,modified,0600);err!=nil{t.Fatal(err)}
 reloaded,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 if _,_,err:=reloaded.RecoverCustodySnapshot();err==nil{
   t.Fatal("v2 custody accepted an intermediate predecessor-state mismatch")
 }
}
