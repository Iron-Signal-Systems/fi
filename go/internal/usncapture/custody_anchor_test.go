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
 if err==nil{
    _,_,err=reloaded.RecoverCustodySnapshot()
 }
 if err==nil{
   t.Fatal("FI v1 custody accepted an intermediate predecessor-state mismatch at both queue open and native recovery")
 }
}


func TestNativeCustodyChainsZeroExclusionIntervalsBackToOriginalSeed(t *testing.T){
    s,dir,anchor,first,verified,state1:=signedExcludedQueueFixture(t)
    initial:=json.RawMessage(`{"original-custody-root":"5"}`)
    initialSHA:=sha256.Sum256(initial)
    verified.BeforeStateSHA256=hex.EncodeToString(initialSHA[:])
    if err:=InitializeCustodyAnchor(dir,anchor,initial,verified.NativeWitnessSHA256);err!=nil{t.Fatal(err)}
    if err:=s.AppendNativeAttested(first,verified,state1,verified.BeforeStateSHA256);err!=nil{t.Fatal(err)}

    // A fully retained original interval may nevertheless change conservative
    // classifier state (for example: taint an FI directory). It still needs
    // ancestry continuity, even though its exclusion policy is None.
    batch:=exampleBatch(anchor,200,300)
    retainedBytes,err:=json.Marshal(batch)
    if err!=nil{t.Fatal(err)}
    retainedSHA:=sha256.Sum256(retainedBytes)
    original:=sha256.New()
    _,_=original.Write([]byte("FI-original-USN-record-stream/1\n"))
    for _,event:=range batch.Records{
        eventBytes,e:=json.Marshal(event)
        if e!=nil{t.Fatal(e)}
        _,_=original.Write(eventBytes)
        _,_=original.Write([]byte{'\n'})
    }
    excludedSHA:=sha256.Sum256([]byte("FI-excluded-USN-record-stream/1\n"))
    none:=verified
    none.StartUSN="200"
    none.NextUSN="300"
    none.OriginalReadSHA256=hex.EncodeToString(original.Sum(nil))
    none.RetainedBatchSHA256=hex.EncodeToString(retainedSHA[:])
    none.ExcludedRecordsSHA256=hex.EncodeToString(excludedSHA[:])
    none.OriginalRecordCount=len(batch.Records)
    none.RetainedRecordCount=len(batch.Records)
    none.ExcludedRecordCount=0
    none.Policy=records.USNCustodyExclusionNone
    none.CustodyRootIdentity=nil
    none.NativeWitnessSHA256=""
    none.BeforeStateSHA256=""
    none.AfterStateSHA256=""
    state2:=json.RawMessage(`{"changed":"native-classifier-state-but-zero-omissions"}`)
    prev:=sha256.Sum256(state1)
    if err:=s.AppendNativeAttested(batch,none,state2,hex.EncodeToString(prev[:]));err!=nil{t.Fatal(err)}
    recovered,err:=Open(dir,DefaultMaxPendingBytes)
    if err!=nil{t.Fatal(err)}
    got,_,err:=recovered.RecoverCustodySnapshot()
    if err!=nil||string(got)!=string(state2){
        t.Fatalf("zero-exclusion but correctly chained native state not recovered: %s %v",got,err)
    }

    path:=filepath.Join(dir,segmentName(200))
    raw,err:=os.ReadFile(path)
    if err!=nil{t.Fatal(err)}
    var envelope Envelope
    if err:=json.Unmarshal(raw,&envelope);err!=nil{t.Fatal(err)}
    originalEnvelope:=envelope
    // An attacker editing a None-policy local classifier snapshot must not
    // be able to bypass its missing or incorrect predecessor commitment.
    for _,tc:=range []struct{name,predecessor string}{
        {"missing predecessor",""},
        {"different predecessor",strings.Repeat("f",64)},
    }{
        t.Run(tc.name,func(t *testing.T){
            envelope:=originalEnvelope
            envelope.CustodyPreviousStateSHA256=tc.predecessor
            changed,e:=json.Marshal(envelope)
            if e!=nil{t.Fatal(e)}
            if e:=os.WriteFile(path,changed,0600);e!=nil{t.Fatal(e)}
            reopened,e:=Open(dir,DefaultMaxPendingBytes)
            if e==nil{
                _,_,e=reopened.RecoverCustodySnapshot()
            }
            if e==nil{
                t.Fatalf("unproven zero-exclusion predecessor %q accepted by both queue open and recovery",tc.predecessor)
            }
        })
    }
}


func TestNativeCustodyRejectsWrongPredecessorBeforeDurableAppend(t *testing.T){
    store,dir,anchor,batch,receipt,state:=signedExcludedQueueFixture(t)
    initial:=json.RawMessage(`{"original-custody":"native"}`)
    original:=sha256.Sum256(initial)
    if err:=InitializeCustodyAnchor(dir,anchor,initial,receipt.NativeWitnessSHA256);err!=nil{t.Fatal(err)}
    // Forge a self-consistent but historically incorrect source receipt.
    receipt.BeforeStateSHA256=strings.Repeat("f",64)
    if receipt.BeforeStateSHA256==hex.EncodeToString(original[:]){t.Fatal("test predecessor collision")}
    if err:=store.AppendNativeAttested(batch,receipt,state,receipt.BeforeStateSHA256);err==nil{
        t.Fatal("FI v1 native capture advanced with an unproven predecessor")
    }
    if store.CaptureCursor().NextUSN!=anchor.NextUSN{
        t.Fatal("FI v1 advanced durable capture cursor after rejecting predecessor")
    }
    if _,err:=os.Lstat(filepath.Join(dir,segmentName(100)));!os.IsNotExist(err){
        t.Fatalf("invalid native history produced an immutable source segment: %v",err)
    }
}

func TestDualRootNativeChainRejectsChangedInventoryEvenWithMatchingHashes(t *testing.T){
 s,dir,anchor,batch,r,_:=signedExcludedQueueFixture(t)
 pool:=*r.CustodyRootIdentity
 pool.FileReferenceNumber="6"
 if pool.FileReferenceNumber==r.CustodyRootIdentity.FileReferenceNumber{pool.FileReferenceNumber="7"}
 r.Version=records.USNCustodyExclusionMultiRootVersion
 r.Policy=records.USNCustodyExclusionMultiRoot
 r.SenderPoolRootIdentity=&pool
 type state struct{
  Volume records.VolumeIdentity
  Root records.NTFSObjectIdentity
  AdditionalRoots []records.NTFSObjectIdentity
  Directories []string
 }
 snapshot:=state{Volume:batch.VolumeIdentity,Root:*r.CustodyRootIdentity,AdditionalRoots:[]records.NTFSObjectIdentity{pool}}
 encode:=func(v state)json.RawMessage{raw,err:=json.Marshal(v);if err!=nil{t.Fatal(err)};return raw}
 digest:=func(raw json.RawMessage)string{sum:=sha256.Sum256(raw);return hex.EncodeToString(sum[:])}
 initial:=encode(snapshot)
 r.BeforeStateSHA256=digest(initial)
 if err:=InitializeCustodyAnchor(dir,anchor,initial,r.NativeWitnessSHA256);err!=nil{t.Fatal(err)}
 next:=snapshot;next.Directories=[]string{"changed ancestry"}
 good:=encode(next)
 r.AfterStateSHA256=digest(good)
 bad:=next;bad.AdditionalRoots=append([]records.NTFSObjectIdentity(nil),next.AdditionalRoots...)
 bad.AdditionalRoots[0].FileReferenceNumber="123"
 changed:=encode(bad)
 wrong:=r;wrong.SenderPoolRootIdentity=&bad.AdditionalRoots[0];wrong.AfterStateSHA256=digest(changed)
 if err:=s.AppendNativeAttested(batch,wrong,changed,wrong.BeforeStateSHA256);err==nil{t.Fatal("changed original root accepted")}
 wrong=r;wrong.NativeWitnessSHA256=strings.Repeat("f",64)
 if err:=s.AppendNativeAttested(batch,wrong,good,wrong.BeforeStateSHA256);err==nil{t.Fatal("changed native witness accepted")}
 wrong=r;wrong.Version=records.USNCustodyExclusionVersion;wrong.Policy=records.USNCustodyExclusionVerified;wrong.SenderPoolRootIdentity=nil
 if err:=s.AppendNativeAttested(batch,wrong,good,wrong.BeforeStateSHA256);err==nil{t.Fatal("dual-root snapshot downgraded to legacy receipt")}
 if s.CaptureCursor()!=anchor{t.Fatal("denied receipt advanced original cursor")}
 if err:=s.AppendNativeAttested(batch,r,good,r.BeforeStateSHA256);err!=nil{t.Fatal(err)}
 reopened,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
 got,_,err:=reopened.RecoverCustodySnapshot()
 if err!=nil||string(got)!=string(good){t.Fatalf("valid dual-root chain: %s %v",got,err)}
}
