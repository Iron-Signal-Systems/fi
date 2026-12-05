// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import(
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "hash"
    "strconv"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// DeferredCapture consumes original Windows USN reads WITHOUT causing an FI
// state write for an all-FI-only read. Every write of FI's own queue would
// otherwise create another original NTFS USN record, an infinite feedback
// loop. The live cursor is volatile until retained non-FI evidence can be
// committed with a signed exclusion receipt in the SAME immutable envelope.
//
// This is an intentionally pure in-memory state machine. It does NOT own the
// durable capture cursor; no caller may advance that cursor except after the
// exact PreparedRead and After snapshot have been fsynced and verified.
//
// After a crash, restart from the LAST DURABLE cursor and snapshot, not from
// volatile NextUSN. If the original journal aged out, fail closed.
type DeferredCapture struct{
    sourceScope, journalID, durableUSN, volatileUSN string
    volume records.VolumeIdentity
    witnessSHA256 string
    state Snapshot
    persistedSnapshot Snapshot
    originalHash,excludedHash hash.Hash
    originalCount,excludedCount int
    deferredRetained []records.USNChangeObservation
    pending *PreparedRead
}

func NewDeferredCapture(
    scope,journal,nextUSN,nativeWitnessSHA256 string,
    state Snapshot,
)(*DeferredCapture,error){
    if len(state.AdditionalRoots)!=0||len(state.ConfiguredRoots)!=0{return nil,errors.New("FI multi-root exclusion requires the bounded original source recovery path")}
    return newDeferredCapture(scope,journal,nextUSN,nativeWitnessSHA256,state)
}

// Only the bounded original-source recovery entry point may select the
// shared internal constructor with a two-root snapshot. The legacy
// constructor remains unable to emit a multi-root receipt.
func newDeferredCapture(scope,journal,nextUSN,nativeWitnessSHA256 string,state Snapshot)(*DeferredCapture,error){
    if _,err:=snapshotRootSet(state);err!=nil{return nil,err}
    if err:=records.ValidateVolumeIdentity(state.Volume);err!=nil{return nil,err}
    if err:=records.ValidateNTFSObjectIdentity(state.Root);err!=nil{return nil,err}
    want,err:=usncapture.VolumeCaptureScopeID(state.Volume)
    if err!=nil||want!=scope{return nil,errors.New("FI custody deferred source differs from physical NTFS volume")}
    if !validSHA256(nativeWitnessSHA256){return nil,errors.New("FI custody deferred source missing native ownership witness")}
    if !canonicalUnsigned(journal)||!canonicalUnsigned(nextUSN){
        return nil,errors.New("FI custody deferred source journal/cursor invalid")
    }
    d:=&DeferredCapture{sourceScope:scope,journalID:journal,
        durableUSN:nextUSN,volatileUSN:nextUSN,
        volume:state.Volume,witnessSHA256:nativeWitnessSHA256,state:state,persistedSnapshot:state}
    d.resetHashes()
    return d,nil
}

func validSHA256(s string)bool{
    if len(s)!=64{return false}
    for _,ch:=range s{
        if !((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f')){return false}
    }
    _,err:=hex.DecodeString(s)
    return err==nil
}
func canonicalUnsigned(s string)bool{
    x,err:=strconv.ParseUint(s,10,64)
    return err==nil&&strconv.FormatUint(x,10)==s
}
func (d *DeferredCapture)resetHashes(){
    d.originalHash=sha256.New()
    d.excludedHash=sha256.New()
    // Domain-separate a stream commitment from SHA256(JSON(batch)).
    d.originalHash.Write([]byte("FI-original-USN-record-stream/1\n"))
    d.excludedHash.Write([]byte("FI-excluded-USN-record-stream/1\n"))
}

func addCommittedEvent(to hash.Hash,event records.USNChangeObservation)error{
    data,err:=json.Marshal(event)
    if err!=nil{return err}
    if _,err=to.Write(data);err!=nil{return err}
    _,err=to.Write([]byte{'\n'})
    return err
}

// Step returns nil for an FI-only/empty journal read. NO file or checkpoint
// write is permitted in that case. When a retained event occurs it returns a
// prepared *combined* interval since the last durable cursor. Caller must
// persist it without splitting out the exclusion attestation.
func (d *DeferredCapture)Step(
    batch records.USNReadBatch,
)(*PreparedRead,error){
    if d==nil||d.pending!=nil{
        return nil,errors.New("FI deferred source has missing state or an uncommitted prepared segment")
    }
    if err:=records.ValidateUSNReadBatch(batch);err!=nil{return nil,err}
    if batch.ScopeID!=d.sourceScope||batch.JournalID!=d.journalID||
        batch.VolumeIdentity!=d.volume || batch.StartUSN!=d.volatileUSN{
        return nil,errors.New("FI deferred USN interval source/cursor mismatch")
    }
    start,_:=strconv.ParseUint(batch.StartUSN,10,64)
    next,err:=strconv.ParseUint(batch.NextUSN,10,64)
    if err!=nil||next<=start{return nil,errors.New("FI deferred USN read did not advance")}
    var result Classification
    if len(d.state.ConfiguredRoots)!=0{result,err=ClassifyExpanded(batch,d.state)}else{result,err=Classify(batch,d.state)}
    if err!=nil{return nil,err}
    if len(batch.Records)>int(^uint(0)>>1)-d.originalCount ||
        len(result.Excluded)>int(^uint(0)>>1)-d.excludedCount{
        return nil,errors.New("FI deferred exclusion count overflow")
    }
    // All updates above this point are pure and validated; immutable hashes
    // are seeded in the same deterministic event order as NTFS provided.
    for _,event:=range batch.Records{
        if err:=addCommittedEvent(d.originalHash,event);err!=nil{return nil,err}
    }
    for _,event:=range result.Excluded{
        if err:=addCommittedEvent(d.excludedHash,event);err!=nil{return nil,err}
    }
    d.originalCount+=len(batch.Records)
    d.excludedCount+=len(result.Excluded)
    d.deferredRetained=append(d.deferredRetained,result.Retain...)
    d.volatileUSN=batch.NextUSN
    d.state=result.Next
    if len(d.deferredRetained)==0{return nil,nil}

    retained:=batch
    retained.StartUSN=d.durableUSN
    retained.Records=append([]records.USNChangeObservation(nil),d.deferredRetained...)
    retainedHash,err:=hashJSON(retained)
    if err!=nil{return nil,err}
    beforeHash,err:=hashJSON(d.persistedSnapshot)
    if err!=nil{return nil,err}
    afterHash,err:=hashJSON(d.state)
    if err!=nil{return nil,err}
    proof:=records.USNCustodyExclusionReceipt{
        Version:records.USNCustodyExclusionVersion,
        ObservedAt:retained.ObservedAt,CaptureScopeID:retained.ScopeID,
        JournalID:retained.JournalID,VolumeIdentity:retained.VolumeIdentity,
        StartUSN:retained.StartUSN,NextUSN:retained.NextUSN,
        OriginalReadSHA256:hex.EncodeToString(d.originalHash.Sum(nil)),
        RetainedBatchSHA256:retainedHash,
        ExcludedRecordsSHA256:hex.EncodeToString(d.excludedHash.Sum(nil)),
        OriginalRecordCount:d.originalCount,
        RetainedRecordCount:len(retained.Records),
        ExcludedRecordCount:d.excludedCount,
        Policy:records.USNCustodyExclusionNone,
    }
    if d.excludedCount!=0{
        if len(d.state.ConfiguredRoots)!=0{
            if err:=bindExpandedRootInventory(&proof,d.state);err!=nil{return nil,err}
        }else if err:=bindVerifiedRootInventory(&proof,d.state);err!=nil{return nil,err}
        proof.NativeWitnessSHA256=d.witnessSHA256
        proof.BeforeStateSHA256=beforeHash
        proof.AfterStateSHA256=afterHash
    }
    if err:=records.ValidateUSNCustodyExclusionReceipt(proof);err!=nil{return nil,err}
    prepared:=PreparedRead{Retained:retained,Receipt:proof,Next:d.state}
    d.pending=&prepared
    return &prepared,nil
}

// AckPersisted marks the exact, previously emitted committed interval.
// A failed fsync MUST NOT call this method. On restart, load the immutable
// persisted Next snapshot and source cursor from durable custody instead.
func (d *DeferredCapture)AckPersisted(receipt records.USNCustodyExclusionReceipt)error{
    if d==nil||d.pending==nil{
        return errors.New("FI deferred source has no prepared segment awaiting fsync")
    }
    // Compare values, not pointer addresses; the receipt has native ID pointers.
    actual,err:=hashJSON(receipt)
    expected,expectedErr:=hashJSON(d.pending.Receipt)
    if err!=nil||expectedErr!=nil||actual!=expected{
        return fmt.Errorf("FI deferred source ACK did not match exact prepared source exclusion receipt")
    }
    d.durableUSN=d.volatileUSN
    d.persistedSnapshot=d.state
    d.deferredRetained=nil
    d.originalCount=0
    d.excludedCount=0
    d.pending=nil
    d.resetHashes()
    return nil
}
func (d *DeferredCapture)DurableUSN()string{
    if d==nil{return ""}
    return d.durableUSN
}
func (d *DeferredCapture)VolatileUSN()string{
    if d==nil{return ""}
    return d.volatileUSN
}
