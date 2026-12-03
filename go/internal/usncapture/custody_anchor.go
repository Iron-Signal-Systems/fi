// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import(
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "os"
    "path/filepath"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// custodyAnchorFile is created only for a NEW volume-source-v2 queue,
// *after* the original NTFS anchor has been durably initialized, but BEFORE
// its first source reader starts. An interrupted partial setup is a hard
// installer failure; it is never silently reinitialized from today's USN.
const custodyAnchorFile="custody-initial-anchor.json"
const custodyAnchorVersion="fi-custody-initial-source-anchor/1"

type CustodyAnchor struct{
    Version string `json:"version"`
    Source Cursor `json:"source"`
    InitialState json.RawMessage `json:"initial_state"`
    InitialStateSHA256 string `json:"initial_state_sha256"`
    NativeWitnessSHA256 string `json:"native_witness_sha256"`
}

// InitializeCustodyAnchor records native-verified initial ancestry bytes for
// deterministic crash replay; no filtering ever starts without this witness.
// The caller must own the exclusive per-volume queue and must not call this
// for an existing FI queue. It does NOT modify any NTFS journal cursor.
func InitializeCustodyAnchor(dir string,source Cursor,
    state json.RawMessage,nativeWitnessSHA256 string)error{
    if err:=validateCursor(source);err!=nil{return err}
    if !json.Valid(state)||len(state)==0||len(state)>4<<20{
        return errors.New("FI custody anchor requires bounded, nonempty canonical snapshot JSON")
    }
    if !validCaptureSHA256(nativeWitnessSHA256){
        return errors.New("FI custody anchor requires a native identity SHA256")
    }
    if !filepath.IsAbs(dir){return errors.New("FI custody anchor path must be absolute")}
    cursor,err:=readCursor(filepath.Join(dir,captureName))
    if err!=nil{return err}
    processed,err:=readCursor(filepath.Join(dir,processedName))
    if err!=nil{return err}
    if !sameIdentity(source,cursor)||!sameIdentity(source,processed)||
        source.NextUSN!=cursor.NextUSN||source.NextUSN!=processed.NextUSN{
        return errors.New("FI custody initial anchor differs from both original source cursors")
    }
    path:=filepath.Join(dir,custodyAnchorFile)
    if _,err:=os.Lstat(path);err==nil{
        return errors.New("FI custody anchor already exists; never silently replace")
    }else if !errors.Is(err,os.ErrNotExist){return err}
    digest:=sha256.Sum256(state)
    anchor:=CustodyAnchor{
        Version:custodyAnchorVersion,Source:source,
        InitialState:append(json.RawMessage(nil),state...),
        InitialStateSHA256:hex.EncodeToString(digest[:]),
        NativeWitnessSHA256:nativeWitnessSHA256,
    }
    return atomicWrite(path,mustJSON(anchor))
}
func validCaptureSHA256(value string)bool{
    if len(value)!=64{return false}
    data,err:=hex.DecodeString(value)
    return err==nil&&len(data)==32&&hex.EncodeToString(data)==value
}
func loadCustodyAnchor(dir string)(CustodyAnchor,error){
    raw,err:=os.ReadFile(filepath.Join(dir,custodyAnchorFile))
    if err!=nil{return CustodyAnchor{},err}
    return decodeCustodyAnchor(raw)
}
func decodeCustodyAnchor(raw []byte)(CustodyAnchor,error){
    var a CustodyAnchor
    if err:=json.Unmarshal(raw,&a);err!=nil{return CustodyAnchor{},err}
    if a.Version!=custodyAnchorVersion{return CustodyAnchor{},errors.New("FI custody initial anchor version mismatch")}
    if err:=validateCursor(a.Source);err!=nil{return CustodyAnchor{},err}
    if !json.Valid(a.InitialState)||len(a.InitialState)==0 ||
        !validCaptureSHA256(a.InitialStateSHA256)||
        !validCaptureSHA256(a.NativeWitnessSHA256){
        return CustodyAnchor{},errors.New("FI custody initial source witness corrupt")
    }
    digest:=sha256.Sum256(a.InitialState)
    if hex.EncodeToString(digest[:])!=a.InitialStateSHA256{
        return CustodyAnchor{},errors.New("FI custody initial state SHA256 mismatch")
    }
    return a,nil
}

// RecoverCustodySnapshot obtains only previously fsynced source-bound ancestry
// state. It never accepts a CURRENT native tree scan as proof of an older
// journal interval after restart. This read is intentionally startup-only.
func (s *Store) RecoverCustodySnapshot()(json.RawMessage,string,error){
    if s==nil{return nil,"",errors.New("FI custody source store missing")}
    s.mu.Lock()
    defer s.mu.Unlock()
    anchor,err:=loadCustodyAnchor(s.dir)
    if err!=nil{return nil,"",err}
    if !sameIdentity(anchor.Source,s.capture)||!sameIdentity(anchor.Source,s.processed){
        return nil,"",errors.New("FI custody native seed/journal identity changed")
    }
    files,err:=s.listLocked()
    if err!=nil{return nil,"",err}
    expectedUSN:=anchor.Source.NextUSN
    beforeSHA:=anchor.InitialStateSHA256
    latest:=anchor.InitialState
    if s.boundedOriginal!=nil{if err:=s.verifyBoundedOriginal();err!=nil{return nil,"",err}}
    roots,err:=s.readOriginalRootInventory(anchor.InitialState)
    if err!=nil{return nil,"",err}
    if s.retention!=nil{
        f:=s.retention
        if f.Original!=anchor.Source||f.NativeWitnessSHA256!=anchor.NativeWitnessSHA256||!json.Valid(f.NativeState){
            return nil,"",errors.New("FI native retention floor differs from original anchor")
        }
        expectedUSN=f.After.NextUSN
        beforeSHA=f.NativeStateSHA256
        latest=f.NativeState
        floorRoots,err:=s.readOriginalRootInventory(latest)
        if err!=nil||floorRoots!=roots{return nil,"",errors.Join(err,ErrCorrupt)}
    }
    // Verify every surviving native interval from the durable historical
    // floor, not from a fresh current-directory scan.
    for _,name:=range files{
        seg,readErr:=s.loadSegmentLocked(name)
        if readErr!=nil{return nil,"",readErr}
        if seg.Batch.StartUSN!=expectedUSN ||
            seg.Exclusion==nil || len(seg.CustodyState)==0{
            return nil,"",fmt.Errorf("%w: unproven v2 source segment/ancestry at %s",ErrGap,name)
        }
        // Every interval needs an unbroken predecessor-state commitment.
        // A None/zero-exclusion receipt is not a waiver of classifier-chain
        // integrity, and cannot substitute a current snapshot for history.
        if seg.CustodyPreviousStateSHA256!=beforeSHA{
            return nil,"",fmt.Errorf("%w: native custody source predecessor-state chain broken at %s",ErrCorrupt,name)
        }
        if records.VerifiedCustodyExclusionPolicy(seg.Exclusion.Policy){
            if seg.Exclusion.NativeWitnessSHA256!=anchor.NativeWitnessSHA256||
                seg.Exclusion.BeforeStateSHA256!=beforeSHA{
                return nil,"",fmt.Errorf("%w: native custody seed or previous-state commitment changed at %s",ErrCorrupt,name)
            }
        }
        if err:=verifyNativeRootTransition(roots,seg.CustodyState,*seg.Exclusion,anchor.NativeWitnessSHA256);err!=nil{return nil,"",fmt.Errorf("%w: native root inventory at %s: %v",ErrCorrupt,name,err)}
        after:=sha256.Sum256(seg.CustodyState)
        beforeSHA=hex.EncodeToString(after[:])
        expectedUSN=seg.Batch.NextUSN
        latest=seg.CustodyState
    }
    if expectedUSN!=s.capture.NextUSN{
        return nil,"",fmt.Errorf("%w: v2 source ancestry ends at %s but capture cursor is %s",
            ErrGap,expectedUSN,s.capture.NextUSN)
    }
    return append(json.RawMessage(nil),latest...),anchor.NativeWitnessSHA256,nil
}
