// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
    "bytes"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

const firstReleaseNativeSeedFile = "native-source-seed-v1.json"

// This is an intentionally read-only, independent FISender verification of
// the FICollector's original gMSA native source witness. It never reopens,
// repairs, advances or reanchors a capture cursor. FISender has no permission
// to infer FILE_ID ancestry from the current NTFS tree.
type firstReleaseSenderNativeSeed struct {
    Version string `json:"version"`
    CaptureScopeID string `json:"capture_scope_id"`
    JournalID string `json:"journal_id"`
    NextUSN string `json:"next_usn"`
    VolumeIdentity records.VolumeIdentity `json:"volume_identity"`
    NativeDirectorySnapshot json.RawMessage `json:"native_directory_snapshot"`
    ProtectedDACLHashes []string `json:"protected_dacl_hashes"`
    WitnessSHA256 string `json:"witness_sha256"`
}

// VerifyFirstReleaseNativeSenderReady demands exactly one protected writer
// source among the original, fully verified NTFS volumes. Every other
// physical NTFS source must have NO native FI custody exclusion seed.
// Native FILE_ID/DACL/journal continuity is checked LIVE by FICollector;
// the sender only trusts exact sealed original on-disk evidence and the
// later independently verified signed FI spool publication.
func VerifyFirstReleaseNativeSenderReady(queueRoot,custodyVolumeGUID string)error{
    if !filepath.IsAbs(queueRoot)||custodyVolumeGUID==""{
        return errors.New("FI sender v1 requires explicit original capture root and native custody volume GUID")
    }
    return verifyNativeSenderProof(queueRoot,custodyVolumeGUID,"fi-native-source-seed/1","",readNativeProofFile)
}

func verifyNativeSenderProof(queueRoot,custodyVolumeGUID,version,anchorHash string,read nativeProofReader)error{
    volumes,err:=verifiedBootstrapIdentities(queueRoot,read)
    if err!=nil{return err}
    matched:=0
    for _,volume:=range volumes{
        scope,err:=VolumeCaptureScopeID(volume)
        if err!=nil{return err}
        dir:=filepath.Join(queueRoot,scope)
        marker:=filepath.Join(dir,firstReleaseNativeSeedFile)
        if !strings.EqualFold(volume.VolumeGUID,custodyVolumeGUID){
            if _,err:=read(marker,4<<20);err==nil{
                return fmt.Errorf("%w: ordinary unfiltered NTFS volume has an FI exclusion seed",ErrConflict)
            }else if !errors.Is(err,os.ErrNotExist){return err}
            if _,err:=read(filepath.Join(dir,custodyAnchorFile),8<<20);err==nil{
                return fmt.Errorf("%w: ordinary NTFS source has protected custody anchor",ErrConflict)
            }else if !errors.Is(err,os.ErrNotExist){return err}
            continue
        }
        matched++
        raw,err:=read(marker,4<<20)
        if err!=nil{return fmt.Errorf("FI sender native original custody marker missing: %w",err)}
        decoder:=json.NewDecoder(bytes.NewReader(raw))
        decoder.DisallowUnknownFields()
        var seed firstReleaseSenderNativeSeed
        if err:=decoder.Decode(&seed);err!=nil{return err}
        var tail any
        if err:=decoder.Decode(&tail);err!=io.EOF{
            return errors.New("FI sender native original seed contains trailing JSON")
        }
        count:=5
        if version==IndependentNativeSeedVersion{count=29}
        if version==FourProducerNativeSeedVersion{count=38}
        if seed.Version!=version||
            seed.CaptureScopeID!=scope||
            seed.VolumeIdentity!=volume||
            !canonicalDecimal(seed.JournalID)||
            !canonicalDecimal(seed.NextUSN)||
            !validCaptureSHA256(seed.WitnessSHA256)||
            len(seed.ProtectedDACLHashes)!=count{
            return fmt.Errorf("%w: FI native original seed has mismatched source/custody identity",ErrConflict)
        }
        for _,digest:=range seed.ProtectedDACLHashes{
            if !validCaptureSHA256(digest){
                return errors.New("FI native protected ACL witness missing or malformed")
            }
        }
        if anchorHash!=""&&seed.ProtectedDACLHashes[0]!=anchorHash{
            return fmt.Errorf("%w: sender native installed anchor differs from original source proof",ErrConflict)
        }
        var native struct{
            Volume records.VolumeIdentity
            Root records.NTFSObjectIdentity
        }
        if !json.Valid(seed.NativeDirectorySnapshot)||
            json.Unmarshal(seed.NativeDirectorySnapshot,&native)!=nil||
            native.Volume!=volume||
            records.ValidateNTFSObjectIdentity(native.Root)!=nil{
            return errors.New("FI native seed contains no proven original custody root")
        }
        savedWitness:=seed.WitnessSHA256
        seed.WitnessSHA256=""
        encoded,err:=json.Marshal(seed)
        if err!=nil{return err}
        hash:=sha256.Sum256(encoded)
        if hex.EncodeToString(hash[:])!=savedWitness{
            return fmt.Errorf("%w: FI signed native seed original envelope changed",ErrCorrupt)
        }
        anchorBytes,err:=read(filepath.Join(dir,custodyAnchorFile),8<<20)
        if err!=nil{return err}
        anchor,err:=decodeCustodyAnchor(anchorBytes)
        if err!=nil{return err}
        if anchor.Source.ScopeID!=scope||
            anchor.Source.JournalID!=seed.JournalID||
            anchor.Source.VolumeIdentity!=volume||
            anchor.Source.NextUSN!=seed.NextUSN||
            anchor.NativeWitnessSHA256!=savedWitness||
            !bytes.Equal(anchor.InitialState,seed.NativeDirectorySnapshot){
            return fmt.Errorf("%w: FI sender native root does not match original capture journal or sealed classifier",ErrConflict)
        }
    }
    if matched!=1{
        return fmt.Errorf("%w: FI protected custody writer matches %d original physical NTFS volumes; exactly one required",ErrConflict,matched)
    }
    return nil
}
