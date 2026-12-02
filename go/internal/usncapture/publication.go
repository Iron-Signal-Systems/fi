// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "bufio"
    "bytes"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "reflect"
    "sort"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// ScopedPublicationProof is a capability produced only by full FI spool
// verification. Other packages cannot construct a nonzero valid proof string
// directly; CommitProcessed refuses the zero value. It is not a claim of
// downstream C220 acceptance, only local durable publication.
type ScopedPublicationProof struct {
	receipt           string
	captureScopeID     string
	journalID          string
	sourceBatchSHA256  string
	startUSN           string
	nextUSN            string
    volumeRawVerified bool
    releaseMembers []spool.ReleasedBatch
}

// Receipt is the immutable publication witness persisted in the source queue.
func (p ScopedPublicationProof) Receipt() string { return p.receipt }

// ReleaseMembers returns a copy of the exact independently verified batch references.
func (p ScopedPublicationProof) ReleaseMembers() []spool.ReleasedBatch {
    return append([]spool.ReleasedBatch(nil),p.releaseMembers...)
}

// VerifyScopedPublication independently inspects immutable FI spool
// publications and proves that exactly one original source-bound projection
// for EACH governed root was published and checked. No processed cursor may
// advance before this returns. It does not claim that C220 has accepted it.
func VerifyScopedPublication(expected []ScopedProjection, batches []spool.FinalizedBatch) (ScopedPublicationProof,error) {
    return verifySourcePublication(nil,expected,batches)
}
// VerifyVolumeSourcePublication proves exact, UNFILTERED original USN events
// and every governed projection before the processed cursor may advance.
// A scoped-only proof can never authorize production cursor advancement.
func VerifyVolumeSourcePublication(original Segment,expected []ScopedProjection,
 batches []spool.FinalizedBatch)(ScopedPublicationProof,error){
 return verifySourcePublication(&original,expected,batches)
}
func verifySourcePublication(original *Segment,expected []ScopedProjection,
 batches []spool.FinalizedBatch) (ScopedPublicationProof,error) {
    if (len(expected)==0 && original==nil) || len(batches)==0{
        return ScopedPublicationProof{},errors.New("scoped source publication requires governed projections and verified FI batches")
    }
    // A publication is exactly ONE captured volume/journal/USN interval
    // potentially fan-out to several governed roots. Mixing unrelated source
    // intervals would create a witness that could advance the wrong cursor.
    var anchor ScopedProjection
    if len(expected)!=0{anchor=expected[0]}else{
        header,err:=OriginalVolumeHeader(*original)
        if err!=nil{return ScopedPublicationProof{},err}
        anchor=ScopedProjection{CaptureScopeID:header.CaptureScopeID,
            JournalID:header.JournalID,SourceBatchSHA256:header.SourceBatchSHA256,
            StartUSN:header.StartUSN,NextUSN:header.NextUSN,
            VolumeIdentity:header.VolumeIdentity}
    }
    if original!=nil{
        header,err:=OriginalVolumeHeader(*original)
        if err!=nil{return ScopedPublicationProof{},err}
        if header.CaptureScopeID!=anchor.CaptureScopeID||
            header.JournalID!=anchor.JournalID||
            header.SourceBatchSHA256!=anchor.SourceBatchSHA256||
            header.StartUSN!=anchor.StartUSN||header.NextUSN!=anchor.NextUSN||
            header.VolumeIdentity!=anchor.VolumeIdentity{
            return ScopedPublicationProof{},errors.New("unfiltered USN interval differs from scoped publication identity")
        }
    }
    if anchor.CaptureScopeID=="" || anchor.JournalID=="" ||
        anchor.SourceBatchSHA256=="" || anchor.StartUSN=="" || anchor.NextUSN=="" {
        return ScopedPublicationProof{},errors.New("scoped publication missing original source identity")
    }
    want:=make(map[string]ScopedProjection,len(expected))
    for _,p:=range expected{
        if p.GovernedScopeID=="" || p.Version!=ScopedProjectionVersion{
            return ScopedPublicationProof{},errors.New("invalid expected USN source projection")
        }
        if p.CaptureScopeID!=anchor.CaptureScopeID ||
            p.JournalID!=anchor.JournalID ||
            p.SourceBatchSHA256!=anchor.SourceBatchSHA256 ||
            p.StartUSN!=anchor.StartUSN || p.NextUSN!=anchor.NextUSN ||
            p.VolumeIdentity!=anchor.VolumeIdentity {
            return ScopedPublicationProof{},errors.New("mixed original USN source intervals in one FI publication")
        }
        if _,ok:=want[p.GovernedScopeID];ok{return ScopedPublicationProof{},errors.New("duplicate expected governed source")}
        want[p.GovernedScopeID]=p
    }
    got:=make(map[string]bool,len(expected))
    var rawHeader VolumeSourceHeader
    rawHeaderSeen:=false
    var rawChanges []VolumeSourceChange
    var excludedReceipt *records.USNCustodyExclusionReceipt
    receipts:=make([]string,0,len(batches))
    releaseMembers:=make([]spool.ReleasedBatch,0,len(batches))
    for _,batch:=range batches{
        if batch.ManifestPath==""{
            return ScopedPublicationProof{},errors.New("missing finalized FI batch manifest path")
        }
        // Validate the exact manifest, then hash and count the same data
        // stream consumed by the semantic verifier. A separate full data
        // scan adds I/O but proves no additional property of these bytes.
        manifestFile,err:=os.Open(batch.ManifestPath)
        if err!=nil{return ScopedPublicationProof{},err}
        manifestHash:=sha256.New()
        manifest,decodeErr:=spool.DecodeManifest(io.TeeReader(manifestFile,manifestHash))
        closeErr:=manifestFile.Close()
        if err:=errors.Join(decodeErr,closeErr);err!=nil{return ScopedPublicationProof{},fmt.Errorf("verify FI manifest %s: %w",batch.ManifestPath,err)}
        dataPath:=filepath.Join(filepath.Dir(batch.ManifestPath),manifest.DataFile)
        if batch.Manifest!=manifest || batch.DataPath!=dataPath ||
            (batch.ManifestSHA256!=""&&batch.ManifestSHA256!=hex.EncodeToString(manifestHash.Sum(nil))){
            return ScopedPublicationProof{},errors.New("published FI batch metadata changed")
        }
        file,err:=os.Open(dataPath)
        if err!=nil{return ScopedPublicationProof{},err}
        hash:=sha256.New()
        reader:=bufio.NewReader(io.TeeReader(file,hash))
        count:=0
        var dataBytes int64
        for{
            line,readErr:=reader.ReadBytes('\n')
            if len(line)>0{
                if int64(len(line))>manifest.DataBytes-dataBytes||count>=manifest.RecordCount{
                    file.Close();return ScopedPublicationProof{},errors.New("FI spool source exceeds manifest bounds")
                }
                dataBytes+=int64(len(line))
                if line[len(line)-1]!='\n'{
                    file.Close()
                    return ScopedPublicationProof{},errors.New("spool source record missing final newline")
                }
                var record spool.Record
                decoder:=json.NewDecoder(bytes.NewReader(line[:len(line)-1]))
                decoder.DisallowUnknownFields()
                if err:=decoder.Decode(&record);err!=nil{file.Close();return ScopedPublicationProof{},err}
                var extra any
                if err:=decoder.Decode(&extra);err!=io.EOF{file.Close();return ScopedPublicationProof{},errors.New("trailing JSON in FI spool record")}
                count++
                if record.Version!=spool.RecordVersion {
                    file.Close();return ScopedPublicationProof{},errors.New("invalid USN spool version")
                }
                switch record.RecordKind{
                case "USNVolumeHeader":
                    if original==nil||record.ScopeID!=anchor.CaptureScopeID||rawHeaderSeen {
                        file.Close()
                        return ScopedPublicationProof{},errors.New("unexpected or duplicate original USN volume header")
                    }
                    decoder=json.NewDecoder(bytes.NewReader(record.Payload))
                    decoder.DisallowUnknownFields()
                    if err:=decoder.Decode(&rawHeader);err!=nil{file.Close();return ScopedPublicationProof{},err}
                    if err:=decoder.Decode(&extra);err!=io.EOF{file.Close();return ScopedPublicationProof{},errors.New("trailing original USN header JSON")}
                    rawHeaderSeen=true
                case "USNVolumeChange":
                    if original==nil||record.ScopeID!=anchor.CaptureScopeID{
                        file.Close();return ScopedPublicationProof{},errors.New("unproven raw volume USN event scope")
                    }
                    var event VolumeSourceChange
                    decoder=json.NewDecoder(bytes.NewReader(record.Payload))
                    decoder.DisallowUnknownFields()
                    if err:=decoder.Decode(&event);err!=nil{file.Close();return ScopedPublicationProof{},err}
                    if err:=decoder.Decode(&extra);err!=io.EOF{file.Close();return ScopedPublicationProof{},errors.New("trailing original USN event JSON")}
                    rawChanges=append(rawChanges,event)
                case "USNCustodyExclusion":
                    if original==nil||original.Exclusion==nil||
                        record.ScopeID!=anchor.CaptureScopeID||excludedReceipt!=nil {
                        file.Close()
                        return ScopedPublicationProof{},errors.New("FI unreviewed, duplicate or foreign USN custody exclusion")
                    }
                    var r records.USNCustodyExclusionReceipt
                    decoder=json.NewDecoder(bytes.NewReader(record.Payload))
                    decoder.DisallowUnknownFields()
                    if err:=decoder.Decode(&r);err!=nil{file.Close();return ScopedPublicationProof{},err}
                    if err:=decoder.Decode(&extra);err!=io.EOF{file.Close();return ScopedPublicationProof{},errors.New("trailing exclusion receipt JSON")}
                    if err:=records.ValidateUSNCustodyExclusionReceipt(r);err!=nil{file.Close();return ScopedPublicationProof{},err}
                    excludedReceipt=&r
                case "USNScopedCapture":
                var current ScopedProjection
                decoder=json.NewDecoder(bytes.NewReader(record.Payload))
                decoder.DisallowUnknownFields()
                if err:=decoder.Decode(&current);err!=nil{file.Close();return ScopedPublicationProof{},err}
                if err:=decoder.Decode(&extra);err!=io.EOF{file.Close();return ScopedPublicationProof{},errors.New("trailing scoped source JSON")}
                expectedProjection,ok:=want[record.ScopeID]
                if !ok||got[record.ScopeID]||current.GovernedScopeID!=record.ScopeID||
                    !reflect.DeepEqual(current,expectedProjection){
                    file.Close();return ScopedPublicationProof{},fmt.Errorf("unrecognized, duplicate or altered FI scoped source %q",record.ScopeID)
                }
                got[record.ScopeID]=true
                default:
                    file.Close()
                    return ScopedPublicationProof{},fmt.Errorf("unreviewed FI source record kind %q",record.RecordKind)
                }
            }
            if readErr==io.EOF{break}
            if readErr!=nil{file.Close();return ScopedPublicationProof{},readErr}
        }
        if err:=file.Close();err!=nil{return ScopedPublicationProof{},err}
        if err:=spool.VerifyManifestData(manifest,spool.DataInspection{
            DataBytes:dataBytes,DataSHA256:hex.EncodeToString(hash.Sum(nil)),RecordCount:count,
        });err!=nil{return ScopedPublicationProof{},fmt.Errorf("FI spool source changed during verification: %w",err)}
        receipts=append(receipts,manifest.BatchID+":"+manifest.DataSHA256)
        member,err:=spool.ReleasedBatchReference(batch.ManifestPath,hex.EncodeToString(manifestHash.Sum(nil)),manifest.DataSHA256,manifest.RecordCount)
        if err!=nil{return ScopedPublicationProof{},err}
        releaseMembers=append(releaseMembers,member)
    }
    if len(got)!=len(want){
        return ScopedPublicationProof{},fmt.Errorf("verified source publication covers %d of %d governed roots",len(got),len(want))
    }
    if original!=nil{
        if !rawHeaderSeen{return ScopedPublicationProof{},errors.New("verified spool omitted immutable unfiltered USN source header")}
        if (original.Exclusion==nil)!=(excludedReceipt==nil){
            return ScopedPublicationProof{},errors.New("FI source v2 signed exclusion receipt absent or unexpected")
        }
        if original.Exclusion!=nil&&
            !reflect.DeepEqual(*original.Exclusion,*excludedReceipt){
            return ScopedPublicationProof{},errors.New("FI published exclusion differs from immutable original source attestation")
        }
        if err:=ValidateRawSourceConservation(*original,rawHeader,rawChanges);err!=nil{
            return ScopedPublicationProof{},fmt.Errorf("raw volume USN publication incomplete: %w",err)
        }
    }
    sort.Strings(receipts)
    digest:=sha256.Sum256([]byte(strings.Join(receipts,"\n")))
    return ScopedPublicationProof{
        receipt:map[bool]string{true:"verified-fi-usn-volume-spool/1:",false:"verified-fi-usn-scoped-spool/1:"}[original!=nil]+hex.EncodeToString(digest[:]),
        captureScopeID:anchor.CaptureScopeID,journalID:anchor.JournalID,
        sourceBatchSHA256:anchor.SourceBatchSHA256,
        startUSN:anchor.StartUSN,nextUSN:anchor.NextUSN,
        volumeRawVerified:original!=nil,
        releaseMembers:releaseMembers,
    },nil
}
