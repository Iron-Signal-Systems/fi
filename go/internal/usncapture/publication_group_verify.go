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
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const groupedVolumeProofPrefix = "verified-fi-usn-volume-group-spool/1:"

// GroupedPublicationProof is an unforgeable in-process custody capability:
// only the independent private-spool verifier can construct this value for
// the EXACT ordered native intervals and original manifest identities.
// The durable group receipt is written after complete sender publication.
type GroupedPublicationProof struct {
    receipt string
    manifestDigest string
    members []groupedPublicationMember
    captureScopeID string
    journalID string
    startUSN string
    nextUSN string
}
func (p GroupedPublicationProof) Receipt() string { return p.receipt }

type expectedGroupedRecord struct {
    kind string
    scope string
    payload []byte
}

// VerifyGroupedVolumeSourcePublication proves exact ordered source
// conservation over multiple captured USN intervals, including all native
// headers, attested exclusions, individual USN_RECORD_V2 facts and all
// governed-root projections. It only reads the PRIVATE FI writer output,
// before publication. It never trusts an existing sender or SoR status.
func VerifyGroupedVolumeSourcePublication(
    originals []Segment,
    projections [][]ScopedProjection,
    private []spool.FinalizedBatch,
) (GroupedPublicationProof, error) {
    var empty GroupedPublicationProof
    if len(originals) == 0 || len(originals) != len(projections) ||
        len(private) == 0 || len(originals) > maxGroupedPublicationSegments {
        return empty, errors.New("FI USN grouped private verifier requires bounded original source, projections and manifests")
    }
    selected, err := PlanPublicationGroup(originals, PublicationGroupLimits{
        MaxSegments: len(originals), MaxRecords: int(^uint(0)>>1),
    })
    if err != nil || len(selected) != len(originals) {
        return empty, errors.New("FI USN grouped private verifier source intervals are not contiguous")
    }
    expected := make([]expectedGroupedRecord, 0)
    members := make([]groupedPublicationMember, 0, len(originals))
    appendExpected := func(kind,scope string,payload any) error {
        raw,err:=json.Marshal(payload)
        if err!=nil{return err}
        expected=append(expected,expectedGroupedRecord{kind:kind,scope:scope,payload:raw})
        return nil
    }
    for index,seg:=range originals {
        header,err:=OriginalVolumeHeader(seg)
        if err!=nil{return empty,fmt.Errorf("group original interval %d: %w",index,err)}
        if err:=appendExpected("USNVolumeHeader",seg.Batch.ScopeID,header);err!=nil{return empty,err}
        if seg.Exclusion!=nil{
            if err:=appendExpected("USNCustodyExclusion",seg.Batch.ScopeID,*seg.Exclusion);err!=nil{return empty,err}
        }
        exactChanges:=make([]VolumeSourceChange,0,len(seg.Batch.Records))
        for ord,change:=range seg.Batch.Records{
            event:=OriginalVolumeChangeAt(header,ord,change)
            exactChanges=append(exactChanges,event)
            if err:=appendExpected("USNVolumeChange",seg.Batch.ScopeID,event);err!=nil{return empty,err}
        }
        // Keep original raw-source conservation contract intact across
        // interval coalescing: each interval independently proves every
        // original ordinal and source-bound USN fact.
        if err:=ValidateRawSourceConservation(seg,header,exactChanges);err!=nil{
            return empty,fmt.Errorf("group original interval %d raw source: %w",index,err)
        }
        seen:=make(map[string]bool,len(projections[index]))
        for _,p:=range projections[index]{
            if p.GovernedScopeID=="" || seen[p.GovernedScopeID] ||
                p.Version!=ScopedProjectionVersion ||
                p.CaptureScopeID!=header.CaptureScopeID ||
                p.JournalID!=header.JournalID ||
                p.SourceBatchSHA256!=header.SourceBatchSHA256 ||
                p.StartUSN!=header.StartUSN ||
                p.NextUSN!=header.NextUSN ||
                !reflect.DeepEqual(p.VolumeIdentity,header.VolumeIdentity){
                return empty,fmt.Errorf("group interval %d invalid governed-root projection %q",index,p.GovernedScopeID)
            }
            seen[p.GovernedScopeID]=true
            if err:=appendExpected("USNScopedCapture",p.GovernedScopeID,p);err!=nil{return empty,err}
        }
        members=append(members,groupedPublicationMember{
            Name:seg.Name,SourceSHA256:seg.SHA256,
            StartUSN:seg.Batch.StartUSN,NextUSN:seg.Batch.NextUSN,
        })
    }

    seenRecords:=0
    manifestIdentity:=make([]string,0,len(private))
    for batchIndex,batch:=range private{
        // Decode the original privately finalized manifest. The independent
        // source verifier hashes the data WHILE checking its exact records,
        // avoiding a second full-file scan of the private 32 MiB payload.
        rawManifest,err:=os.ReadFile(batch.ManifestPath)
        if err!=nil{return empty,err}
        var manifest spool.Manifest
        manifestDecoder:=json.NewDecoder(bytes.NewReader(rawManifest))
        manifestDecoder.DisallowUnknownFields()
        if err:=manifestDecoder.Decode(&manifest);err!=nil{return empty,err}
        var manifestExtra any
        if err:=manifestDecoder.Decode(&manifestExtra);err!=io.EOF{
            return empty,errors.New("group private manifest contains trailing JSON")
        }
        if !reflect.DeepEqual(manifest,batch.Manifest) ||
            manifest.DataFile!=filepath.Base(batch.DataPath) ||
            filepath.Join(filepath.Dir(batch.ManifestPath),manifest.DataFile)!=batch.DataPath {
            return empty,fmt.Errorf("group private manifest %d differs from original writer",batchIndex)
        }
        f,err:=os.Open(batch.DataPath)
        if err!=nil{return empty,err}
        dataHasher:=sha256.New()
        reader:=bufio.NewReaderSize(io.TeeReader(f,dataHasher),128<<10)
        batchRecords:=0
        var dataBytes int64
        for{
            line,readErr:=reader.ReadBytes('\n')
            if len(line)>0{
                dataBytes+=int64(len(line))
                if line[len(line)-1]!='\n'{
                    _=f.Close()
                    return empty,errors.New("group private transport record missing newline")
                }
                var record spool.Record
                decoder:=json.NewDecoder(bytes.NewReader(line[:len(line)-1]))
                decoder.DisallowUnknownFields()
                if err:=decoder.Decode(&record);err!=nil{_ =f.Close();return empty,err}
                var extra any
                if err:=decoder.Decode(&extra);err!=io.EOF{
                    _=f.Close()
                    return empty,errors.New("group transport record has trailing JSON")
                }
                if seenRecords>=len(expected){
                    _=f.Close()
                    return empty,errors.New("group transport contains unclaimed source records")
                }
                want:=expected[seenRecords]
                if record.Version!=spool.RecordVersion ||
                    record.RecordKind!=want.kind ||
                    record.ScopeID!=want.scope ||
                    !bytes.Equal(record.Payload,want.payload) {
                    _=f.Close()
                    return empty,fmt.Errorf("FI group transport/source mismatch at ordinal %d kind=%s",seenRecords+1,record.RecordKind)
                }
                seenRecords++
                batchRecords++
            }
            if readErr==io.EOF {break}
            if readErr!=nil{_ =f.Close();return empty,readErr}
        }
        if err:=f.Close();err!=nil{return empty,err}
        if batchRecords!=batch.Manifest.RecordCount ||
            dataBytes!=batch.Manifest.DataBytes ||
            hex.EncodeToString(dataHasher.Sum(nil))!=batch.Manifest.DataSHA256{
            return empty,errors.New("group private transport SHA256/count/bytes disagree with signed manifest")
        }
        manifestIdentity=append(manifestIdentity,batch.Manifest.BatchID+":"+batch.Manifest.DataSHA256)
    }
    if seenRecords!=len(expected){
        return empty,fmt.Errorf("group verified %d of %d original USN records",seenRecords,len(expected))
    }

    // Order is significant: exact original interval roster and the original
    // private manifest sequence define this receipt independently of sender.
    var source strings.Builder
    for _,m:=range members{
        fmt.Fprintf(&source,"%s:%s:%s:%s\n",m.Name,m.SourceSHA256,m.StartUSN,m.NextUSN)
    }
    for _,m:=range manifestIdentity{source.WriteString(m);source.WriteByte('\n')}
    digest:=sha256.Sum256([]byte(source.String()))
    manifestDigest:=spool.ManifestRosterDigest(private)
    if manifestDigest==""{return empty,errors.New("group original manifest roster missing")}
    return GroupedPublicationProof{
        receipt: groupedVolumeProofPrefix+hex.EncodeToString(digest[:]),
        manifestDigest:manifestDigest,
        members:members,captureScopeID:originals[0].Batch.ScopeID,
        journalID:originals[0].Batch.JournalID,
        startUSN:originals[0].Batch.StartUSN,
        nextUSN:originals[len(originals)-1].Batch.NextUSN,
    },nil
}
