// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "bytes"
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

const groupedProcessingReceiptVersion = "fi-usn-volume-group-processed/1"

type groupedProcessingReceipt struct {
    Version string `json:"version"`
    CaptureScopeID string `json:"capture_scope_id"`
    JournalID string `json:"journal_id"`
    StartUSN string `json:"start_usn"`
    NextUSN string `json:"next_usn"`
    Members []groupedPublicationMember `json:"members"`
    SpoolProof string `json:"spool_proof"`
}

func groupedProcessingReceiptPath(dir string, first Segment) string {
    return filepath.Join(dir,"receipt-group-"+first.Name)
}
func validGroupedVolumeProof(value string) bool {
    if !strings.HasPrefix(value,groupedVolumeProofPrefix) ||
        len(value)!=len(groupedVolumeProofPrefix)+64 { return false }
    decoded,err:=hex.DecodeString(strings.TrimPrefix(value,groupedVolumeProofPrefix))
    return err==nil && len(decoded)==32
}

// CommitProcessedGroup persists one exact source-bound group completion
// receipt and advances the processed cursor ONLY after PublishDeferredVerified
// has durably published all manifests. This function must be the publication
// callback invoked while the spool rollover lock is still held.
func (s *Store) CommitProcessedGroup(
    segments []Segment, proof GroupedPublicationProof,
    publication spool.PublishedGroupProof,
) error {
    if s==nil || len(segments)==0 || len(segments)>maxGroupedPublicationSegments ||
        !validGroupedVolumeProof(proof.receipt) ||
        proof.manifestDigest=="" ||
        publication.Digest()!=proof.manifestDigest {
        return errors.New("FI USN processed group requires bounded original source and independent private verification")
    }
    s.mu.Lock()
    defer s.mu.Unlock()

    first:=segments[0]
    if s.processed.NextUSN!=first.Batch.StartUSN ||
        proof.captureScopeID!=first.Batch.ScopeID ||
        proof.journalID!=first.Batch.JournalID ||
        proof.startUSN!=first.Batch.StartUSN ||
        proof.nextUSN!=segments[len(segments)-1].Batch.NextUSN ||
        len(proof.members)!=len(segments) {
        return fmt.Errorf("%w: group proof does not bind current source cursor",ErrConflict)
    }
    if exists,err:=s.readGroupedPublicationIntentLocked(first);err!=nil {
        return err
    }else if !exists {
        return fmt.Errorf("%w: missing prior durable grouped publication intent",ErrConflict)
    }

    raw,err:=os.ReadFile(groupedPublicationIntentPath(s.dir,first))
    if err!=nil{return err}
    var intent groupedPublicationIntent
    if err:=json.Unmarshal(raw,&intent);err!=nil{return err}
    if len(intent.Members)!=len(segments) ||
        intent.StartUSN!=proof.startUSN ||
        intent.NextUSN!=proof.nextUSN ||
        intent.CaptureScopeID!=proof.captureScopeID ||
        intent.JournalID!=proof.journalID{
        return fmt.Errorf("%w: grouped original intent differs from private verification",ErrCorrupt)
    }
    cursor:=first.Batch.StartUSN
    for i,seg:=range segments{
        if seg.Batch.StartUSN!=cursor || seg.Name!=segmentNameMust(cursor) ||
            !reflect.DeepEqual(proof.members[i],intent.Members[i]){
            return fmt.Errorf("%w: group source ordinal %d differs from signed intent",ErrConflict,i)
        }
        current,err:=s.loadSegmentLocked(seg.Name)
        if err!=nil{return err}
        if !reflect.DeepEqual(current,seg) ||
            current.SHA256!=intent.Members[i].SourceSHA256 ||
            current.Batch.NextUSN!=intent.Members[i].NextUSN {
            return fmt.Errorf("%w: original interval %d changed before grouped cursor commit",ErrCorrupt,i)
        }
        cursor=seg.Batch.NextUSN
    }
    if cursor!=intent.NextUSN {
        return fmt.Errorf("%w: grouped source end mismatch",ErrConflict)
    }
    receipt:=groupedProcessingReceipt{
        Version:groupedProcessingReceiptVersion,
        CaptureScopeID:proof.captureScopeID,JournalID:proof.journalID,
        StartUSN:proof.startUSN,NextUSN:proof.nextUSN,
        Members:append([]groupedPublicationMember(nil),proof.members...),
        SpoolProof:proof.receipt,
    }
    // Single durable group receipt precedes processed.json. If a crash
    // interrupts between them, Open proves the exact original interval
    // roster and completes the cursor change WITHOUT re-publishing.
    if err:=atomicWrite(groupedProcessingReceiptPath(s.dir,first),mustJSON(receipt));err!=nil{
        return err
    }
    next:=s.processed
    next.NextUSN=cursor
    if err:=atomicWrite(filepath.Join(s.dir,processedName),mustJSON(next));err!=nil{
        return err
    }
    s.processed=next
    return nil
}

// verifyOneGroupedReceiptLocked proves the complete immutable group identity
// without altering source state. Recovery and retention audits use this
// common validation, not weaker receipt-string checks.
func (s *Store) verifyOneGroupedReceiptLocked(name string) (groupedProcessingReceipt,bool,error){
    var empty groupedProcessingReceipt
    first,err:=s.loadSegmentLocked(name)
    if err!=nil{return empty,false,err}
    path:=groupedProcessingReceiptPath(s.dir,first)
    info,err:=os.Lstat(path)
    if errors.Is(err,os.ErrNotExist){return empty,false,nil}
    if err!=nil{return empty,false,err}
    if !info.Mode().IsRegular() || info.Size()<=0 || info.Size()>maxGroupedPublicationIntentBytes{
        return empty,false,fmt.Errorf("%w: invalid grouped completion receipt",ErrCorrupt)
    }
    raw,err:=os.ReadFile(path)
    if err!=nil{return empty,false,err}
    var receipt groupedProcessingReceipt
    decoder:=json.NewDecoder(bytes.NewReader(raw))
    decoder.DisallowUnknownFields()
    if err:=decoder.Decode(&receipt);err!=nil{
        return empty,false,fmt.Errorf("%w: grouped receipt decode: %v",ErrCorrupt,err)
    }
    var extra any
    if err:=decoder.Decode(&extra);err!=io.EOF{
        return empty,false,fmt.Errorf("%w: grouped receipt trailing content",ErrCorrupt)
    }
    if receipt.Version!=groupedProcessingReceiptVersion ||
        !validGroupedVolumeProof(receipt.SpoolProof) ||
        receipt.CaptureScopeID!=first.Batch.ScopeID ||
        receipt.JournalID!=first.Batch.JournalID ||
        receipt.StartUSN!=first.Batch.StartUSN ||
        len(receipt.Members)==0 || len(receipt.Members)>maxGroupedPublicationSegments{
        return empty,false,fmt.Errorf("%w: grouped receipt lacks original source identity",ErrCorrupt)
    }
    hasIntent,err:=s.readGroupedPublicationIntentLocked(first)
    if err!=nil{return empty,false,err}
    if !hasIntent {
        return empty,false,fmt.Errorf("%w: grouped receipt has no prior intent",ErrCorrupt)
    }
    intentRaw,err:=os.ReadFile(groupedPublicationIntentPath(s.dir,first))
    if err!=nil{return empty,false,err}
    var intent groupedPublicationIntent
    if err:=json.Unmarshal(intentRaw,&intent);err!=nil{return empty,false,err}
    if !reflect.DeepEqual(intent.Members,receipt.Members) ||
        intent.CaptureScopeID!=receipt.CaptureScopeID ||
        intent.JournalID!=receipt.JournalID ||
        intent.StartUSN!=receipt.StartUSN ||
        intent.NextUSN!=receipt.NextUSN{
        return empty,false,fmt.Errorf("%w: grouped completion differs from immutable intent",ErrCorrupt)
    }
    cursor:=receipt.StartUSN
    for i,member:=range receipt.Members{
        if member.Name!=segmentNameMust(cursor)||member.StartUSN!=cursor{
            return empty,false,fmt.Errorf("%w: grouped source gap at %d",ErrCorrupt,i)
        }
        current,err:=s.loadSegmentLocked(member.Name)
        if err!=nil{return empty,false,err}
        if current.SHA256!=member.SourceSHA256 ||
            current.Batch.NextUSN!=member.NextUSN ||
            current.Batch.ScopeID!=receipt.CaptureScopeID ||
            current.Batch.JournalID!=receipt.JournalID{
            return empty,false,fmt.Errorf("%w: grouped completed source %d no longer matches original",ErrCorrupt,i)
        }
        cursor=member.NextUSN
    }
    if cursor!=receipt.NextUSN{return empty,false,fmt.Errorf("%w: grouped receipt end changed",ErrCorrupt)}
    return receipt,true,nil
}

// A durable group completion can be recovered after a crash between the
// receipt fsync and the processed cursor fsync; sender-owned spool files
// are deliberately NOT required for this recovery.
func (s *Store) recoverOneGroupedReceiptLocked(name string) (bool,error){
    receipt,found,err:=s.verifyOneGroupedReceiptLocked(name)
    if err!=nil||!found{return false,err}
    if receipt.StartUSN!=s.processed.NextUSN{
        return false,fmt.Errorf("%w: grouped recovery cursor mismatch",ErrConflict)
    }
    next:=s.processed
    next.NextUSN=receipt.NextUSN
    if err:=atomicWrite(filepath.Join(s.dir,processedName),mustJSON(next));err!=nil{return false,err}
    s.processed=next
    return true,nil
}
