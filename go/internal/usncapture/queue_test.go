// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
    "strings"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func testScopedSpoolProof(seg Segment) ScopedPublicationProof {
	return ScopedPublicationProof{
		receipt: volumeProofPrefix + strings.Repeat("a",64),
        volumeRawVerified:true,
		captureScopeID: seg.Batch.ScopeID,
		journalID: seg.Batch.JournalID,
		sourceBatchSHA256: seg.SHA256,
		startUSN: seg.Batch.StartUSN,
		nextUSN: seg.Batch.NextUSN,
	}
}

func exampleAnchor() Cursor {
	return Cursor{Version: SchemaVersion, ScopeID: "root-test", JournalID: "19", VolumeIdentity: records.VolumeIdentity{MethodVersion: "ntfs-volume/1", VolumeGUID: `\\?\Volume{11111111-2222-3333-4444-555555555555}\`, VolumeSerial: "9"}, NextUSN: "100"}
}
func exampleBatch(c Cursor, start, end uint64) records.USNReadBatch {
	return records.USNReadBatch{ObservedAt: time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z"), CollectionMethod: "WindowsNTFSUSNJournalV0", ScopeID: c.ScopeID, JournalID: c.JournalID, VolumeIdentity: c.VolumeIdentity, StartUSN: strconv.FormatUint(start, 10), NextUSN: strconv.FormatUint(end, 10)}
}
func exampleStore(t *testing.T, capacity uint64) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "capture")
	if err := Initialize(dir, exampleAnchor()); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, capacity)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestSeparateCaptureAndProcessingCheckpoints(t *testing.T) {
	s, dir := exampleStore(t, DefaultMaxPendingBytes)
	original := exampleBatch(exampleAnchor(), 100, 200)
	if err := s.Append(original); err != nil {
		t.Fatal(err)
	}
	if s.CaptureCursor().NextUSN != "200" || s.ProcessingCursor().NextUSN != "100" {
		t.Fatal("capture must advance alone")
	}
	recovered, err := Open(dir, DefaultMaxPendingBytes)
	if err != nil {
		t.Fatal(err)
	}
	item, ok, err := recovered.Next()
	if err != nil || !ok || item.Batch.NextUSN != "200" {
		t.Fatalf("recovery: %+v %t %v", item, ok, err)
	}
	if err := recovered.CommitProcessed(item, ScopedPublicationProof{}); err == nil {
		t.Fatal("accepted missing spool proof")
	}
	if recovered.ProcessingCursor().NextUSN != "100" {
		t.Fatal("processed before durable FI publication")
	}
	if err := recovered.BeginScopedPublication(item); err != nil { t.Fatal(err) }
	if err := recovered.CommitProcessed(item, testScopedSpoolProof(item)); err != nil {
		t.Fatal(err)
	}
	if recovered.ProcessingCursor().NextUSN != "200" {
		t.Fatal("processing checkpoint did not advance")
	}
	next, ok, err := recovered.Next()
	if err != nil || ok {
		t.Fatalf("unexpected pending after processing: %+v %v %v", next, ok, err)
	}
	if _, err := os.Stat(filepath.Join(dir, item.Name)); err != nil {
		t.Fatal("source history should remain retained", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "receipt-"+item.Name)); err != nil {
		t.Fatal("processing receipt should remain durable", err)
	}
}

func TestCrashAfterBatchPublishBeforeCaptureCursor(t *testing.T) {
	s, dir := exampleStore(t, DefaultMaxPendingBytes)
	b := exampleBatch(exampleAnchor(), 100, 150)
	raw, _ := json.Marshal(b)
	digest := sha256Sum(raw)
	data, _ := json.Marshal(Envelope{Version: SchemaVersion, Batch: b, Work: DistinctWork(b), SHA256: digest})
	if err := atomicWrite(filepath.Join(dir, segmentName(100)), data); err != nil {
		t.Fatal(err)
	}
	next, err := Open(dir, DefaultMaxPendingBytes)
	if err != nil {
		t.Fatal(err)
	}
	if next.CaptureCursor().NextUSN != "150" {
		t.Fatal("uncommitted but durable batch not recovered")
	}
	if next.ProcessingCursor().NextUSN != "100" {
		t.Fatal("advanced processed on recovery")
	}
	if err := s.Append(b); err == nil {
		t.Fatal("stale owner was allowed to overwrite recovered batch")
	}
}
func TestRejectInterruptedOrGappedQueue(t *testing.T) {
	_, dir := exampleStore(t, DefaultMaxPendingBytes)
	cursor := exampleAnchor()
	cursor.NextUSN = "300"
	if err := atomicWrite(filepath.Join(dir, captureName), mustJSON(cursor)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, DefaultMaxPendingBytes); !errors.Is(err, ErrGap) {
		t.Fatalf("expected missing segment gap, got %v", err)
	}
}
func TestCapacityFailClosedWithoutCursorAdvance(t *testing.T) {
	s, _ := exampleStore(t, 1)
	err := s.Append(exampleBatch(exampleAnchor(), 100, 101))
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("capacity outcome: %v", err)
	}
	if s.CaptureCursor().NextUSN != "100" {
		t.Fatal("advanced capture despite full cache")
	}
}
func TestRejectWrongJournalAndDiscontinuity(t *testing.T) {
	s, _ := exampleStore(t, DefaultMaxPendingBytes)
	b := exampleBatch(exampleAnchor(), 100, 150)
	b.JournalID = "20"
	if !errors.Is(s.Append(b), ErrConflict) {
		t.Fatal("accepted new journal identity")
	}
	b = exampleBatch(exampleAnchor(), 110, 150)
	if !errors.Is(s.Append(b), ErrConflict) {
		t.Fatal("skipped source USN span")
	}
}
func TestTamperingFailsClosed(t *testing.T) {
	s, dir := exampleStore(t, DefaultMaxPendingBytes)
	if err := s.Append(exampleBatch(exampleAnchor(), 100, 150)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, segmentName(100))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entry Envelope
	if err := json.Unmarshal(b, &entry); err != nil {
		t.Fatal(err)
	}
	entry.Batch.NextUSN = "151"
	raw, _ := json.Marshal(entry)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, DefaultMaxPendingBytes); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected corruption, got %v", err)
	}
}
func TestMultiBatchReplayAndConsumerOrdering(t *testing.T) {
	s, dir := exampleStore(t, DefaultMaxPendingBytes)
	for i := uint64(100); i < 400; i += 100 {
		if err := s.Append(exampleBatch(exampleAnchor(), i, i+100)); err != nil {
			t.Fatal(err)
		}
	}
	recovered, err := Open(dir, DefaultMaxPendingBytes)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(100); i < 400; i += 100 {
		seg, ok, err := recovered.Next()
		if err != nil || !ok {
			t.Fatalf("no batch %d: %v", i, err)
		}
		if seg.Batch.StartUSN != strconv.FormatUint(i, 10) {
			t.Fatalf("wrong order %s", seg.Batch.StartUSN)
		}
		if err := recovered.BeginScopedPublication(seg); err != nil { t.Fatal(err) }
		if err := recovered.CommitProcessed(seg, testScopedSpoolProof(seg)); err != nil {
			t.Fatal(err)
		}
	}
	if recovered.CaptureCursor().NextUSN != "400" || recovered.ProcessingCursor().NextUSN != "400" {
		t.Fatal("unexpected independent cursors")
	}
}
func TestInvalidAnchorAndSourceContent(t *testing.T) {
	s, _ := exampleStore(t, DefaultMaxPendingBytes)
	bad := exampleBatch(exampleAnchor(), 100, 150)
	bad.Records = []records.USNChangeObservation{{}}
	if err := s.Append(bad); err == nil {
		t.Fatal("accepted malformed journal facts")
	}
}
func sha256Sum(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func TestDistinctWorkRetainsEveryChangeAndAllParents(t *testing.T) {
	a := records.NTFSObjectIdentity{MethodVersion: "ref", FileReferenceNumber: "11", SequenceNumber: "1"}
	b := records.NTFSObjectIdentity{MethodVersion: "ref", FileReferenceNumber: "22", SequenceNumber: "1"}
	p1 := records.NTFSObjectIdentity{MethodVersion: "ref", FileReferenceNumber: "2", SequenceNumber: "1"}
	p2 := records.NTFSObjectIdentity{MethodVersion: "ref", FileReferenceNumber: "3", SequenceNumber: "1"}
	batch := exampleBatch(exampleAnchor(), 100, 200)
	batch.Records = []records.USNChangeObservation{{FileIdentity: a, ParentIdentity: p1, USN: "111"}, {FileIdentity: b, ParentIdentity: p1, USN: "112"}, {FileIdentity: a, ParentIdentity: p2, USN: "113"}, {FileIdentity: a, ParentIdentity: p2, USN: "114"}}
	objects := DistinctWork(batch)
	if len(objects) != 2 || len(objects[0].TriggerUSNs) != 3 || len(objects[0].ParentIdentities) != 2 || objects[0].Scope != ScopeUnknown {
		t.Fatalf("lost change or parent identity: %+v", objects)
	}
	if len(batch.Records) != 4 {
		t.Fatal("distinct work modified original source history")
	}
}

func TestReclaimOnlyAfterAcknowledgement(t *testing.T) {
	s, dir := exampleStore(t, DefaultMaxPendingBytes)
	if err := s.Append(exampleBatch(exampleAnchor(), 100, 200)); err != nil {
		t.Fatal(err)
	}
	count, _, err := s.ReclaimAcknowledged()
	if err != nil || count != 0 {
		t.Fatal("reclaimed an unpublished source batch", count, err)
	}
	seg, ok, err := s.Next()
	if err != nil || !ok {
		t.Fatal(err)
	}
	if err := s.BeginScopedPublication(seg); err != nil { t.Fatal(err) }
	if err := s.CommitProcessed(seg, testScopedSpoolProof(seg)); err != nil {
		t.Fatal(err)
	}
    count,bytes,err:=s.ReclaimAcknowledged()
    if count!=0||bytes!=0||!errors.Is(err,ErrRetentionNotAuthorized){
        t.Fatalf("local spool proof permitted unacknowledged original source retirement: %d %d %v",count,bytes,err)
    }
    if _,err:=os.Stat(filepath.Join(dir,seg.Name));err!=nil{
        t.Fatal("original source removed without receiver/observation proof",err)
    }
    if _,err:=Open(dir,DefaultMaxPendingBytes);err!=nil{
        t.Fatalf("restart must preserve original unreclaimed source: %v",err)
    }
}

func TestCrashAfterVerifiedReceiptBeforeProcessedCursorRecoversWithoutReplay(t *testing.T){
    s,dir:=exampleStore(t,DefaultMaxPendingBytes)
    if err:=s.Append(exampleBatch(exampleAnchor(),100,200));err!=nil{t.Fatal(err)}
    seg,ok,err:=s.Next()
    if err!=nil||!ok{t.Fatalf("source segment missing: %v",err)}
    if err:=s.BeginScopedPublication(seg);err!=nil{t.Fatal(err)}
    if err:=s.CommitProcessed(seg,testScopedSpoolProof(seg));err!=nil{t.Fatal(err)}
    // Simulate crash at the instant after durable receipt and before the
    // independently synced processed.json update reached disk.
    if err:=atomicWrite(filepath.Join(dir,processedName),mustJSON(exampleAnchor()));err!=nil{
        t.Fatal(err)
    }
    recovered,err:=Open(dir,DefaultMaxPendingBytes)
    if err!=nil{t.Fatalf("verified processing receipt was not recovered: %v",err)}
    if recovered.ProcessingCursor().NextUSN!="200" {
        t.Fatalf("recovered processed cursor did not reflect durable receipt: %s",recovered.ProcessingCursor().NextUSN)
    }
    if _,pending,err:=recovered.Next();err!=nil||pending{
        t.Fatalf("already published original USN interval was replayed: pending=%t err=%v",pending,err)
    }
}
func TestForgedProcessingReceiptFailsClosedOnRestart(t *testing.T){
    s,dir:=exampleStore(t,DefaultMaxPendingBytes)
    if err:=s.Append(exampleBatch(exampleAnchor(),100,200));err!=nil{t.Fatal(err)}
    seg,ok,err:=s.Next()
    if err!=nil||!ok{t.Fatal("no segment",err)}
    if err:=s.BeginScopedPublication(seg);err!=nil{t.Fatal(err)}
    if err:=s.CommitProcessed(seg,testScopedSpoolProof(seg));err!=nil{t.Fatal(err)}
    receiptPath:=filepath.Join(dir,"receipt-"+seg.Name)
    raw,err:=os.ReadFile(receiptPath);if err!=nil{t.Fatal(err)}
    var receipt map[string]any
    if err:=json.Unmarshal(raw,&receipt);err!=nil{t.Fatal(err)}
    receipt["spool_proof"]="a string that has not been verified"
    if err:=atomicWrite(receiptPath,mustJSON(receipt));err!=nil{t.Fatal(err)}
    if err:=atomicWrite(filepath.Join(dir,processedName),mustJSON(exampleAnchor()));err!=nil{t.Fatal(err)}
    if _,err:=Open(dir,DefaultMaxPendingBytes);!errors.Is(err,ErrCorrupt){
        t.Fatalf("forged publication receipt advanced source: %v",err)
    }
}

func TestSourceFreeSpacePolicyFailsClosedBeforeDurableCapture(t *testing.T){
    s,_:=exampleStore(t,DefaultMaxPendingBytes)
    if err:=s.SetFreeSpacePolicy(1024,func(string)(uint64,error){return 1023,nil});!errors.Is(err,ErrCapacity){
        t.Fatalf("insufficient disk reserve was accepted: %v",err)
    }
    if err:=s.SetFreeSpacePolicy(1024,func(string)(uint64,error){return 1200,nil});err!=nil{
        t.Fatalf("valid disk reserve rejected: %v",err)
    }
    err:=s.Append(exampleBatch(exampleAnchor(),100,150))
    if !errors.Is(err,ErrCapacity){t.Fatalf("writing below disk reserve permitted: %v",err)}
    if s.CaptureCursor().NextUSN!="100"||s.ProcessingCursor().NextUSN!="100"{
        t.Fatal("disk low-water advanced FI USN capture")
    }
    if err:=s.SetFreeSpacePolicy(1024,func(string)(uint64,error){return 1<<30,nil});err!=nil{t.Fatal(err)}
    if err:=s.Append(exampleBatch(exampleAnchor(),100,150));err!=nil{
        t.Fatalf("disk capacity restored but source remained permanently stalled: %v",err)
    }
}
func TestSourceFreeSpaceProbeFailurePreservesHistory(t *testing.T){
    s,_:=exampleStore(t,DefaultMaxPendingBytes)
    initial:=true
    if err:=s.SetFreeSpacePolicy(4096,func(string)(uint64,error){
        if initial{initial=false;return 1<<30,nil}
        return 0,errors.New("disk probe unavailable")
    });err!=nil{t.Fatal(err)}
    if err:=s.Append(exampleBatch(exampleAnchor(),100,150));!errors.Is(err,ErrCapacity){
        t.Fatalf("unavailable free-space probe did not block source: %v",err)
    }
    if s.CaptureCursor().NextUSN!="100"{t.Fatal("source skipped on probe failure")}
}

func TestCaptureCapacityReservationAndCursor(t *testing.T){
 s,dir:=exampleStore(t,DefaultMaxPendingBytes)
 denied:=errors.New("fixture capacity denial")
 allow:=false
 var peak,growth uint64
 finishes:=0
 a:=capturecapacity.Authority{
  Reserve:func(n uint64)(func(uint64)error,error){
   peak=n
   if !allow{return nil,denied}
   return func(n uint64)error{growth=n;finishes++;return nil},nil
  },
  Poison:func()error{t.Fatal("unexpected poison");return nil},
 }
 if err:=s.SetCapacityAuthority(a);err!=nil{t.Fatal(err)}
 b:=exampleBatch(exampleAnchor(),100,200)
 if err:=s.Append(b);!errors.Is(err,denied){t.Fatalf("denial: %v",err)}
 if s.CaptureCursor().NextUSN!="100"||finishes!=0{t.Fatal("denied append advanced")}
 path:=filepath.Join(dir,segmentName(100))
 if _,err:=os.Stat(path);!errors.Is(err,os.ErrNotExist){t.Fatalf("denied write: %v",err)}
 allow=true
 if err:=s.Append(b);err!=nil{t.Fatal(err)}
 segment,err:=os.Stat(path);if err!=nil{t.Fatal(err)}
 cursor,err:=os.Stat(filepath.Join(dir,captureName));if err!=nil{t.Fatal(err)}
 if peak!=uint64(segment.Size()+cursor.Size())||growth!=uint64(segment.Size())||finishes!=1||s.CaptureCursor().NextUSN!="200"{t.Fatalf("peak=%d growth=%d finishes=%d",peak,growth,finishes)}
}

func TestCaptureCapacitySettlementFailureStopsOwner(t *testing.T){
 s,dir:=exampleStore(t,DefaultMaxPendingBytes)
 calls:=0
 poisoned:=false
 if err:=s.SetCapacityAuthority(capturecapacity.Authority{
  Reserve:func(uint64)(func(uint64)error,error){calls++;return func(uint64)error{return errors.New("lost settlement")},nil},
  Poison:func()error{poisoned=true;return nil},
 });err!=nil{t.Fatal(err)}
 b:=exampleBatch(exampleAnchor(),100,200)
 if err:=s.Append(b);!errors.Is(err,capturecapacity.ErrAuthority)||!poisoned{t.Fatalf("settlement: %v",err)}
 if err:=s.Append(b);!errors.Is(err,capturecapacity.ErrAuthority)||calls!=1{t.Fatal("poisoned owner attempted another reservation")}
 recovered,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil||recovered.CaptureCursor().NextUSN!="200"{t.Fatalf("durable recovery: %v",err)}
}

func TestTemporaryRawOccupancyDenialPreservesCursorAndResumes(t *testing.T) {
 s,dir:=exampleStore(t,DefaultMaxPendingBytes)
 first:=exampleBatch(exampleAnchor(),100,150)
 if err:=s.Append(first);err!=nil{t.Fatal(err)}
 before:=s.CaptureCursor()
 // Permit a single envelope but deny the second while the first is charged.
 occupied:=s.PendingBytes()
 s.maxBytes=occupied+64
 second:=exampleBatch(exampleAnchor(),150,200)
 if err:=s.Append(second);err!=ErrQueueTemporarilyFull||!errors.Is(err,ErrCapacity){
  t.Fatalf("expected clean temporary occupancy denial: %v",err)
 }
 if s.CaptureCursor()!=before||s.PendingBytes()!=occupied{t.Fatal("denial changed durable state")}
 if _,err:=os.Stat(filepath.Join(dir,segmentName(150)));!errors.Is(err,os.ErrNotExist){t.Fatalf("denial wrote segment: %v",err)}
 // Simulate additional available capacity without changing source identity.
 s.maxBytes=DefaultMaxPendingBytes
 if err:=s.Append(second);err!=nil{t.Fatal(err)}
 if s.CaptureCursor().NextUSN!="200"{t.Fatal("retry did not advance exact pending interval")}
}
