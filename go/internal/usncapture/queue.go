// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

// Package usncapture preserves complete volume-wide NTFS USN batches ahead of
// potentially slow governed-root correlation and NTFS re-observation.
//
// Capture and processing cursors have different custody meanings. A capture
// cursor proves that original USN change records were durably queued; the
// processing cursor advances only after a consumer supplies a successful,
// verified FI spool publication outcome. A queued USN batch is never a claim
// that its files were re-observed at the time of each historical change.
package usncapture

import (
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
	"strconv"
	"strings"
	"sync"

	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"github.com/Iron-Signal-Systems/fi/go/internal/records"
)

const (
	SchemaVersion                 = "fi-usn-capture/1"
	DefaultMaxPendingBytes uint64 = 64 << 30 // 64 GiB, fail closed at capacity
	maxEnvelopeBytes       int64  = 64 << 20 // 64 MiB, independent of read buffer
	captureName                   = "capture.json"
	processedName                 = "processed.json"
)

var (
	ErrCapacity = errors.New("FI USN capture queue capacity reached")
	// ErrQueueTemporarilyFull is returned only before mutation, when an
	// otherwise admissible envelope would exceed current raw occupancy.
	ErrQueueTemporarilyFull = fmt.Errorf("%w: pending raw occupancy", ErrCapacity)
	ErrConflict = errors.New("FI USN capture cursor or identity conflict")
	ErrCorrupt  = errors.New("FI USN capture queue corruption")
	ErrGap      = errors.New("FI USN capture queue is not contiguous")
    ErrRetentionNotAuthorized = errors.New("FI USN source retention requires verified downstream acknowledgment and independent observation completion")
)

type Cursor struct {
	Version        string                 `json:"version"`
	ScopeID        string                 `json:"scope_id"`
	JournalID      string                 `json:"journal_id"`
	VolumeIdentity records.VolumeIdentity `json:"volume_identity"`
	NextUSN        string                 `json:"next_usn"`
}

type Envelope struct {
    Exclusion *records.USNCustodyExclusionReceipt `json:"exclusion,omitempty"`
    CustodyState json.RawMessage `json:"custody_state,omitempty"`
    CustodyStateSHA256 string `json:"custody_state_sha256,omitempty"`
    // Every native source interval, including None/zero-exclusion intervals,
    // must link to the preceding committed classifier snapshot.
    CustodyPreviousStateSHA256 string `json:"custody_previous_state_sha256,omitempty"`
	Version string               `json:"version"`
	Batch   records.USNReadBatch `json:"batch"`
	Work    []ObjectWork         `json:"work"`
	SHA256  string               `json:"sha256"`
}

// Segment contains a verified, immutable source batch. Caller MUST publish
// its derived observations to the verified FI spool before CommitProcessed.
// It is not safe to infer governed-root membership from current parent alone.
type Segment struct {
    Exclusion *records.USNCustodyExclusionReceipt
    CustodyState json.RawMessage
    CustodyPreviousStateSHA256 string
	Name   string
	Batch  records.USNReadBatch
	Work   []ObjectWork
	SHA256 string
}

// Store requires one process owner per NTFS volume. On Windows the service
// must hold AcquireCaptureOwner for the entire Store lifetime. Never place
// this directory in the FI sender spool.
type Store struct {
	mu        sync.Mutex
	dir       string
	maxBytes  uint64
	bytesUsed uint64 // counted at Open, maintained O(1) for high-rate capture
    minFreeBytes uint64
    freeBytes func(string)(uint64,error)
	capture   Cursor
	processed Cursor
    // Cached once from verified original native custody ancestry on Open
    // (or first native append after newly creating its seed). Every native
    // append compares this O(1) fingerprint before moving capture.json.
    nativeChainReady bool
    nativePreviousSHA256 string
    nativeRoots nativeRootInventory
    boundedOriginal *BoundedSourceSeed
    nativeWitnessSHA256 string
    // One-time handoff of the already verified startup ancestry to the
    // native classifier, while the startup owner still excludes cleanup.
    startupNativeSnapshot json.RawMessage
    startupNativeCursor Cursor
    capacity *capturecapacity.Authority
    capacityFailed bool
    retentionMu sync.Mutex
    retention *retentionFloor
    authorityRawPrefixBytes uint64
    authorityFloorSHA256 string
    // Process-local proof of the exact source envelope bytes independently
    // verified at group intent. Never persisted or used for startup recovery.
    liveGroupWitness *groupSourceWitness
}

// Open recovers after a crash, including the case in which a segment was
// published but the independent capture cursor wasn't advanced. Both cursors
// must have been explicitly initialized at an established source boundary.
func Open(dir string,maxPendingBytes uint64)(*Store,error){
 return openStore(dir,maxPendingBytes,nil)
}

// OpenAccounted binds capacity before recovery may replace either
// durable cursor. Startup must already have measured this root while
// writers were stopped. Existing bytes must not be charged again.
func OpenAccounted(dir string,maxPendingBytes uint64,a capturecapacity.Authority)(*Store,error){
 if !a.Valid(){return nil,capturecapacity.ErrAuthority}
 return openStore(dir,maxPendingBytes,&a)
}

func openStore(dir string,maxPendingBytes uint64,capacity *capturecapacity.Authority)(*Store,error){
 return openStoreWithRetirement(dir,maxPendingBytes,capacity,nil)
}
func openStoreWithRetirement(dir string,maxPendingBytes uint64,capacity *capturecapacity.Authority,retired *BoundedRetirementRecord)(*Store,error){
 return openStoreWithSourceFloors(dir,maxPendingBytes,capacity,retired,nil)
}
func openStoreWithSourceFloors(dir string,maxPendingBytes uint64,capacity *capturecapacity.Authority,retired *BoundedRetirementRecord,archive *RawArchiveFloor)(*Store,error){
 if retired!=nil&&archive!=nil{return nil,ErrConflict}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) == "." {
		return nil, errors.New("FI USN capture directory must be absolute")
	}
	if maxPendingBytes == 0 {
		return nil, errors.New("FI USN capture capacity must be positive")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("FI USN capture root must be a real directory")
	}
	s := &Store{dir: dir, maxBytes: maxPendingBytes, capacity:capacity}
	s.capture, err = readCursor(filepath.Join(dir, captureName))
	if err != nil {
		return nil, fmt.Errorf("load capture cursor: %w", err)
	}
	s.processed, err = readCursor(filepath.Join(dir, processedName))
	if err != nil {
		return nil, fmt.Errorf("load processing cursor: %w", err)
	}
	if !sameIdentity(s.capture, s.processed) {
		return nil, fmt.Errorf("%w: capture and processing source identity", ErrConflict)
	}
    // The bounded marker fixes the original root inventory, including
    // a volume with only its working root. Check it before ANY recovery
    // cursor writes or retention cleanup.
    if seed,e:=ReadBoundedSourceSeed(dir);e==nil{
        s.boundedOriginal=&seed
        if err:=s.verifyBoundedOriginal();err!=nil{return nil,err}
    }else if !errors.Is(e,os.ErrNotExist){return nil,e}
    // Complete only the exact raw cleanup authorized by a durable floor.
    // This runs under exclusive startup ownership, before writers exist.
    if retired!=nil{
        if err:=s.adoptStartupRetirement(*retired);err!=nil{return nil,err}
    }else if archive!=nil{
        if err:=s.adoptStartupRawArchive(*archive);err!=nil{return nil,err}
    }else if err:=s.openRetentionFloor();err!=nil{return nil,err}
	if err := s.recoverLocked(); err != nil {
		return nil, err
	}
 	// Scan the queue once on startup, not once per captured USN batch.
	s.bytesUsed, err = s.pendingBytesLocked()
	if err != nil {
		return nil, err
	}
    // Native queues cannot reopen as ordinary unfiltered queues. Validate
    // the complete predecessor chain once at startup and retain its final
    // state fingerprint for constant-time append authorization.
    if _,e:=os.Lstat(filepath.Join(dir,custodyAnchorFile));e==nil{
        state,witness,recoverErr:=s.RecoverCustodySnapshot()
        if recoverErr!=nil{return nil,fmt.Errorf("recover native original ancestry at queue open: %w",recoverErr)}
        roots,err:=s.readOriginalRootInventory(state)
        if err!=nil{return nil,err}
        s.nativeRoots=roots
        s.nativeWitnessSHA256=witness
        sum:=sha256.Sum256(state)
        s.nativePreviousSHA256=hex.EncodeToString(sum[:])
        s.nativeChainReady=true
        if s.boundedOriginal!=nil&&capacity!=nil{
            s.startupNativeSnapshot=state
            s.startupNativeCursor=s.capture
        }
    }else if !errors.Is(e,os.ErrNotExist){
        return nil,fmt.Errorf("inspect native custody anchor: %w",e)
    }
    if err:=s.recoverProcessedReceiptsLocked();err!=nil{return nil,err}
	return s, nil
}

// Initialize creates a new, empty queue at a previously validated and durable
// baseline/checkpoint. It refuses existing entries. NEVER use Initialize to
// bypass a continuity gap or to replace a queue after an outage.
func Initialize(dir string, anchor Cursor) error {
	if err := validateCursor(anchor); err != nil {
		return err
	}
	if !filepath.IsAbs(dir) {
		return errors.New("FI USN capture directory must be absolute")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("create exclusive capture directory: %w", err)
	}
	if err := atomicWrite(filepath.Join(dir, captureName), mustJSON(anchor)); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, processedName), mustJSON(anchor))
}

func (s *Store) CaptureCursor() Cursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.capture
}

func (s *Store) ProcessingCursor() Cursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.processed
}

// PendingBytes reports the accounted durable source segments, including
// acknowledged segments not yet reclaimed. It does not walk the directory
// during steady-state high-rate capture.
func (s *Store) PendingBytes() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytesUsed
}

// SetFreeSpacePolicy applies an additional host-availability low-water floor.
// Source capture must never consume the OS volume's last configured reserve.
// It is a checked policy rather than a guarantee against concurrent non-FI
// writes. A failed space query blocks capture without changing either cursor.
func (s *Store) SetFreeSpacePolicy(minFreeBytes uint64,available func(string)(uint64,error))error{
    if s==nil||minFreeBytes==0||available==nil{
        return errors.New("FI USN source requires a positive free-space reserve and disk probe")
    }
    s.mu.Lock()
    defer s.mu.Unlock()
    free,err:=available(s.dir)
    if err!=nil{return fmt.Errorf("FI source free-space preflight: %w",err)}
    if free<minFreeBytes{
        return fmt.Errorf("%w: available free bytes %d less than source reserve %d",
            ErrCapacity,free,minFreeBytes)
    }
    s.minFreeBytes=minFreeBytes
    s.freeBytes=available
    return nil
}

// SetCapacityAuthority binds this single-owner store to its admitted raw root.
// Call after exclusive startup reconciliation and before starting capture.
func(s *Store) SetCapacityAuthority(a capturecapacity.Authority)error{
 s.mu.Lock();defer s.mu.Unlock()
 if !a.Valid()||s.capacity!=nil{return capturecapacity.ErrAuthority}
 s.capacity=&a
 return nil
}

// Append durably saves one complete, volume-wide USN batch BEFORE advancing
// the capture cursor. Replayed segments at the same start are accepted only
// when every original byte agrees. No historical source record is deduplicated.
func (s *Store) Append(batch records.USNReadBatch) error {
    return s.append(batch,nil,nil,"")
}
// AppendAttested is the v2 source boundary for a deliberately filtered NTFS
// interval. The retained batch, counted source exclusion and current classifier
// snapshot are one immutable file, fsynced BEFORE the source cursor advances.
// No FI-only deferred interval is permitted to invoke this operation.
func (s *Store) AppendAttested(batch records.USNReadBatch,
    receipt records.USNCustodyExclusionReceipt,state json.RawMessage)error{
    if receipt.Policy==records.USNCustodyExclusionMultiRoot||receipt.Version==records.USNCustodyExclusionMultiRootVersion||receipt.Policy==records.USNCustodyExclusionExpanded||receipt.Version==records.USNCustodyExclusionExpandedVersion{return errors.New("FI multi-root exclusion requires native predecessor commitment")}
    return s.append(batch,&receipt,state,"")
}
// AppendNativeAttested binds the previous native classifier snapshot to this
// segment even when no FI records were excluded. A standard AppendAttested
// envelope is not sufficient to recover native custody ancestry on restart.
func (s *Store) AppendNativeAttested(batch records.USNReadBatch,
    receipt records.USNCustodyExclusionReceipt,state json.RawMessage,
    previousStateSHA256 string)error{
    if !validCaptureSHA256(previousStateSHA256){
        return errors.New("FI native source segment requires canonical previous custody state SHA256")
    }
    if records.VerifiedCustodyExclusionPolicy(receipt.Policy) &&
        receipt.BeforeStateSHA256!=previousStateSHA256{
        return errors.New("FI native source segment predecessor differs from signed exclusion receipt")
    }
    // Newly anchored stores may have been opened before their original seed
    // was committed. Recover that seed ONCE, never once per captured batch.
    s.mu.Lock()
    ready:=s.nativeChainReady
    beforeCursor:=s.capture
    s.mu.Unlock()
    if !ready{
        snapshot,witness,err:=s.RecoverCustodySnapshot()
        if err!=nil{return fmt.Errorf("FI native source cannot arm unverified custody ancestry: %w",err)}
        roots,err:=s.readOriginalRootInventory(snapshot)
        if err!=nil{return err}
        sum:=sha256.Sum256(snapshot)
        previous:=hex.EncodeToString(sum[:])
        s.mu.Lock()
        if !s.nativeChainReady{
            if s.capture!=beforeCursor{
                s.mu.Unlock()
                return fmt.Errorf("%w: source moved during native custody chain initialization",ErrConflict)
            }
            s.nativePreviousSHA256=previous
            s.nativeRoots=roots
            s.nativeWitnessSHA256=witness
            s.nativeChainReady=true
        }
        s.mu.Unlock()
    }
    return s.append(batch,&receipt,state,previousStateSHA256)
}
func (s *Store) append(batch records.USNReadBatch,
    receipt *records.USNCustodyExclusionReceipt,state json.RawMessage,
    previousStateSHA256 string)error{
	s.mu.Lock()
	defer s.mu.Unlock()
    // The startup handoff is invalid once live capture has been attempted.
    s.startupNativeSnapshot=nil
    s.startupNativeCursor=Cursor{}
    if s.capacityFailed{return capturecapacity.ErrAuthority}
    // This is the authoritative pre-fsync continuity check, not just a
    // restart-time tamper detector. Prevent a bad native caller from making
    // an otherwise well-formed but historically unlinked checkpoint.
    if s.nativeChainReady{
        if previousStateSHA256==""||previousStateSHA256!=s.nativePreviousSHA256{
            return fmt.Errorf("%w: native source predecessor differs from durable custody state",ErrConflict)
        }
    }else if previousStateSHA256!=""{
        return fmt.Errorf("%w: native custody source not initialized",ErrConflict)
    }
	if err := validateBatch(batch); err != nil {
		return err
	}
	if !matchesBatch(s.capture, batch) || batch.StartUSN != s.capture.NextUSN {
		return fmt.Errorf("%w: unexpected capture start or source identity", ErrConflict)
	}
	start, _ := strconv.ParseUint(batch.StartUSN, 10, 64)
	end, _ := strconv.ParseUint(batch.NextUSN, 10, 64)
	if end <= start {
		return errors.New("capture batch must make forward progress")
	}
	payload, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	if int64(len(payload)) > maxEnvelopeBytes {
		return errors.New("capture batch exceeds maximum durable record size")
	}
	digest := sha256.Sum256(payload)
	entry := Envelope{Version: SchemaVersion, Batch: batch, Work: DistinctWork(batch), SHA256: hex.EncodeToString(digest[:])}
    if receipt!=nil{
        if err:=validateCapturedExclusionEnvelope(batch,*receipt,state);err!=nil{return err}
        if err:=verifyNativeRootTransition(s.nativeRoots,state,*receipt,s.nativeWitnessSHA256);err!=nil{return err}
        entry.Exclusion=receipt
        entry.CustodyState=append(json.RawMessage(nil),state...)
        stateDigest:=sha256.Sum256(state)
        entry.CustodyStateSHA256=hex.EncodeToString(stateDigest[:])
        if previousStateSHA256!="" {
            if !validCaptureSHA256(previousStateSHA256){
                return errors.New("FI native custody segment has invalid previous snapshot SHA256")
            }
            entry.CustodyPreviousStateSHA256=previousStateSHA256
        }
    }else if len(state)!=0||previousStateSHA256!=""{
        return errors.New("FI raw capture state without signed exclusion receipt is not authorized")
    }
	encoded, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if int64(len(encoded)) > maxEnvelopeBytes {
		return errors.New("capture envelope exceeds maximum durable record size")
	}
	if uint64(len(encoded)) > s.maxBytes {
		return ErrCapacity // one envelope cannot fit even in an empty queue
	}
	if s.bytesUsed > s.maxBytes-uint64(len(encoded)) {
		return ErrQueueTemporarilyFull
	}
    if s.freeBytes!=nil{
        free,err:=s.freeBytes(s.dir)
        if err!=nil{return fmt.Errorf("%w: original NTFS source free-space query failed: %v",
            ErrCapacity,err)}
        if free<uint64(len(encoded)) ||
            free-uint64(len(encoded))<s.minFreeBytes{
            return fmt.Errorf("%w: source custody disk reserve %d bytes (free=%d batch=%d)",
                ErrCapacity,s.minFreeBytes,free,len(encoded))
        }
    }
	path := filepath.Join(s.dir, segmentName(start))
	// An orphaned segment must be recovered by Open, rather than replaced.
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%w: segment already exists at start %d", ErrConflict, start)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	newCursor := s.capture
	newCursor.NextUSN = batch.NextUSN
	cursorPath:=filepath.Join(s.dir,captureName)
	cursorBytes:=mustJSON(newCursor)
	var finish func(uint64)error
	growth:=uint64(len(encoded))
	if s.capacity!=nil{
		prior,err:=os.Lstat(cursorPath)
		if err!=nil||!prior.Mode().IsRegular()||prior.Size()<0{
			s.capacityFailed=true
			return s.capacity.Fail(errors.Join(err,ErrCorrupt))
		}
		// Atomic replacement briefly requires both cursor files. The old
		// cursor is already charged. Credit no shrink without reconciliation.
		peak:=growth+uint64(len(cursorBytes))
		if uint64(len(cursorBytes))>uint64(prior.Size()){growth+=uint64(len(cursorBytes))-uint64(prior.Size())}
		finish,err=s.capacity.Begin(peak)
		if err!=nil{if errors.Is(err,capturecapacity.ErrAuthority){s.capacityFailed=true};return err}
	}
	fail:=func(err error)error{
		if s.capacity==nil{return err}
		s.capacityFailed=true
		return s.capacity.Fail(err)
	}
	if err := atomicWrite(path, encoded); err != nil {
		return fail(fmt.Errorf("persist source batch: %w", err))
	}
	if err := atomicWrite(cursorPath, cursorBytes); err != nil {
		return fail(err)
	}
	if finish!=nil{
		if err:=finish(growth);err!=nil{return fail(err)}
	}
	s.capture = newCursor
    if previousStateSHA256!=""{
        s.nativePreviousSHA256=entry.CustodyStateSHA256
    }
	s.bytesUsed += uint64(len(encoded))
	return nil
}

// VerifyUnfilteredSourceHistory is a startup-only audit for ordinary NTFS
// volumes, whose complete original journal records must never be filtered.
// It scans retained immutable intervals; source processing may proceed only
// if no classifier or FI-omission receipt exists on this physical source.
func (s *Store) VerifyUnfilteredSourceHistory()error{
    if s==nil{return errors.New("FI unfiltered native source store missing")}
    s.mu.Lock()
    defer s.mu.Unlock()
    if s.nativeChainReady{
        return fmt.Errorf("%w: FI protected custody source cannot masquerade as unfiltered NTFS",ErrConflict)
    }
    names,err:=s.listLocked()
    if err!=nil{return err}
    for _,name:=range names{
        seg,err:=s.loadSegmentLocked(name)
        if err!=nil{return err}
        if seg.Exclusion!=nil||len(seg.CustodyState)!=0||seg.CustodyPreviousStateSHA256!=""{
            return fmt.Errorf("%w: unfiltered NTFS source %s contains protected exclusion evidence",ErrConflict,name)
        }
    }
    return nil
}

// Next returns the earliest unprocessed segment, even if NTFS has now aged
// its underlying change records out of the live journal. The immutable cached
// records can still be processed, but re-observation sees current NTFS state.
func (s *Store) Next() (Segment, bool, error) {
    s.mu.Lock()
    defer s.mu.Unlock()
    // The durable processed cursor determines exactly one next filename.
    // Do not re-list and rehash every earlier segment for every processing
    // batch: sustained 20M-file tests can produce tens of thousands of files.
    if s.processed.NextUSN == s.capture.NextUSN {
        return Segment{}, false, nil
    }
    if _,err:=os.Lstat(groupIntentPath(s.dir,s.processed.NextUSN));err==nil{return Segment{},false,ErrAmbiguousPublication
    }else if !errors.Is(err,os.ErrNotExist){return Segment{},false,err}
    name := segmentNameMust(s.processed.NextUSN)
    seg, err := s.loadSegmentLocked(name)
    if errors.Is(err, os.ErrNotExist) {
        return Segment{}, false, fmt.Errorf("%w: source segment %s not found", ErrGap, name)
    }
    if err != nil {
        return Segment{}, false, err
    }
    if seg.Batch.StartUSN != s.processed.NextUSN {
        return Segment{}, false, fmt.Errorf("%w: processed cursor and segment start diverged", ErrCorrupt)
    }
    // A previous process may have published this source interval to the FI
    // sender spool before it could durably record a processing receipt.
    // Never silently publish that interval again. Capture remains independent.
    if err := s.blockUnresolvedPublicationLocked(seg); err != nil {
        return Segment{}, false, err
    }
    return seg, true, nil
}

// PendingAmbiguousPublication exposes the exact already-captured source
// interval ONLY for read-only reconciliation of a prior publication attempt.
// It cannot grant permission to republish or bypass source custody.
func (s *Store) PendingAmbiguousPublication() (Segment, bool, error) {
    s.mu.Lock()
    defer s.mu.Unlock()
    if s.processed.NextUSN == s.capture.NextUSN {
        return Segment{},false,nil
    }
    name:=segmentNameMust(s.processed.NextUSN)
    seg,err:=s.loadSegmentLocked(name)
    if errors.Is(err,os.ErrNotExist){
        return Segment{},false,fmt.Errorf("%w: source segment %s not found",ErrGap,name)
    }
    if err!=nil{return Segment{},false,err}
    if !matchesBatch(s.processed,seg.Batch) || seg.Batch.StartUSN!=s.processed.NextUSN {
        return Segment{},false,fmt.Errorf("%w: ambiguous source interval identity mismatch",ErrCorrupt)
    }
    intent,err:=s.readPublicationIntentLocked(seg)
    if err!=nil{return Segment{},false,err}
    return seg,intent,nil
}

// CommitProcessed is ONLY for a consumer that has already durably finalized
// and verified all FI spool batches and necessary correlation state. The
// publishedProof is an opaque nonempty reference to that independently verified
// publication, or a separately recorded no-governed-object scope decision.
// After a crash before cursor advancement, reprocessing must be idempotent.
func (s *Store) CommitProcessed(seg Segment, publishedProof ScopedPublicationProof) error {
    return s.commitProcessed(seg,publishedProof,false)
}

// CommitProcessedForIndependentRelease persists exact release members in the
// same durable processing receipt. It does not perform sender release I/O
// under the capture store mutex.
func (s *Store) CommitProcessedForIndependentRelease(seg Segment,proof ScopedPublicationProof)error{
    return s.commitProcessed(seg,proof,true)
}

func (s *Store) commitProcessed(seg Segment,publishedProof ScopedPublicationProof,independentRelease bool)error{
	s.mu.Lock()
	defer s.mu.Unlock()
	if !publishedProof.volumeRawVerified || !validVolumeSpoolProof(publishedProof.receipt) ||
        publishedProof.sourceBatchSHA256!=seg.SHA256 ||
        publishedProof.captureScopeID!=seg.Batch.ScopeID ||
        publishedProof.journalID!=seg.Batch.JournalID ||
        publishedProof.startUSN!=seg.Batch.StartUSN ||
        publishedProof.nextUSN!=seg.Batch.NextUSN {
        return errors.New("exact source-bound verified FI scoped USN spool proof required")
    }
	if seg.Name != segmentNameMust(seg.Batch.StartUSN) || seg.Batch.StartUSN != s.processed.NextUSN || !matchesBatch(s.processed, seg.Batch) {
		return fmt.Errorf("%w: unexpected processing segment", ErrConflict)
	}
	current, err := s.loadSegmentLocked(seg.Name)
	if err != nil {
		return err
	}
	if current.SHA256 != seg.SHA256 || current.Batch.NextUSN != seg.Batch.NextUSN {
		return fmt.Errorf("%w: processing segment changed", ErrCorrupt)
	}
	// Publishing a segment without an earlier durable intent creates an
	// unbounded duplicate window between spool finalization and this receipt.
	if err := s.requirePublicationIntentLocked(current); err != nil {
		return err
	}
	next := s.processed
	next.NextUSN = current.Batch.NextUSN
	// Persist receipt first. This is for attribution/recovery, not the FI
	// spool's authoritative verified-publication boundary.
    receipt:=processingReceipt{
        Version:SchemaVersion,SourceBatchSHA256:seg.SHA256,
        SpoolProof:publishedProof.receipt,StartUSN:seg.Batch.StartUSN,NextUSN:seg.Batch.NextUSN,
    }
    if independentRelease{
        receipt.ReleaseMembers=publishedProof.ReleaseMembers()
        if err:=validateProcessingRelease(receipt);err!=nil{return err}
    }
	if err := s.writeAccountedMetadata(filepath.Join(s.dir, "receipt-"+seg.Name), mustJSON(receipt)); err != nil {
		return err
	}
	if err := s.writeAccountedMetadata(filepath.Join(s.dir, processedName), mustJSON(next)); err != nil {
		return err
	}
	s.processed = next
	// Source batch deletion is deliberately deferred. Only a separately
	// controlled retention/garbage-collection policy may remove original data.
	return nil
}

func (s *Store) pendingBytesLocked() (uint64, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, err
	}
	var total uint64
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "batch-") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if !e.Type().IsRegular() {
			return 0, fmt.Errorf("%w: nonregular queue entry", ErrCorrupt)
		}
		info, err := e.Info()
		if err != nil {
			return 0, err
		}
		total += uint64(info.Size())
	}
	return total, nil
}

func (s *Store) listLocked() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		n := entry.Name()
		if !strings.HasPrefix(n, "batch-") || !strings.HasSuffix(n, ".json") {
			continue
		}
		if !entry.Type().IsRegular() {
			return nil, fmt.Errorf("%w: nonregular queue entry %q", ErrCorrupt, n)
		}
		if len(n) != len(segmentName(0)) {
			return nil, fmt.Errorf("%w: malformed segment name %q", ErrCorrupt, n)
		}
		if _, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(n, "batch-"), ".json"), 10, 64); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func (s *Store) loadSegmentLocked(name string) (Segment, error) {
    return loadSegmentAt(s.dir,name,s.capture)
}

// A captured segment is immutable. A caller with a verified cursor snapshot
// can hash it without blocking the raw capture goroutine.
func loadSegmentAt(dir,name string,capture Cursor)(Segment,error){
 return loadSegmentAtWithWitness(dir,name,capture,nil)
}

func loadSegmentAtWithWitness(dir,name string,capture Cursor,witness *groupEnvelopeWitness)(Segment,error){
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return Segment{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxEnvelopeBytes {
		return Segment{}, fmt.Errorf("%w: invalid capture file", ErrCorrupt)
	}
	f, err := os.Open(path)
	if err != nil {
		return Segment{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxEnvelopeBytes+1))
	if err != nil {
		return Segment{}, err
	}
 return decodeCaptureEnvelope(name,raw,capture,witness)
}

// The same immutable original envelope verifier serves disk and archive
// readers. An archived source must not weaken original source validation.
func decodeCaptureEnvelope(name string,raw []byte,capture Cursor,witness *groupEnvelopeWitness)(Segment,error){
 if len(raw)==0||int64(len(raw))>maxEnvelopeBytes{
  return Segment{},fmt.Errorf("%w: invalid capture segment size",ErrCorrupt)
 }
 var entry Envelope
	if err := json.Unmarshal(raw, &entry); err != nil {
		return Segment{}, fmt.Errorf("%w: invalid JSON: %v", ErrCorrupt, err)
	}
	if entry.Version != SchemaVersion {
		return Segment{}, fmt.Errorf("%w: unknown capture version", ErrCorrupt)
	}
	if err := validateBatch(entry.Batch); err != nil {
		return Segment{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	digestRaw, err := json.Marshal(entry.Batch)
	if err != nil {
		return Segment{}, err
	}
	digest := sha256.Sum256(digestRaw)
	if !reflect.DeepEqual(entry.Work, DistinctWork(entry.Batch)) {
		return Segment{}, fmt.Errorf("%w: distinct work index mismatch", ErrCorrupt)
	}
	if !strings.EqualFold(entry.SHA256, hex.EncodeToString(digest[:])) {
        return Segment{}, fmt.Errorf("%w: checksum mismatch", ErrCorrupt)
    }
    if entry.Exclusion!=nil{
        if err:=validateCapturedExclusionEnvelope(entry.Batch,*entry.Exclusion,entry.CustodyState);err!=nil{
            return Segment{},fmt.Errorf("%w: USN filtered source exclusion: %v",ErrCorrupt,err)
        }
        stateDigest:=sha256.Sum256(entry.CustodyState)
        if hex.EncodeToString(stateDigest[:])!=entry.CustodyStateSHA256{
            return Segment{},fmt.Errorf("%w: FI custody classifier state SHA mismatch",ErrCorrupt)
        }
        if entry.CustodyPreviousStateSHA256!=""{
            if !validCaptureSHA256(entry.CustodyPreviousStateSHA256){
                return Segment{},fmt.Errorf("%w: FI native custody predecessor hash invalid",ErrCorrupt)
            }
            if records.VerifiedCustodyExclusionPolicy(entry.Exclusion.Policy) &&
                entry.Exclusion.BeforeStateSHA256!=entry.CustodyPreviousStateSHA256{
                return Segment{},fmt.Errorf("%w: FI native custody predecessor differs from verified receipt",ErrCorrupt)
            }
        }
    }else if len(entry.CustodyState)!=0||entry.CustodyStateSHA256!=""||entry.CustodyPreviousStateSHA256!=""{
        return Segment{},fmt.Errorf("%w: orphan FI custody state without source exclusion",ErrCorrupt)
    }
	if name != segmentNameMust(entry.Batch.StartUSN) || !matchesBatch(capture, entry.Batch) {
		return Segment{}, fmt.Errorf("%w: segment identity mismatch", ErrCorrupt)
	}
	if witness!=nil{
        *witness=groupEnvelopeWitness{name:name,bytes:int64(len(raw)),sha256:sha256.Sum256(raw)}
    }
	return Segment{Name: name, Batch: entry.Batch, Work: entry.Work, SHA256: entry.SHA256,Exclusion:entry.Exclusion,CustodyState:append(json.RawMessage(nil),entry.CustodyState...),CustodyPreviousStateSHA256:entry.CustodyPreviousStateSHA256}, nil
}

func (s *Store) recoverLocked() error {
	processed, _ := strconv.ParseUint(s.processed.NextUSN, 10, 64)
	capture, _ := strconv.ParseUint(s.capture.NextUSN, 10, 64)
	if processed > capture {
		return fmt.Errorf("%w: processed cursor ahead of capture", ErrConflict)
	}
	items, err := s.listLocked()
	if err != nil {
		return err
	}
	position := processed
    // A bounded authority floor was independently verified and all its
    // retired objects proved absent before this call. Validate the entire
    // surviving suffix here rather than reading it once at adoption and
    // again for capture-cursor recovery.
    var floorPosition uint64
    boundedFloor:=s.authorityFloorSHA256!=""&&s.retention!=nil
    if boundedFloor{
        floorPosition,_=strconv.ParseUint(s.retention.After.NextUSN,10,64)
        if floorPosition>processed{return ErrConflict}
    }
	for _, name := range items {
		seg, err := s.loadSegmentLocked(name)
		if err != nil {
			return err
		}
		start, _ := strconv.ParseUint(seg.Batch.StartUSN, 10, 64)
		end, _ := strconv.ParseUint(seg.Batch.NextUSN, 10, 64)
        if boundedFloor{
            if start!=floorPosition{return fmt.Errorf("%w: expected surviving interval %d, got %d",ErrGap,floorPosition,start)}
            floorPosition=end
        }
		if end <= processed {
			continue
		}
		if start != position {
			return fmt.Errorf("%w: expected %d, got %d", ErrGap, position, start)
		}
		position = end
	}
    if boundedFloor&&floorPosition<position{
        return fmt.Errorf("%w: retired suffix ends at %d before committed boundary %d",ErrGap,floorPosition,position)
    }
	if position < capture {
		return fmt.Errorf("%w: capture cursor outran durable segments", ErrGap)
	}
	if position > capture {
		updated := s.capture
		updated.NextUSN = strconv.FormatUint(position, 10)
        // A valid raw segment alone does not prove the native ancestry
        // chain. Validate the proposed endpoint before repairing the
        // original durable cursor. This method runs only during Open.
        if s.boundedOriginal!=nil{
            prior:=s.capture
            s.capture=updated
            _,_,proofErr:=s.RecoverCustodySnapshot()
            s.capture=prior
            if proofErr!=nil{return proofErr}
        }
		if err := s.writeAccountedMetadata(filepath.Join(s.dir, captureName), mustJSON(updated)); err != nil {
			return err
		}
		s.capture = updated
	}
	return nil
}

const scopedProofPrefix = "verified-fi-usn-scoped-spool/1:"
const volumeProofPrefix = "verified-fi-usn-volume-spool/1:"

// A receipt asserts that verified FI spool publication completed. This string
// is produced by VerifyScopedPublication only after hashing all finalized
// manifests, and the queue's owner-only state directory protects the receipt.
// Only an unfiltered, fully conserved original-volume USN publication can
// authorize the production processed cursor. Scoped-only test proofs cannot.
func validVolumeSpoolProof(proof string)bool{
 if !strings.HasPrefix(proof,volumeProofPrefix)||len(proof)!=len(volumeProofPrefix)+64{
  return false
 }
 raw,err:=hex.DecodeString(strings.TrimPrefix(proof,volumeProofPrefix))
 return err==nil&&len(raw)==32
}
func validScopedSpoolProof(proof string) bool {
    if !strings.HasPrefix(proof,scopedProofPrefix) || len(proof)!=len(scopedProofPrefix)+64 {
        return false
    }
    digest:=strings.TrimPrefix(proof,scopedProofPrefix)
    raw,err:=hex.DecodeString(digest)
    return err==nil && len(raw)==32 && hex.EncodeToString(raw)==digest
}

// If a crash happened AFTER CommitProcessed wrote its immutable receipt but
// BEFORE its processed.json cursor update, finish exactly that recorded
// transition without republishing the same USN interval. Never replay a
// receipt that is malformed, from another source or missing a source segment.
func (s *Store) recoverProcessedReceiptsLocked() error {
    for s.processed.NextUSN != s.capture.NextUSN {
        grouped,err:=s.recoverGroupReceiptLocked()
        if err!=nil{return err}
        if grouped{continue}
        name:=segmentNameMust(s.processed.NextUSN)
        receiptPath:=filepath.Join(s.dir,"receipt-"+name)
        raw,err:=os.ReadFile(receiptPath)
        if errors.Is(err,os.ErrNotExist){return nil}
        if err!=nil{return err}
        var receipt processingReceipt
        decoder:=json.NewDecoder(strings.NewReader(string(raw)))
        decoder.DisallowUnknownFields()
        if err:=decoder.Decode(&receipt);err!=nil{
            return fmt.Errorf("%w: invalid processing receipt %s: %v",ErrCorrupt,name,err)
        }
        var trailing any
        if err:=decoder.Decode(&trailing);err!=io.EOF{
            return fmt.Errorf("%w: trailing processing receipt data %s",ErrCorrupt,name)
        }
        seg,err:=s.loadSegmentLocked(name)
        if err!=nil{return err}
        if receipt.Version!=SchemaVersion ||
            receipt.SourceBatchSHA256!=seg.SHA256 ||
            !validVolumeSpoolProof(receipt.SpoolProof) ||
            receipt.StartUSN!=s.processed.NextUSN ||
            receipt.StartUSN!=seg.Batch.StartUSN ||
            receipt.NextUSN!=seg.Batch.NextUSN {
            return fmt.Errorf("%w: processing receipt cannot prove source custody %s",ErrCorrupt,name)
        }
        if err:=s.requirePublicationIntentLocked(seg);err!=nil{
            return fmt.Errorf("%w: recovered processing receipt lacks matching durable intent %s: %v",ErrCorrupt,name,err)
        }
        if len(receipt.ReleaseMembers)!=0{
            if err:=validateProcessingRelease(receipt);err!=nil{return err}
        }
        next:=s.processed
        next.NextUSN=receipt.NextUSN
        if err:=s.writeAccountedMetadata(filepath.Join(s.dir,processedName),mustJSON(next));err!=nil{return err}
        s.processed=next
    }
    return nil
}

func atomicWrite(path string, data []byte) (retErr error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".fi-usn-capture-*.tmp")
	if err != nil {
		return err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return commitRename(f.Name(), path)
}

func readCursor(path string) (Cursor, error) {
	raw, err := readCursorSnapshot(path)
	if err != nil {
		return Cursor{}, err
	}
	var value Cursor
	if err := json.Unmarshal(raw, &value); err != nil {
		return Cursor{}, err
	}
	if err := validateCursor(value); err != nil {
		return Cursor{}, err
	}
	return value, nil
}

func validateCursor(c Cursor) error {
	if c.Version != SchemaVersion || c.ScopeID == "" {
		return errors.New("invalid capture cursor version or scope")
	}
	if err := records.ValidateVolumeIdentity(c.VolumeIdentity); err != nil {
		return err
	}
	if !canonicalDecimal(c.JournalID) || !canonicalDecimal(c.NextUSN) {
		return errors.New("invalid capture cursor decimal")
	}
	return nil
}

func validateBatch(batch records.USNReadBatch) error {
	if err := records.ValidateUSNReadBatch(batch); err != nil {
		return err
	}
	if !canonicalDecimal(batch.StartUSN) || !canonicalDecimal(batch.NextUSN) || !canonicalDecimal(batch.JournalID) {
		return errors.New("noncanonical USN batch decimal")
	}
	start, _ := strconv.ParseUint(batch.StartUSN, 10, 64)
	end, _ := strconv.ParseUint(batch.NextUSN, 10, 64)
	if end <= start {
		return errors.New("USN capture batch does not advance")
	}
	for _, change := range batch.Records {
		position, err := strconv.ParseUint(change.USN, 10, 64)
		if err != nil || position < start || position >= end {
			return errors.New("USN record outside captured range")
		}
	}
	return nil
}

func matchesBatch(cursor Cursor, batch records.USNReadBatch) bool {
	return cursor.ScopeID == batch.ScopeID && cursor.JournalID == batch.JournalID && reflect.DeepEqual(cursor.VolumeIdentity, batch.VolumeIdentity)
}

func sameIdentity(a, b Cursor) bool {
	return a.ScopeID == b.ScopeID && a.JournalID == b.JournalID && reflect.DeepEqual(a.VolumeIdentity, b.VolumeIdentity)
}
func canonicalDecimal(s string) bool {
	n, e := strconv.ParseUint(s, 10, 64)
	return e == nil && strconv.FormatUint(n, 10) == s
}
func segmentName(start uint64) string { return fmt.Sprintf("batch-%020d.json", start) }
func segmentNameMust(start string) string {
	n, e := strconv.ParseUint(start, 10, 64)
	if e != nil {
		return ""
	}
	return segmentName(n)
}
func mustJSON(value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return raw
}

// ReclaimAcknowledged is deliberately NOT an authorization to erase original
// NTFS source history. A local FI spool proof only proves local publication,
// not sender/receiver acknowledgment, verified C1 custody or the independent
// observation cursor. This dev API checks receipt corruption but then rejects
// retirement until a full downstream/observation retention contract exists.
func (s *Store) ReclaimAcknowledged() (int, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	items, err := s.listLocked()
	if err != nil {
		return 0, 0, err
	}
	processed, _ := strconv.ParseUint(s.processed.NextUSN, 10, 64)
    hasCandidates:=false
	for _, name := range items {
		seg, err := s.loadSegmentLocked(name)
		if err != nil {
			return 0,0,err
		}
		end, _ := strconv.ParseUint(seg.Batch.NextUSN, 10, 64)
		if end > processed {
			continue
		}
		path := filepath.Join(s.dir, "receipt-"+name)
		raw, err := os.ReadFile(path)
		if err != nil {
			return 0,0,fmt.Errorf("%w: missing durable processing receipt for %s: %v", ErrCorrupt, name, err)
		}
		var receipt struct {
			Version           string `json:"version"`
			SourceBatchSHA256 string `json:"source_batch_sha256"`
			SpoolProof        string `json:"spool_proof"`
			StartUSN          string `json:"start_usn"`
			NextUSN           string `json:"next_usn"`
		}
		if err := json.Unmarshal(raw, &receipt); err != nil {
			return 0,0,fmt.Errorf("%w: processing receipt invalid JSON", ErrCorrupt)
		}
		if receipt.Version != SchemaVersion || receipt.SourceBatchSHA256 != seg.SHA256 || !validVolumeSpoolProof(receipt.SpoolProof) || receipt.StartUSN != seg.Batch.StartUSN || receipt.NextUSN != seg.Batch.NextUSN {
			return 0,0,fmt.Errorf("%w: processing receipt mismatch for %s", ErrCorrupt, name)
		}
		if err := s.requirePublicationIntentLocked(seg); err != nil {
			return 0,0,fmt.Errorf("%w: cannot reclaim %s without publication intent: %v", ErrCorrupt, name, err)
		}
        hasCandidates=true
    }
    if hasCandidates{
        return 0,0,ErrRetentionNotAuthorized
    }
    return 0,0,nil
}


// validateCapturedExclusionEnvelope does NOT verify omitted records (they
// were intentionally not persisted); it checks that the retained immutable
// source interval and the signed exclusion commitment cannot be separated.
func validateCapturedExclusionEnvelope(batch records.USNReadBatch,
    receipt records.USNCustodyExclusionReceipt,state json.RawMessage)error{
    if err:=records.ValidateUSNCustodyExclusionReceipt(receipt);err!=nil{return err}
    if err:=validateBatch(batch);err!=nil{return err}
    if batch.ScopeID!=receipt.CaptureScopeID||
        batch.JournalID!=receipt.JournalID||
        batch.VolumeIdentity!=receipt.VolumeIdentity||
        batch.StartUSN!=receipt.StartUSN||
        batch.NextUSN!=receipt.NextUSN||
        len(batch.Records)!=receipt.RetainedRecordCount{
        return errors.New("FI original NTFS retained source differs from exclusion receipt")
    }
    encoded,err:=json.Marshal(batch)
    if err!=nil{return err}
    digest:=sha256.Sum256(encoded)
    if receipt.RetainedBatchSHA256!=hex.EncodeToString(digest[:]){
        return errors.New("FI retained USN batch SHA does not match signed exclusion")
    }
    if !json.Valid(state)||len(state)==0{
        return errors.New("FI signed USN exclusion has no recoverable classifier state")
    }
    if receipt.Policy==records.USNCustodyExclusionMultiRoot||receipt.Policy==records.USNCustodyExclusionExpanded{
        inventory,err:=readNativeRootInventory(state)
        if err!=nil||inventory==(nativeRootInventory{}){return errors.Join(err,ErrCorrupt)}
        if err:=verifyNativeRootTransition(inventory,state,receipt,receipt.NativeWitnessSHA256);err!=nil{return err}
    }
    if records.VerifiedCustodyExclusionPolicy(receipt.Policy){
        stateDigest:=sha256.Sum256(state)
        if hex.EncodeToString(stateDigest[:])!=receipt.AfterStateSHA256{
            return errors.New("FI recovered custody state differs from signed after-state")
        }
    }
    return nil
}
