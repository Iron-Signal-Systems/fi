// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// ObservationInterval describes the independently collected, ordered current
// NTFS outcomes for an original segment. A zero-work interval requires the
// opaque policy proof; it cannot be represented by an empty outcome slice alone.
type ObservationInterval struct {
	Segment Segment
	Outcomes []PublishedNTFSObservation
	NoWork ObservationPublicationProof
}

type IndependentObservationGroupProof struct {
	intervals []publicationIntervalIdentity
	members []spool.ReleasedBatch
	evidenceSHA string
}

// VerifyIndependentObservationGroup verifies a single packed observation
// publication in one streaming data pass per batch. Native intervals remain
// separate. No slow observation or spool scan holds a source-engine lock.
func VerifyIndependentObservationGroup(ctx context.Context, intervals []ObservationInterval, batches []spool.FinalizedBatch) (IndependentObservationGroupProof, error) {
	var zero IndependentObservationGroupProof
	if ctx == nil || len(intervals) == 0 || len(intervals) > MaxPublicationGroupSegments || len(batches) > spool.MaxCheckpointReleaseMembers {
		return zero, errors.New("FI independent observation group bounds")
	}
	var ids []publicationIntervalIdentity
	var wanted []PublishedNTFSObservation
	evidence := sha256.New()
	for i, interval := range intervals {
		seg := interval.Segment
		if _, err := OriginalVolumeHeader(seg); err != nil { return zero, err }
		if i > 0 {
			prev := intervals[i-1].Segment.Batch
			if prev.NextUSN != seg.Batch.StartUSN || prev.ScopeID != seg.Batch.ScopeID || prev.JournalID != seg.Batch.JournalID || prev.VolumeIdentity != seg.Batch.VolumeIdentity {
				return zero, errors.New("FI observation group source discontinuity")
			}
		}
		id := publicationIdentity(seg)
		ids = append(ids, id)
		raw, _ := json.Marshal(id)
		evidence.Write(raw)
		if len(interval.Outcomes) == 0 {
			p := interval.NoWork
			if p.spoolPublished || p.sourceSHA != id.Digest || p.startUSN != id.Start || p.nextUSN != id.Next || !validObservationProof(p.receipt) {
				return zero, errors.New("FI observation interval missing verified no-work proof")
			}
			evidence.Write([]byte(p.receipt))
		} else {
			if interval.NoWork.receipt != "" { return zero, errors.New("FI conflicting observation decisions") }
			if len(interval.Outcomes) > MaxPublicationGroupRecords-len(wanted) { return zero, ErrCapacity }
			for _, outcome := range interval.Outcomes {
				if outcome.ScopeID == "" || outcome.Payload == nil { return zero, errors.New("FI invalid observation outcome") }
				// The actual Windows outcome has these original-source fields.
				// Reject a record assigned to another interval or root.
				raw, err := json.Marshal(outcome.Payload)
				if err != nil { return zero, err }
				var key struct {
					Scope string `json:"capture_scope_id"`
					Root string `json:"governed_scope_id"`
					Journal string `json:"journal_id"`
					Start string `json:"start_usn"`
					Next string `json:"next_usn"`
					Digest string `json:"source_batch_sha256"`
				}
				if err := json.Unmarshal(raw, &key); err != nil { return zero, err }
				if key.Scope != id.Scope || key.Root != outcome.ScopeID || key.Journal != id.Journal || key.Start != id.Start || key.Next != id.Next || key.Digest != id.Digest {
					return zero, errors.New("FI observation outcome escaped original interval")
				}
				evidence.Write(raw)
				wanted = append(wanted, PublishedNTFSObservation{ScopeID:outcome.ScopeID, Payload:json.RawMessage(raw)})
			}
		}
	}
	pos := 0
	seen := map[string]bool{}
	var members []spool.ReleasedBatch
	for _, batch := range batches {
		if err := ctx.Err(); err != nil { return zero, err }
		raw, err := readNativeProofFile(batch.ManifestPath, 1<<20)
		if err != nil { return zero, err }
		manifest, err := spool.DecodeManifest(bytes.NewReader(raw))
		if err != nil { return zero, err }
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		path := filepath.Join(filepath.Dir(batch.ManifestPath), manifest.DataFile)
		key := strings.ToLower(manifest.BatchID)
		if manifest != batch.Manifest || path != batch.DataPath || seen[key] || (batch.ManifestSHA256 != "" && digest != batch.ManifestSHA256) {
			return zero, errors.New("FI observation manifest changed or duplicated")
		}
		seen[key] = true
		file, err := os.Open(path)
		if err != nil { return zero, err }
		h := sha256.New()
		reader := bufio.NewReader(io.TeeReader(file,h))
		var size int64
		count := 0
		scanErr := func() error {
			for {
				if err := ctx.Err(); err != nil { return err }
				line, err := reader.ReadBytes('\n')
				if len(line) > 0 {
					if pos >= len(wanted) || count >= manifest.RecordCount || int64(len(line)) > manifest.DataBytes-size || line[len(line)-1] != '\n' {
						return errors.New("FI observation spool exceeds exact expected membership")
					}
					var r spool.Record
					if e := strictGroupJSON(line,&r); e != nil { return e }
					if r.Version != spool.RecordVersion || r.RecordKind != "USNSelectiveObservation" || r.ScopeID != wanted[pos].ScopeID || !bytes.Equal(r.Payload,wanted[pos].Payload.(json.RawMessage)) {
						return errors.New("FI observation spool outcome differs")
					}
					pos++; count++; size += int64(len(line))
				}
				if err == io.EOF { return nil }
				if err != nil { return err }
			}
		}()
		if err := errors.Join(scanErr,file.Close()); err != nil { return zero,err }
		if err := spool.VerifyManifestData(manifest,spool.DataInspection{DataBytes:size,DataSHA256:hex.EncodeToString(h.Sum(nil)),RecordCount:count}); err != nil { return zero,err }
		member,err := spool.ReleasedBatchReference(batch.ManifestPath,digest,manifest.DataSHA256,manifest.RecordCount)
		if err != nil { return zero,err }
		members = append(members,member)
	}
	if pos != len(wanted) { return zero,errors.New("FI observation spool incomplete") }
	return IndependentObservationGroupProof{intervals:ids,members:members,evidenceSHA:hex.EncodeToString(evidence.Sum(nil))},nil
}

const independentObservationReceiptVersion = "fi-independent-observation-group/1"

type independentObservationReceipt struct {
	Version string
	Intent groupIntent
	Members []spool.ReleasedBatch
	EvidenceSHA string
	SHA256 string
}

// IndependentObservationCheckpoint is exclusively owned by the governed
// collector. Neither constructor nor any method mutates the USN source.
// It accepts only complete committed groups and releases spool membership
// only after a durable local cursor transition.
type IndependentObservationCheckpoint struct {
	state, source string
	cursor Cursor
	capacity *capturecapacity.Authority
	capacityFailed bool
	cleanupBoundary string
	cleanupSHA256 string
 // A live committed group owns exactly one outstanding release. Startup
 // recovery uses the durable receipt; the live path never scans history.
 pendingRelease []spool.ReleasedBatch
 committedReader func(Cursor)([]Segment,error)
}

func OpenIndependentObservationCheckpoint(state,source string,anchor Cursor) (*IndependentObservationCheckpoint,error) {
 return openIndependentObservationCheckpoint(state,source,anchor,nil,true)
}

// Bounded runtime must use the original private checkpoint. Only an explicit
// fresh-install initializer may bootstrap it, never an ordinary service restart.
func OpenAccountedIndependentObservationCheckpoint(state,source string,anchor Cursor,a capturecapacity.Authority,bootstrap bool)(*IndependentObservationCheckpoint,error){
 if !a.Valid(){return nil,capturecapacity.ErrAuthority}
 return openIndependentObservationCheckpoint(state,source,anchor,&a,bootstrap)
}
func openIndependentObservationCheckpoint(state,source string,anchor Cursor,a *capturecapacity.Authority,bootstrap bool)(*IndependentObservationCheckpoint,error){
	if !filepath.IsAbs(state) || !filepath.IsAbs(source) { return nil,errors.New("FI observation checkpoint requires absolute paths") }
	// The caller provides the exact installed producer-private directory.
	// Reject equal or nested source/write namespaces in either direction.
	for _, pair := range [][2]string{{state,source},{source,state}} {
		rel,err := filepath.Rel(pair[0],pair[1])
		if err == nil && rel != ".." && !strings.HasPrefix(rel,".."+string(filepath.Separator)) { return nil,errors.New("FI observation state overlaps original source") }
	}
	if err := validateCursor(anchor); err != nil { return nil,err }
	l := &IndependentObservationCheckpoint{state:state,source:source,cursor:anchor,capacity:a}
 if a!=nil{
  // No implicit path creation outside the installer-owned namespace.
  for _,p:=range []string{state,source}{
   info,err:=os.Lstat(p)
   if err!=nil{return nil,err}
   if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return nil,ErrConflict}
  }
 }else if err := os.MkdirAll(state,0700); err != nil { return nil,err }
	path := filepath.Join(state,observationCursorName)
	cursor,err := readCursor(path)
	if errors.Is(err,os.ErrNotExist) {
		if !bootstrap{return nil,errors.New("FI independent observation checkpoint missing; fresh initialization required")}
		entries,e := os.ReadDir(state)
		if e != nil { return nil,e }
		if len(entries) != 0 { return nil,errors.New("FI missing observation cursor in nonempty private state") }
		if err := l.writeMetadata(path,mustJSON(anchor)); err != nil { return nil,err }
	} else if err != nil { return nil,err
	} else {
		a,_ := strconv.ParseUint(anchor.NextUSN,10,64)
		b,_ := strconv.ParseUint(cursor.NextUSN,10,64)
		if !sameIdentity(anchor,cursor) || b < a { return nil,ErrConflict }
		l.cursor=cursor
	}
	return l,nil
}

func (l *IndependentObservationCheckpoint) Cursor() Cursor { return l.cursor }

// BindCommittedGroupReader is a startup-only source selection hook for
// an independently admitted archive reader. All live and receipt-ahead
// checks use the same reader. It never changes the private cursor or
// release membership, and cannot replace a previously bound reader.
func(l *IndependentObservationCheckpoint)BindCommittedGroupReader(read func(Cursor)([]Segment,error))error{
 if l==nil||read==nil||l.committedReader!=nil||len(l.pendingRelease)!=0||l.capacityFailed{return ErrConflict}
 l.committedReader=read
 return nil
}
func(l *IndependentObservationCheckpoint)readCommittedGroup()([]Segment,error){
 if l.committedReader!=nil{return l.committedReader(l.cursor)}
 return ReadCommittedObservationGroup(l.source,l.cursor)
}

func(l *IndependentObservationCheckpoint) writeMetadata(path string,raw []byte)error{
 if l.capacityFailed{return capturecapacity.ErrAuthority}
 err:=writeAccountedUSNMetadata(path,raw,l.capacity)
 if errors.Is(err,capturecapacity.ErrAuthority){l.capacityFailed=true}
 return err
}
func (l *IndependentObservationCheckpoint) intentPath(start string) string { return filepath.Join(l.state,"observation-intent-"+segmentNameMust(start)) }
func (l *IndependentObservationCheckpoint) receiptPath(start string) string { return filepath.Join(l.state,"observation-receipt-"+segmentNameMust(start)) }

func (l *IndependentObservationCheckpoint) Next() ([]Segment,error) {
 if l.capacityFailed{return nil,capturecapacity.ErrAuthority}
 if len(l.pendingRelease)!=0{return nil,ErrReleasePending}
	if _,err:=os.Lstat(l.intentPath(l.cursor.NextUSN));err==nil { return nil,ErrAmbiguousObservation
	} else if !errors.Is(err,os.ErrNotExist) { return nil,err }
	return l.readCommittedGroup()
}

func (l *IndependentObservationCheckpoint) Begin(segments []Segment) error {
	actual,err:=l.Next()
	if err!=nil { return err }
	if len(actual)==0 || !reflect.DeepEqual(groupIDs(actual),groupIDs(segments)) { return ErrConflict }
	return writeExactGroupJSONWith(l.intentPath(l.cursor.NextUSN),groupIntent{Version:groupIntentVersion,Intervals:groupIDs(actual)},l.writeMetadata)
}

func validateIndependentObservationReceipt(r independentObservationReceipt,anchor Cursor) error {
	if r.Version!=independentObservationReceiptVersion || !validCaptureSHA256(r.EvidenceSHA) || len(r.Members)>spool.MaxCheckpointReleaseMembers { return ErrCorrupt }
	if err:=validateGroupIntent(r.Intent,anchor);err!=nil { return err }
	seen:=map[string]bool{}
	for _,m:=range r.Members {
		ref,err:=spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,m.DataSHA256,m.RecordCount)
		key:=strings.ToLower(m.BatchID)
		if err!=nil || ref!=m || seen[key] { return ErrCorrupt }
		seen[key]=true
	}
	digest:=r.SHA256;r.SHA256=""
	raw,err:=json.Marshal(r);if err!=nil{return err}
	sum:=sha256.Sum256(raw)
	if hex.EncodeToString(sum[:])!=digest { return ErrCorrupt }
	return nil
}

func (l *IndependentObservationCheckpoint) Commit(p IndependentObservationGroupProof) error {
 if l.capacityFailed{return capturecapacity.ErrAuthority}
 if len(l.pendingRelease)!=0{return ErrReleasePending}
	var intent groupIntent
	if err:=readGroupJSON(l.intentPath(l.cursor.NextUSN),&intent);err!=nil { return err }
	if !reflect.DeepEqual(intent.Intervals,p.intervals) { return ErrConflict }
	r:=independentObservationReceipt{Version:independentObservationReceiptVersion,Intent:intent,Members:p.members,EvidenceSHA:p.evidenceSHA}
	raw,err:=json.Marshal(r);if err!=nil{return err}
	sum:=sha256.Sum256(raw);r.SHA256=hex.EncodeToString(sum[:])
	if err:=validateIndependentObservationReceipt(r,l.cursor);err!=nil{return err}
	if err:=writeExactGroupJSONWith(l.receiptPath(l.cursor.NextUSN),r,l.writeMetadata);err!=nil{return err}
	return l.advance(r)
}

// CommitAndRelease is the normal live path. The owning collector must retry
// release recovery before admitting more work if this returns ErrReleasePending.
// The common sender cannot see a batch until the private cursor is durable.
func (l *IndependentObservationCheckpoint) CommitAndRelease(p IndependentObservationGroupProof, publish func([]spool.ReleasedBatch)error) error {
	if publish==nil {return errors.New("FI observation release publisher required")}
	if err:=l.Commit(p);err!=nil{return err}
	l.pendingRelease=append([]spool.ReleasedBatch(nil),p.members...)
 if err:=l.RetryPendingRelease(publish);err!=nil{return fmt.Errorf("%w: %w",ErrReleasePending,err)}
 return nil
}

// RetryPendingRelease retries only the current in-memory committed group.
// The receipt/cursor is already durable. No new intent, observation work,
// or scan of historical receipts is needed. A restart still reconstructs
// release obligations using RecoverAndRelease.
func(l *IndependentObservationCheckpoint)RetryPendingRelease(publish func([]spool.ReleasedBatch)error)error{
 if l.capacityFailed{return capturecapacity.ErrAuthority}
 if publish==nil{return errors.New("FI observation release publisher required")}
 if len(l.pendingRelease)==0{return nil}
 if err:=publish(append([]spool.ReleasedBatch(nil),l.pendingRelease...));err!=nil{return err}
 l.pendingRelease=nil
 return nil
}

func (l *IndependentObservationCheckpoint) advance(r independentObservationReceipt) error {
	next:=l.cursor;next.NextUSN=r.Intent.Intervals[len(r.Intent.Intervals)-1].Next
	if err:=l.writeMetadata(filepath.Join(l.state,observationCursorName),mustJSON(next));err!=nil{return err}
	l.cursor=next
	return nil
}

// RecoverAndRelease is called before new work. A receipt can repair a
// cursor interrupted after receipt persistence. Intent-only publication
// remains fail-closed. Replay never needs active spool paths that sender
// may have retired. A release error prevents advancing to new work.
func (l *IndependentObservationCheckpoint) RecoverAndRelease(publish func([]spool.ReleasedBatch)error) error {
 if l.capacityFailed{return capturecapacity.ErrAuthority}
	if publish==nil {return errors.New("FI observation release publisher required")}
 if len(l.pendingRelease)!=0{
  if err:=l.RetryPendingRelease(publish);err!=nil{return fmt.Errorf("%w: %w",ErrReleasePending,err)}
  return nil
 }
	for {
		var r independentObservationReceipt
		err:=readGroupJSON(l.receiptPath(l.cursor.NextUSN),&r)
		if errors.Is(err,os.ErrNotExist){break}
		if err!=nil{return err}
		if err:=validateIndependentObservationReceipt(r,l.cursor);err!=nil{return err}
		var intent groupIntent
		if err:=readGroupJSON(l.intentPath(l.cursor.NextUSN),&intent);err!=nil{return err}
		if !reflect.DeepEqual(intent,r.Intent){return ErrCorrupt}
		actual,err:=l.readCommittedGroup()
		if err!=nil{return err}
		if !reflect.DeepEqual(groupIDs(actual),intent.Intervals){return ErrCorrupt}
		if err:=l.advance(r);err!=nil{return err}
	}
	entries,err:=os.ReadDir(l.state);if err!=nil{return err}
	boundary,_:=strconv.ParseUint(l.cursor.NextUSN,10,64)
	for _,e:=range entries{
		if !strings.HasPrefix(e.Name(),"observation-receipt-batch-"){continue}
		var r independentObservationReceipt
		if err:=readGroupJSON(filepath.Join(l.state,e.Name()),&r);err!=nil{return err}
		if len(r.Intent.Intervals)==0{return ErrCorrupt}
		anchor:=l.cursor;anchor.NextUSN=r.Intent.Intervals[0].Start
		if e.Name()!=filepath.Base(l.receiptPath(anchor.NextUSN)){return ErrCorrupt}
		if err:=validateIndependentObservationReceipt(r,anchor);err!=nil{return err}
		var intent groupIntent
		if err:=readGroupJSON(l.intentPath(anchor.NextUSN),&intent);err!=nil{return err}
		if !reflect.DeepEqual(intent,r.Intent){return ErrCorrupt}
		end,_:=strconv.ParseUint(r.Intent.Intervals[len(r.Intent.Intervals)-1].Next,10,64)
		if end>boundary{return fmt.Errorf("%w: observation release beyond private cursor",ErrCorrupt)}
		if l.cleanupBoundary!=""&&cursorAtOrBefore(r.Intent.Intervals[len(r.Intent.Intervals)-1].Next,l.cleanupBoundary){continue}
		if len(r.Members)>0{if err:=publish(r.Members);err!=nil{return fmt.Errorf("%w: %w",ErrReleasePending,err)}}
	}
	return nil
}


// AdoptCompletedWorkingCleanup is called by the single observation owner
// with a native authority-admitted completed checkpoint. It never advances
// the observation cursor, and suppresses only already-transferred releases.
func(l *IndependentObservationCheckpoint)AdoptCompletedWorkingCleanup(r BoundedRetirementRecord)error{
 if l==nil||l.capacity==nil{return ErrRetentionNotAuthorized}
 if err:=VerifyObservationRetirementBoundary(l.cursor,r);err!=nil{return err}
 s,err:=boundedRetirementStore(l.source)
 if err!=nil{return err}
 if err:=validateBoundedRetirement(s,r,false);err!=nil{return err}
 if len(s.boundedOriginal.MonitoredRoots)<2{return ErrConflict}
 if err:=VerifyBoundedObservationSeed(l.state,*s.boundedOriginal);err!=nil{return err}
 if l.cleanupBoundary!=""{
  if !cursorAtOrBefore(l.cleanupBoundary,r.After().NextUSN){return ErrConflict}
  if l.cleanupBoundary==r.After().NextUSN{
   if l.cleanupSHA256!=r.SHA256{return ErrConflict}
   return nil
  }
 }
 remaining,err:=RemainingBoundedRetirementFiles(l.source,r)
 if err!=nil||len(remaining)!=0{return errors.Join(err,ErrRetentionNotAuthorized)}
 l.cleanupBoundary=r.After().NextUSN
 l.cleanupSHA256=r.SHA256
 return nil
}


// PublishAccountedGroup uses the installed lane's existing reservation
// authority for the entire publication. The observation owner remains
// single-threaded; baseline publication on the same lane competes only
// at admission, never for a second reservation after an intent.
func(l *IndependentObservationCheckpoint) PublishAccountedGroup(ctx context.Context,dir string,collector spool.CollectorIdentity,intervals []ObservationInterval)error{
 if l==nil||l.capacity==nil||!l.capacity.Valid()||ctx==nil||len(intervals)==0||len(intervals)>MaxPublicationGroupSegments{return capturecapacity.ErrAuthority}
 var group []Segment
 var records []spool.ReplayRecord
 for _,interval:=range intervals{
  group=append(group,interval.Segment)
  for _,outcome:=range interval.Outcomes{
   if len(records)>=MaxPublicationGroupRecords{return ErrCapacity}
   raw,err:=json.Marshal(outcome.Payload)
   if err!=nil{return err}
   records=append(records,spool.ReplayRecord{Kind:"USNSelectiveObservation",ScopeID:outcome.ScopeID,Payload:raw})
  }
 }
 checkpointBound:=func(batchCount int)(uint64,error){
  return observationCheckpointReservationBound(l.cursor,group,batchCount)
 }
 original:=l.capacity
 withMetadata:=func(a capturecapacity.Authority,run func()error)error{
  l.capacity=&a
  defer func(){l.capacity=original}()
  return run()
 }
 began:=false
 err:=spool.PublishReservedGroupTransactionForSpool(ctx,dir,collector,records,checkpointBound,func(a capturecapacity.Authority)error{
  return withMetadata(a,func()error{
   if err:=l.Begin(group);err!=nil{return err}
   began=true
   return nil
  })
 },func(batches []spool.FinalizedBatch,a capturecapacity.Authority,release func([]spool.ReleasedBatch)error)error{
  proof,err:=VerifyIndependentObservationGroup(context.WithoutCancel(ctx),intervals,batches)
  if err!=nil{return err}
  return withMetadata(a,func()error{return l.CommitAndRelease(proof,release)})
 })
 if err!=nil&&began&&!errors.Is(err,ErrReleasePending){return errors.Join(ErrAmbiguousObservation,err)}
 return err
}


// Size the actual intent and successor cursor plus a conservative receipt
// using the planned number of batches. Never reserve the maximum receipt
// file for every group, especially the frequent no-work intervals.
func observationCheckpointReservationBound(cursor Cursor,group []Segment,batchCount int)(uint64,error){
 if len(group)==0||len(group)>MaxPublicationGroupSegments{return 0,ErrCapacity}
 intent:=groupIntent{Version:groupIntentVersion,Intervals:groupIDs(group)}
 raw,err:=json.Marshal(intent)
 if err!=nil{return 0,err}
 if len(raw)>maxGroupCheckpointBytes{return 0,ErrCapacity}
 members,err:=spool.ReleaseMembershipBytesBound(batchCount)
 if err!=nil{return 0,err}
 receipt,err:=json.Marshal(independentObservationReceipt{Version:independentObservationReceiptVersion,Intent:intent,EvidenceSHA:strings.Repeat("a",64),SHA256:strings.Repeat("a",64)})
 if err!=nil{return 0,err}
 receiptBound:=uint64(len(receipt))+members
 if receiptBound>maxGroupCheckpointBytes{return 0,ErrCapacity}
 cursor.NextUSN=group[len(group)-1].Batch.NextUSN
 return uint64(len(raw)+len(mustJSON(cursor)))+receiptBound,nil
}

// VerifyBoundedObservationRecovery is a read-only admission check for the
// stopped observation owner. No cursor advancement, release, deletion or
// capacity reservation is performed by the storage authority. The resumed
// producer remains responsible for replaying committed receipts.
// Caller excludes source retirement and mutation of observation state.
func VerifyBoundedObservationRecovery(ctx context.Context,state,source string,seed BoundedSourceSeed,floor *BoundedRetirementRecord)error{
 return VerifyBoundedObservationRecoveryWithReader(ctx,state,source,seed,floor,nil)
}

// VerifyBoundedObservationRecoveryWithReader uses the authority-admitted
// exact source selector for receipt-ahead recovery and history readback.
// The authority must retain its exclusive cleanup lease. This path
// never advances the actual producer cursor or releases any spool member.
func VerifyBoundedObservationRecoveryWithReader(ctx context.Context,state,source string,seed BoundedSourceSeed,floor *BoundedRetirementRecord,input *ObservationInputReader)error{
 return verifyBoundedObservationRecovery(ctx,state,source,seed,floor,input,nil)
}

// VerifyBoundedObservationRecoveryAtArchiveFloor is the shared-storage
// stopped-service check. Only the authority can supply the compact floor.
func VerifyBoundedObservationRecoveryAtArchiveFloor(ctx context.Context,state,source string,seed BoundedSourceSeed,input *ObservationInputReader,archive *ObservationArchiveRetirement)error{
 return verifyBoundedObservationRecovery(ctx,state,source,seed,nil,input,archive)
}
func verifyBoundedObservationRecovery(ctx context.Context,state,source string,seed BoundedSourceSeed,floor *BoundedRetirementRecord,input *ObservationInputReader,archive *ObservationArchiveRetirement)error{
 if ctx==nil||!filepath.IsAbs(source)||filepath.Base(source)!=seed.Source.ScopeID||state==source{return ErrConflict}
 if err:=VerifyBoundedObservationSeed(state,seed);err!=nil{return err}
 cursor,err:=readCursor(filepath.Join(state,observationCursorName))
 if err!=nil{return err}
 if !sameIdentity(seed.Source,cursor)||!cursorAtOrBefore(seed.Source.NextUSN,cursor.NextUSN){return ErrConflict}
 if floor!=nil{if err:=VerifyObservationRetirementBoundary(cursor,*floor);err!=nil{return err}}
 if archive!=nil{
  if floor!=nil||input==nil{return ErrConflict}
  if err:=ValidateObservationArchiveRetirement(*archive,seed.Source);err!=nil{return err}
  if !cursorAtOrBefore(archive.Archive.After.NextUSN,cursor.NextUSN){return ErrConflict}
 }
 processed,err:=readCursor(filepath.Join(source,processedName))
 if err!=nil{return err}
 if !sameIdentity(cursor,processed)||!cursorAtOrBefore(cursor.NextUSN,processed.NextUSN){return ErrConflict}
 // Simulate the exact receipt-ahead recovery without writing the cursor.
 // An intent without a durable receipt is ambiguous, not a reset request.
 l:=IndependentObservationCheckpoint{state:state,source:source,cursor:cursor}
 if input!=nil{if err:=l.BindCommittedGroupReader(input.Next);err!=nil{return err}}
 for {
  if err:=ctx.Err();err!=nil{return err}
  var r independentObservationReceipt
  err:=readGroupJSON(l.receiptPath(l.cursor.NextUSN),&r)
  if errors.Is(err,os.ErrNotExist){
   if _,err:=os.Lstat(l.intentPath(l.cursor.NextUSN));err==nil{return ErrAmbiguousObservation}else if !errors.Is(err,os.ErrNotExist){return err}
   if input!=nil{
    if archive!=nil{
     _,err:=OpenObservationHistoryAtCursor(ctx,source,seed.Source,l.cursor,&archive.History,input)
     return err
    }
    _,err:=OpenBoundedObservationHistoryAtCursor(ctx,source,seed,l.cursor,floor,input)
    return err
   }
   return nil
  }
  if err!=nil{return err}
  if err:=validateIndependentObservationReceipt(r,l.cursor);err!=nil{return err}
  var intent groupIntent
  if err:=readGroupJSON(l.intentPath(l.cursor.NextUSN),&intent);err!=nil{return err}
  if !reflect.DeepEqual(intent,r.Intent){return ErrCorrupt}
  actual,err:=l.readCommittedGroup()
  if err!=nil{return err}
  if !reflect.DeepEqual(groupIDs(actual),intent.Intervals){return ErrCorrupt}
  l.cursor.NextUSN=r.Intent.Intervals[len(r.Intent.Intervals)-1].Next
 }
}
