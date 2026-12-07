// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package securityevent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
	"github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const captureProcessingVersion = "fi-security-capture-processing/1"
const captureProcessingLimit = 8 << 20

type captureProcessingCheckpoint struct {
	Version string
	AnchorSHA256 string
	Cursor securitycapture.Cursor
}

type captureProcessingTransaction struct {
	Version string
	Before, After captureProcessingCheckpoint
	Members []spool.ReleasedBatch
	Selected int
	GroupSegments int `json:",omitempty"`
}

// CaptureProcessor is owned by ONE processing lane. Capture may continue
// concurrently. The caller must establish native private directory ownership
// and a single processing owner before opening it. Raw capture is never
// deleted here. A durable processing checkpoint is committed before sender
// release, and the pending transaction fences admission until release succeeds.
type CaptureProcessor struct {
	store *securitycapture.Store
	path string
	current captureProcessingCheckpoint
	release func([]spool.ReleasedBatch) error
	verified bool
	lane *spool.AccountedLane
	capacity *capturecapacity.Authority
 continuity *capturecapacity.Authority
 processingBudget uint64
 publicationAge time.Duration
 publicationWindow securitycapture.PublicationWindow
}

// OpenCaptureProcessor requires explicit bootstrap authority if the processing
// checkpoint is absent. An existing pending transaction is never discarded.
// release must durably and idempotently publish exact verified membership.
func OpenCaptureProcessor(store *securitycapture.Store, path string, bootstrap bool,
	release func([]spool.ReleasedBatch) error) (*CaptureProcessor, error) {
	return openCaptureProcessor(store,path,bootstrap,release,false)
}

func openCaptureProcessor(store *securitycapture.Store,path string,bootstrap bool,
	release func([]spool.ReleasedBatch)error,verified bool)(*CaptureProcessor,error){
 return openBoundCaptureProcessor(store,path,bootstrap,release,verified,nil,nil,nil)
}

func openBoundCaptureProcessor(store *securitycapture.Store,path string,bootstrap bool,release func([]spool.ReleasedBatch)error,verified bool,lane *spool.AccountedLane,capacity,continuity *capturecapacity.Authority)(*CaptureProcessor,error){
	if store == nil || !filepath.IsAbs(path) || release == nil {
		return nil, errors.New("Security processing requires owned checkpoint and release authority")
	}
	p := &CaptureProcessor{store: store, path: path, release: release, verified:verified,lane:lane,capacity:capacity,continuity:continuity}
	err := readCaptureProcessing(path, &p.current)
	if errors.Is(err, os.ErrNotExist) {
		if _, pendingErr := os.Lstat(p.pending()); !errors.Is(pendingErr, os.ErrNotExist) {
			return nil, errors.New("Security processing checkpoint missing with pending transaction")
		}
		if _,stageErr:=os.Lstat(p.stagePath());!errors.Is(stageErr,os.ErrNotExist){
			return nil,errors.New("Security processing checkpoint missing with frozen preparation")
		}
		if _,groupErr:=os.Lstat(p.groupStagePath());!errors.Is(groupErr,os.ErrNotExist){
			return nil,errors.New("Security processing checkpoint missing with frozen group")
		}
		if !bootstrap {
			return nil, errors.New("Security processing checkpoint missing; explicit bootstrap required")
		}
		initial := store.InitialCursor()
		p.current = captureProcessingCheckpoint{captureProcessingVersion, initial.SHA256, initial}
		if err := p.writeProcessing(path,p.current,captureProcessingLimit); err != nil { return nil, err }
	} else if err != nil { return nil, err }
	if err := p.validateCheckpoint(p.current); err != nil { return nil, err }
	if err := p.recover(); err != nil { return nil, err }
	return p, nil
}

func (p *CaptureProcessor) pending() string { return p.path + ".pending" }

func (p *CaptureProcessor) Cursor() securitycapture.Cursor { return p.current.Cursor }

func (p *CaptureProcessor) validateCheckpoint(c captureProcessingCheckpoint) error {
	if c.Version != captureProcessingVersion || c.AnchorSHA256 != p.store.InitialCursor().SHA256 {
		return errors.New("Security processing anchor differs")
	}
	_, _, _, err := p.store.ReadNext(c.Cursor)
	return err
}

func readCaptureProcessing(path string, v any) error {
	return readCaptureProcessingBounded(path,v,captureProcessingLimit)
}

func readCaptureProcessingBounded(path string,v any,limit int64)error{
	info, err := os.Lstat(path)
	if err != nil { return err }
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return errors.New("invalid bounded Security processing object")
	}
	f, err := os.Open(path)
	if err != nil { return err }
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) { return errors.New("Security processing object changed") }
	d := json.NewDecoder(io.LimitReader(f, limit))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil { return err }
	if err := d.Decode(new(any)); err != io.EOF { return errors.New("trailing Security processing data") }
	return nil
}

func writeCaptureProcessing(path string, v any) error {
	return writeCaptureProcessingBounded(path,v,captureProcessingLimit)
}

func writeCaptureProcessingBounded(path string,v any,limit int)error{
	raw, err := json.Marshal(v)
	if err != nil { return err }
	return writeCaptureProcessingBytes(path,raw,limit)
}

func writeCaptureProcessingBytes(path string,raw []byte,limit int)error{
	if len(raw)==0||len(raw) > limit { return errors.New("Security processing object too large") }
	prefix:=".fi-security-processing-"
	if ficustody.IsSecurityContinuityName(filepath.Base(path)){prefix=ficustody.SecurityContinuityTempPrefix}
	f, err := os.CreateTemp(filepath.Dir(path), prefix)
	if err != nil { return err }
	defer os.Remove(f.Name())
	n, err := f.Write(raw)
	if err != nil || n != len(raw) {
		_ = f.Close()
		return errors.Join(err, io.ErrShortWrite)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil { return err }
	return replaceCheckpoint(f.Name(), path)
}

func (p *CaptureProcessor) validateTransaction(t captureProcessingTransaction) error {
	if err:=p.validateTransactionMembership(t);err!=nil{return err}
	n:=t.GroupSegments
	if n==0{n=1}
	cursor:=t.Before.Cursor
	count:=0
	for i:=0;i<n;i++{
		seg,next,ok,err:=p.store.ReadNext(cursor)
		if err!=nil{return err}
		if !ok{return errors.New("Security processing transaction exceeds raw source")}
		count+=len(seg.Batch.Events)
		cursor=next
	}
	if cursor!=t.After.Cursor||t.Selected<0||t.Selected>count{
		return errors.New("Security processing transaction differs from exact raw group")
	}
	return nil
}

// Structural authority and member validation is shared with frozen-group
// recovery. The latter independently verifies each exact raw segment,
// cursor and replay membership; do not read the same raw chain twice.
func (p *CaptureProcessor) validateTransactionMembership(t captureProcessingTransaction) error {
	if t.Version != captureProcessingVersion || t.Before.Version != captureProcessingVersion ||
		t.After.Version != captureProcessingVersion ||
		t.Before.AnchorSHA256 != p.store.InitialCursor().SHA256 ||
		t.After.AnchorSHA256 != t.Before.AnchorSHA256 {
		return errors.New("Security processing transaction authority differs")
	}
	n:=t.GroupSegments
	if n==0{n=1}
	if n<1||n>maxCapturedGroupSegments||(t.GroupSegments!=0&&!p.verified){
		return errors.New("invalid Security transaction group authority")
	}
	if t.Selected<0 { return errors.New("invalid Security selected count") }
	if len(t.Members) == 0 || len(t.Members) > spool.MaxCheckpointReleaseMembers {
		return errors.New("Security processing transaction missing verified membership")
	}
	seen := make(map[string]bool, len(t.Members))
	total := uint64(0)
	for _, m := range t.Members {
		ref, err := spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",
			m.ManifestSHA256, m.DataSHA256, m.RecordCount)
		key := strings.ToLower(m.BatchID)
		if err != nil || ref != m || seen[key] {
			return errors.New("invalid or duplicate Security processing release member")
		}
		seen[key] = true
		if uint64(m.RecordCount) > ^uint64(0)-total {
			return errors.New("Security processing release count overflow")
		}
		total += uint64(m.RecordCount)
	}
	// Every captured segment needs coverage evidence, even with no selected
	// file events. The staging adapter validates the exact record contents.
	if total != uint64(t.Selected)+1 {
		return errors.New("Security processing release lacks selected events or coverage")
	}
	return nil
}

func (p *CaptureProcessor) recover() error {
	var t captureProcessingTransaction
	err := readCaptureProcessing(p.pending(), &t)
	if errors.Is(err, os.ErrNotExist) { return nil }
	if err != nil { return err }
	if p.verified && t.GroupSegments!=0 {
		if err:=p.validateTransactionMembership(t);err!=nil{return err}
		if err:=p.verifyFrozenGroupRelease(t);err!=nil{return err}
	} else {
		if err:=p.validateTransaction(t);err!=nil{return err}
		if p.verified {
			if err:=p.verifyFrozenRelease(t);err!=nil{return err}
		}
	}
	switch p.current {
	case t.Before:
		if err := p.writeProcessing(p.path,t.After,captureProcessingLimit); err != nil { return err }
		p.current = t.After
	case t.After:
	default:
		return errors.New("Security processing checkpoint differs from pending transaction")
	}
	// An exact retention receipt proves release completed on the earlier
	// attempt. In bounded mode the authority may not yet have removed
	// pending/group. Do not recreate a release already claimed by sender.
	if p.capacity!=nil&&p.verified{
		if _,err:=os.Lstat(p.retentionPath(t.After.Cursor.Sequence));err==nil{
			// Re-derive the receipt from the exact verified transaction.
			// Existing receipt comparison is read-only and fails closed.
			return p.persistRetentionReceipt(t)
		}else if !errors.Is(err,os.ErrNotExist){return err}
	}
	if err := p.release(append([]spool.ReleasedBatch(nil), t.Members...)); err != nil { return err }
	// Preserve exact checkpoint membership before retiring the pending
	// transaction and frozen preparation. This is producer-side provenance,
	// not a sender custody or raw deletion authorization.
	if p.verified {
		if err := p.persistRetentionReceipt(t); err != nil { return err }
	}
	// In bounded mode the authority measures and retires this completed
	// transaction and its frozen preparation together. Do not lose the
	// accounting footprint by unlinking the file in the producer.
	if p.capacity!=nil{return nil}
	return os.Remove(p.pending())
}

// StageCapturedSecurity must prepare or recover the SAME verified spool
// membership for the raw segment identity. It must include coverage, validate
// exact contents and never release membership itself. The adapter must be
// idempotent across a crash between spool finalization and pending persistence.
// This seam is not a native spool adapter or a service activation.
type StageCapturedSecurity func(context.Context, PreparedSecuritySegment) ([]spool.ReleasedBatch, error)

// ProcessNext parses one bounded immutable segment with adaptive workers.
// It never admits a later segment while an earlier release is pending.
func (p *CaptureProcessor) ProcessNext(ctx context.Context, controller *adaptivework.Controller,
	sample adaptivework.Sample, scopes []GovernedScope, stage StageCapturedSecurity) (bool, error) {
	if ctx == nil || stage == nil { return false, errors.New("Security processing requires context and verified staging") }
	if err := ctx.Err(); err != nil { return false, err }
	// Recover even when the previous attempt failed after committing the
	// checkpoint. Re-read disk in case a write returned an ambiguous error.
	if err := readCaptureProcessing(p.path, &p.current); err != nil { return false, err }
	if err := p.validateCheckpoint(p.current); err != nil { return false, err }
	if err := p.recover(); err != nil { return false, err }
	if p.capacity!=nil{
		if _,err:=os.Lstat(p.pending());err==nil{return false,nil}else if !errors.Is(err,os.ErrNotExist){return false,err}
	}
	if _,err:=os.Lstat(p.groupStagePath());!errors.Is(err,os.ErrNotExist){
		return false,errors.New("Security single-segment processing cannot adopt frozen group")
	}
	seg, next, ok, err := p.store.ReadNext(p.current.Cursor)
	if err != nil || !ok { return false, err }
	prepared, err := PrepareCapturedSecuritySegment(ctx, controller, sample, seg, scopes)
	if err != nil { return false, err }
	members, err := stage(ctx, prepared)
	if err != nil { return false, err }
	if err := ctx.Err(); err != nil { return false, err }
	t := captureProcessingTransaction{
		Version: captureProcessingVersion, Before: p.current,
		After: captureProcessingCheckpoint{captureProcessingVersion, p.current.AnchorSHA256, next},
		Members: append([]spool.ReleasedBatch(nil), members...), Selected: len(prepared.Selected),
	}
	if err := p.validateTransaction(t); err != nil { return false, err }
	if _, err := os.Lstat(p.pending()); !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("Security processing pending path not absent: %v", err)
	}
	if err := p.writeProcessing(p.pending(),t,captureProcessingLimit); err != nil { return false, err }
	if err := p.recover(); err != nil { return false, err }
	return true, nil
}

// writeProcessing reserves the complete temporary replacement before
// allocation. Only positive retained growth is settled; shrink and
// retired metadata stay charged until a verified credit policy exists.
func(p *CaptureProcessor) writeProcessing(path string,v any,limit int)error{
 return p.writeProcessingWith(path,v,limit,p.capacity)
}
func(p *CaptureProcessor) writeProcessingWith(path string,v any,limit int,payload *capturecapacity.Authority)error{
 if p.capacity==nil{return writeCaptureProcessingBounded(path,v,limit)}
 a:=payload
 if p.continuity!=nil&&ficustody.IsSecurityContinuityFile(filepath.Dir(p.path),path){a=p.continuity}
 raw,err:=json.Marshal(v)
 if err!=nil{return err}
 if len(raw)==0||len(raw)>limit{return errors.New("Security processing object too large")}
 var prior uint64
 if info,err:=os.Lstat(path);err==nil{
  if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>int64(limit){return capturecapacity.ErrAuthority}
  prior=uint64(info.Size())
 }else if !errors.Is(err,os.ErrNotExist){return err}
 n:=uint64(len(raw))
 finish,err:=a.Begin(n)
 if err!=nil{return err}
 // On any ambiguous write, preserve the reservation and stop admission.
 // Never credit a replacement based on an inferred byte count.
 if err:=writeCaptureProcessingBytes(path,raw,limit);err!=nil{return a.Fail(err)}
 info,err:=os.Lstat(path)
 if err!=nil||!info.Mode().IsRegular()||info.Size()!=int64(n){return a.Fail(errors.Join(err,errors.New("Security processing replacement readback length differs")))}
 var growth uint64
 if n>prior{growth=n-prior}
 if err:=finish(growth);err!=nil{return a.Fail(err)}
 return nil
}
func(p *CaptureProcessor) replayLimits()(spool.ReplayLimits,error){
 if p.lane!=nil{return p.lane.ReplayLimits(),nil}
 return spool.ConfiguredReplayLimits()
}
func(p *CaptureProcessor) publishReplay(ctx context.Context,g spool.ReplayGroup)([]spool.ReleasedBatch,error){
 if p.lane!=nil{return p.lane.PublishReplay(ctx,g)}
 return spool.PublishReplayGroup(ctx,g)
}
