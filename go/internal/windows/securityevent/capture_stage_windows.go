// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package securityevent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const capturedStageVersion = "fi-security-captured-stage/1"
const capturedStageLimit = 128 << 20

// Frozen before any batch is published. The coverage observation is an
// observation at its original time, not proof of continuous historical
// coverage. Retries do not resample it or invent new evidence identities.
type capturedStage struct {
	Version string
	Prepared PreparedSecuritySegment
	Coverage records.WindowsSecurityCoverageObservation
	ScopeID string
	WrittenAt string
	Collector spool.CollectorIdentity
	Limits spool.ReplayLimits
}

func (p *CaptureProcessor) stagePath()string{return p.path+".stage"}

// OpenVerifiedCaptureProcessor binds the production checkpoint release to
// the admitted independent producer policy. Native role and ACL admission
// remain the service owner's responsibility.
func OpenVerifiedCaptureProcessor(store *securitycapture.Store,path string,bootstrap bool)(*CaptureProcessor,error){
	if _,err:=spool.ConfiguredReplayLimits();err!=nil{return nil,err}
	return openCaptureProcessor(store,path,bootstrap,spool.ConfiguredCheckpointRelease,true)
}

func (v capturedStage) replayGroup()(spool.ReplayGroup,error){
	pr:=v.Prepared
	if v.Version!=capturedStageVersion||pr.Sequence==0||len(pr.RawSHA256)!=64||
		strings.ToLower(pr.RawSHA256)!=pr.RawSHA256||pr.BookmarkXML==""||
		pr.SourceMatchingEvents<1||pr.SourceMatchingEvents>securitycapture.MaxEvents||
		pr.IgnoredEvents<0||len(pr.Selected)+pr.IgnoredEvents!=pr.SourceMatchingEvents||
		v.ScopeID==""{
		return spool.ReplayGroup{},errors.New("invalid frozen Security preparation")
	}
	if _,err:=hex.DecodeString(pr.RawSHA256);err!=nil{return spool.ReplayGroup{},err}
	if err:=records.ValidateWindowsSecurityCoverageObservation(v.Coverage);err!=nil{return spool.ReplayGroup{},err}
	g:=spool.ReplayGroup{Key:pr.RawSHA256,WrittenAt:v.WrittenAt,Collector:v.Collector,Limits:v.Limits}
	appendRecord:=func(kind string,payload any)error{
		raw,err:=json.Marshal(payload)
		if err!=nil{return err}
		g.Records=append(g.Records,spool.ReplayRecord{Kind:kind,ScopeID:v.ScopeID,Payload:raw})
		return nil
	}
	if err:=appendRecord("WindowsSecurityCoverage",v.Coverage);err!=nil{return spool.ReplayGroup{},err}
	for _,event:=range pr.Selected{
		if err:=records.ValidateWindowsSecurityEventObservation(event);err!=nil{return spool.ReplayGroup{},err}
		if err:=appendRecord("WindowsSecurityEvent",event);err!=nil{return spool.ReplayGroup{},err}
	}
	return g,nil
}

func (p *CaptureProcessor) loadStage()(capturedStage,error){
	var v capturedStage
	err:=readCaptureProcessingBounded(p.stagePath(),&v,capturedStageLimit)
	return v,err
}

// Retire only an exact stage whose checkpoint is already committed and
// whose pending release transaction is absent. This does not prune raw
// capture. A mismatched or ahead stage is retained for recovery.
func (p *CaptureProcessor) clearCompletedStage()error{
	v,err:=p.loadStage()
	if errors.Is(err,os.ErrNotExist){return nil}
	if err!=nil{return err}
	if v.Prepared.Sequence>p.current.Cursor.Sequence{return nil}
	if v.Version!=capturedStageVersion||
		v.Prepared.Sequence!=p.current.Cursor.Sequence||
		v.Prepared.RawSHA256!=p.current.Cursor.SHA256||
		v.Prepared.BookmarkXML!=p.current.Cursor.BookmarkXML{
		return errors.New("frozen Security stage does not match completed checkpoint")
	}
	if p.capacity!=nil{return ficustody.ErrWorkingCapacity}
	if _,err:=os.Lstat(p.pending());!errors.Is(err,os.ErrNotExist){
		return errors.New("Security stage release not yet completed")
	}
	return os.Remove(p.stagePath())
}

func (p *CaptureProcessor) freezeStage(ctx context.Context,prepared PreparedSecuritySegment,
	scopeID string,collector spool.CollectorIdentity,limits spool.ReplayLimits,
	coverage func(context.Context)(records.WindowsSecurityCoverageObservation,error))(spool.ReplayGroup,error){
	if err:=p.clearCompletedStage();err!=nil{return spool.ReplayGroup{},err}
	if prepared.Sequence!=p.current.Cursor.Sequence+1{return spool.ReplayGroup{},errors.New("Security stage is not next checkpoint")}
	v,err:=p.loadStage()
	if errors.Is(err,os.ErrNotExist){
		observation,err:=coverage(ctx)
		if err!=nil{return spool.ReplayGroup{},err}
		v=capturedStage{Version:capturedStageVersion,Prepared:prepared,Coverage:observation,
			ScopeID:scopeID,WrittenAt:formatCanonicalTime(time.Now()),Collector:collector,Limits:limits}
		g,err:=v.replayGroup()
		if err!=nil{return spool.ReplayGroup{},err}
		// Validate all batch and record bounds before committing intent.
		if _,err:=spool.ReplayGroupMembership(g);err!=nil{return spool.ReplayGroup{},err}
		if err:=ctx.Err();err!=nil{return spool.ReplayGroup{},err}
		if err:=p.writeProcessing(p.stagePath(),v,capturedStageLimit);err!=nil{return spool.ReplayGroup{},err}
		return g,nil
	}
	if err!=nil{return spool.ReplayGroup{},err}
	// Refuse configuration drift rather than selecting different events
	// or repartitioning batches for the same raw capture identity.
	a,err:=json.Marshal(v.Prepared)
	if err!=nil{return spool.ReplayGroup{},err}
	b,err:=json.Marshal(prepared)
	if err!=nil{return spool.ReplayGroup{},err}
	if !bytes.Equal(a,b)||v.ScopeID!=scopeID||v.Collector!=collector||v.Limits!=limits{
		return spool.ReplayGroup{},errors.New("Security frozen preparation differs from current source or policy")
	}
	return v.replayGroup()
}

func (p *CaptureProcessor) verifyFrozenRelease(t captureProcessingTransaction)error{
	v,err:=p.loadStage()
	if err!=nil{return err}
	if v.Prepared.Sequence!=t.After.Cursor.Sequence||
		v.Prepared.RawSHA256!=t.After.Cursor.SHA256||
		v.Prepared.BookmarkXML!=t.After.Cursor.BookmarkXML||len(v.Prepared.Selected)!=t.Selected{
		return errors.New("Security pending release differs from frozen raw preparation")
	}
	g,err:=v.replayGroup()
	if err!=nil{return err}
	expected,err:=spool.ReplayGroupMembership(g)
	if err!=nil{return err}
	if !reflect.DeepEqual(expected,t.Members){
		return errors.New("Security release membership differs from frozen verified spool plan")
	}
	return nil
}

// ProcessNextVerified connects raw custody, adaptive parsing, frozen exact
// evidence staging, native spool publication, durable processing checkpoint
// and sender release. coverage should supply a separately refreshed coverage
// observation; this method does not run a new expensive audit scan itself.
func (p *CaptureProcessor) ProcessNextVerified(ctx context.Context,controller *adaptivework.Controller,
	sample adaptivework.Sample,scopes []GovernedScope,scopeID string,collector spool.CollectorIdentity,
	coverage func(context.Context)(records.WindowsSecurityCoverageObservation,error))(bool,error){
	if !p.verified||coverage==nil{return false,errors.New("Security verified processor authority missing")}
	limits,err:=p.replayLimits()
	if err!=nil{return false,err}
	ok,err:=p.ProcessNext(ctx,controller,sample,scopes,func(ctx context.Context,prepared PreparedSecuritySegment)([]spool.ReleasedBatch,error){
		g,err:=p.freezeStage(ctx,prepared,scopeID,collector,limits,coverage)
		if err!=nil{return nil,err}
		return p.publishReplay(ctx,g)
	})
	if err!=nil{return false,err}
	if err:=p.clearCompletedStage();err!=nil{return false,err}
	return ok,nil
}

// OpenAccountedCaptureProcessor binds checkpoint and spool operations
// before bootstrap or pending-transaction recovery can mutate state.
// The caller must admit native role ownership and the exact state path.
func OpenAccountedCaptureProcessor(store *securitycapture.Store,path string,bootstrap bool,lane *spool.AccountedLane,a capturecapacity.Authority)(*CaptureProcessor,error){
 if lane==nil||!a.Valid(){return nil,capturecapacity.ErrAuthority}
 limits:=lane.ReplayLimits()
 if limits.MaxBatchRecords<=0||limits.MaxRecordBytes<=0||limits.TargetBatchBytes<=0{return nil,capturecapacity.ErrAuthority}
 return openBoundCaptureProcessor(store,path,bootstrap,lane.PublishRelease,true,lane,&a,nil)
}


// The installed runtime supplies the authority's protected processing
// allowance. A candidate is sized against it before any durable intent.
func OpenBudgetedCaptureProcessor(store *securitycapture.Store,path string,bootstrap bool,lane *spool.AccountedLane,a capturecapacity.Authority,budget uint64)(*CaptureProcessor,error){
 if budget<=uint64(3*captureProcessingLimit+(4<<20)){return nil,errSecurityProcessingBudget}
 p,err:=OpenAccountedCaptureProcessor(store,path,bootstrap,lane,a)
 if err!=nil{return nil,err}
 p.processingBudget=budget
 return p,nil
}

func OpenSplitBudgetedCaptureProcessor(store *securitycapture.Store,path string,bootstrap bool,lane *spool.AccountedLane,payload,continuity capturecapacity.Authority,budget uint64)(*CaptureProcessor,error){
 if lane==nil||!payload.Valid()||!continuity.Valid()||filepath.Base(path)!="security-processing.json"||budget<=uint64(3*captureProcessingLimit+(4<<20)){return nil,capturecapacity.ErrAuthority}
 p,err:=openBoundCaptureProcessor(store,path,bootstrap,lane.PublishRelease,true,lane,&payload,&continuity)
 if err!=nil{return nil,err}
 p.processingBudget=budget
 return p,nil
}
