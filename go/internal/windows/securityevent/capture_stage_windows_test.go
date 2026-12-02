// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package securityevent

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestFrozenCaptureStageReusesCoverageAndMembership(t *testing.T){
	store,path:=captureProcessingFixture(t)
	p,err:=OpenCaptureProcessor(store,path,true,func([]spool.ReleasedBatch)error{return nil})
	if err!=nil{t.Fatal(err)}
	seg,next,ok,err:=store.ReadNext(p.Cursor())
	if err!=nil||!ok{t.Fatalf("capture: %v %v",ok,err)}
	pr:=PreparedSecuritySegment{Sequence:seg.Sequence,RawSHA256:seg.SHA256,
		BookmarkXML:seg.Batch.BookmarkXML,SourceMatchingEvents:1,IgnoredEvents:1}
	calls:=0
	coverage:=func(context.Context)(records.WindowsSecurityCoverageObservation,error){
		calls++
		policy:=records.WindowsSecurityAuditPolicyObservation{SubcategoryGUID:"fixture",AuditingInformation:"0"}
		return records.WindowsSecurityCoverageObservation{
			ObservedAt:"2026-12-02T00:00:00.000000000Z",CollectionMethod:CollectionMethod,
			FileSystemPolicy:policy,HandleManipulationPolicy:policy,DetailedFileSharePolicy:policy,
			AuditPolicyChangePolicy:policy,Status:records.WindowsSecurityCoveragePartial,
		},nil
	}
	id:=spool.CollectorIdentity{ExecutablePath:"fi-test",ExecutableSHA256:strings.Repeat("a",64)}
	limits:=spool.ReplayLimits{MaxBatchRecords:10,MaxRecordBytes:4096,TargetBatchBytes:4096}
	ctx:=context.Background()
	a,err:=p.freezeStage(ctx,pr,"security",id,limits,coverage)
	if err!=nil{t.Fatal(err)}
	b,err:=p.freezeStage(ctx,pr,"security",id,limits,coverage)
	if err!=nil||calls!=1||!reflect.DeepEqual(a,b){t.Fatalf("frozen retry: calls=%d err=%v",calls,err)}
	if _,err:=p.freezeStage(ctx,pr,"changed",id,limits,coverage);err==nil{t.Fatal("scope drift accepted")}
	members,err:=spool.ReplayGroupMembership(a)
	if err!=nil{t.Fatal(err)}
	tx:=captureProcessingTransaction{Version:captureProcessingVersion,Before:p.current,
		After:captureProcessingCheckpoint{captureProcessingVersion,p.current.AnchorSHA256,next},Members:members}
	if err:=p.verifyFrozenRelease(tx);err!=nil{t.Fatal(err)}
	tx.Members[0].ManifestSHA256=strings.Repeat("b",64)
	if err:=p.verifyFrozenRelease(tx);err==nil{t.Fatal("different verified membership accepted")}
	if err:=p.clearCompletedStage();err!=nil{t.Fatal(err)}
	if _,err:=os.Stat(p.stagePath());err!=nil{t.Fatal("uncommitted stage removed")}
}
