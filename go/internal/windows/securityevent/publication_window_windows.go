// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package securityevent

import(
 "errors"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// ConfigurePublicationAge is called once by the admitted bounded producer
// before the processing goroutine starts. No old two-second wait may hold
// the cleanup guard for a sparse stream.
func(p *CaptureProcessor) ConfigurePublicationAge(age time.Duration)error{
 if p==nil||p.lane==nil||p.processingBudget==0||age<=0||p.publicationAge!=0{
  return errors.New("invalid bounded Security publication configuration")
 }
 p.publicationAge=age
 return nil
}

func(p *CaptureProcessor) groupLimits(limits spool.ReplayLimits)(int,uint64){
 if p.publicationAge==0{return 3072,maxCapturedGroupRawBytes}
 // Reserve one record for coverage. If a native segment itself exceeds
 // the configured count, the deterministic replay partitions that segment
 // into multiple batches; never split its source checkpoint.
 return max(1,min(limits.MaxBatchRecords-1,maxCapturedGroupEvents)),
  uint64(max(1,min(limits.TargetBatchBytes,int64(maxCapturedGroupRawBytes))))
}

// PublicationDue runs in the exclusive processing owner before acquiring
// the native cleanup guard. The first pass and retries of interrupted
// transactions must bypass this scheduling hint.
func(p *CaptureProcessor) PublicationDue(now time.Time)(bool,error){
 if p==nil{return false,errors.New("missing Security processor")}
 if p.publicationAge==0{return true,nil}
 limits,err:=p.replayLimits()
 if err!=nil{return false,err}
 count,size:=p.groupLimits(limits)
 return p.publicationWindow.Due(now,p.current.Cursor,p.store.Cursor(),uint64(count),size,p.publicationAge)
}
