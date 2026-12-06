// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"errors"
	"time"
)

// PreparedTask contains the complete evidence of one source task.
// Baseline tasks currently emit at most an observation and a directory
// coverage record. Native read sizes must not determine batch closure.
// Encoding once also avoids a second JSON marshal during admission.
type PreparedTask struct {
	owner *Writer
	records [][]byte
	bytes int64
}

var ErrTaskBatchBoundary=errors.New("FI source task crosses the current batch boundary")
var ErrTaskExceedsBatch=errors.New("FI complete source task exceeds one batch; separate multi-batch transaction required")

func (w *Writer) PrepareTask()*PreparedTask{return &PreparedTask{owner:w}}
func (t *PreparedTask) Append(kind,scope string,payload any)error{
	if t==nil||t.owner==nil||t.owner.closed{return ErrWriterClosed}
	if len(t.records)>=2{return errors.New("FI baseline task exceeds its two-record contract")}
	raw,err:=encodeSpoolRecord(kind,scope,payload,t.owner.maxBatchBytes)
	if err!=nil{return err}
	if int64(len(raw))>int64(^uint64(0)>>1)-t.bytes{return ErrTaskExceedsBatch}
	t.records=append(t.records,raw)
	t.bytes+=int64(len(raw))
	return nil
}

func (w *Writer) CanAppendTask(t *PreparedTask)(bool,error){
	if w==nil||w.closed{return false,ErrWriterClosed}
	if w.capacityFailed{return false,ErrBatchCapacityAuthority}
	if w.pending!=nil{return false,ErrWriterPendingFinalization}
	if t==nil||t.owner!=w||len(t.records)==0{return false,errors.New("FI missing or foreign source task evidence")}
	// A single admitted oversized record has the existing singleton
	// behavior. Never exceed the count/byte bound for a multi-record task.
	if len(t.records)>w.batchSize||(len(t.records)>1&&t.bytes>w.targetBatchBytes){
		return false,ErrTaskExceedsBatch
	}
	if w.count==0{return true,nil}
	if len(t.records)>w.batchSize-w.count||t.bytes>w.targetBatchBytes||w.dataBytes>w.targetBatchBytes-t.bytes{
		return false,nil
	}
	return true,nil
}

// AppendTask deliberately never finalizes. The source coordinator first
// commits completed task membership and the synced prefix, then explicitly
// closes the batch. A rejected preflight makes no writes.
func (w *Writer) AppendTask(t *PreparedTask)error{
	ok,err:=w.CanAppendTask(t)
	if err!=nil{return err}
	if !ok{return ErrTaskBatchBoundary}
	if w.file==nil{
		if err:=w.openBatchForRecord(t.bytes);err!=nil{return err}
	}
	for _,raw:=range t.records{
		if err:=w.appendEncoded(raw);err!=nil{return err}
	}
	t.records=nil
	t.bytes=0
	return nil
}

// TaskBatchClosure evaluates the count, size and age thresholds for the
// nonempty open batch. Call from the single source coordinator, including
// idle timer wakeups; no concurrent timer may mutate a spool writer.
func (w *Writer) TaskBatchClosure(now time.Time,maxAge time.Duration)(BatchClosure,error){
	if w==nil||w.closed{return BatchRemainOpen,ErrWriterClosed}
	if w.capacityFailed{return BatchRemainOpen,ErrBatchCapacityAuthority}
	if w.pending!=nil{return BatchRemainOpen,ErrWriterPendingFinalization}
	if w.count==0{return BatchRemainOpen,nil}
	created,err:=time.Parse(time.RFC3339Nano,w.createdAt)
	if err!=nil{return BatchRemainOpen,err}
	b:=BatchBoundary{MaxRecords:w.batchSize,TargetBytes:w.targetBatchBytes,MaxAge:maxAge}
	return b.AfterAppend(w.count,w.dataBytes,now.Sub(created)),nil
}


// AppendTaskSplit handles an exceptional source task that cannot fit one
// batch. The caller commits all its verified batch membership together.
// No source checkpoint or sender release may occur between its records.
func(w *Writer) AppendTaskSplit(t *PreparedTask)error{
	if _,err:=w.CanAppendTask(t);!errors.Is(err,ErrTaskExceedsBatch){
		if err!=nil{return err}
		return errors.New("FI split requested for task that fits a batch")
	}
	if w.file!=nil||w.count!=0||len(w.finalized)!=0{return ErrTaskBatchBoundary}
	for _,raw:=range t.records{
		if err:=w.appendStreamingEncoded(raw);err!=nil{return err}
	}
	t.records=nil
	t.bytes=0
	return nil
}

func(w *Writer) TaskBatchDeadline(maxAge time.Duration)(time.Time,error){
	if w==nil||w.closed{return time.Time{},ErrWriterClosed}
	if w.count==0||maxAge<=0{return time.Time{},nil}
	at,err:=time.Parse(time.RFC3339Nano,w.createdAt)
	if err!=nil{return time.Time{},err}
	return at.Add(maxAge),nil
}
