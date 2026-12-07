// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// ResumeMeasuredOpenPrefix restores a private writer from a durable source
// checkpoint. The exclusive producer must establish that all surviving
// bytes are already charged by the live authority (settled clean stop or
// exclusive measured reconciliation). A poisoned ledger cannot admit the
// new reservation. The witness must come from that producer's journal.
// This is a recovery primitive, not a new source checkpoint or release.
func (l *AccountedLane) ResumeMeasuredOpenPrefix(p OpenBatchPrefix,identity CollectorIdentity)(*Writer,error){
	w,err:=l.NewTaskWriter(identity)
	if err!=nil{return nil,err}
	if err:=w.resumeMeasuredOpenPrefix(p);err!=nil{return nil,err}
	return w,nil
}

func (w *Writer) resumeMeasuredOpenPrefix(p OpenBatchPrefix)error{
	if w==nil||w.closed||w.capacity==nil||w.capacityFailed||w.file!=nil||w.pending!=nil||w.allocation!=nil||len(w.finalized)!=0{
		return ErrBatchCapacityAuthority
	}
	if err:=p.Validate();err!=nil{return err}
	if p.Collector!=w.collector||p.Records>w.batchSize||
		(p.Bytes>w.targetBatchBytes&&(p.Records!=1||p.Bytes>w.maxBatchBytes)){
		return errors.New("FI open prefix differs from admitted writer identity or limits")
	}
	name:="batch-"+p.BatchID
	path:=filepath.Join(w.workDir,name+".open")
	// A rename/publication in progress needs the separate exact closure
	// recovery path. Never overwrite or silently adopt a conflicting pair.
	for _,other:=range []string{
		filepath.Join(w.workDir,name+".jsonl"),
		filepath.Join(w.workDir,name+".manifest.json"),
		filepath.Join(w.workDir,name+".manifest.json.open"),
		filepath.Join(w.dir,name+".jsonl"),
		filepath.Join(w.dir,name+".manifest.json"),
		filepath.Join(w.dir,name+".jsonl.fi-publish-open"),
		filepath.Join(w.dir,name+".manifest.json.fi-publish-open"),
	}{
		exists,err:=recoveryRegularFileExists(other)
		if err!=nil{return err}
		if exists{return errors.New("FI open prefix has conflicting preparation or publication")}
	}
	before,err:=os.Lstat(path)
	if err!=nil{return err}
	if !before.Mode().IsRegular()||before.Size()<p.Bytes{return ErrBatchSizeMismatch}
	// Use one native file identity for verification, truncation and resumed
	// append. No second hashing pass or reread of the committed prefix.
	f,err:=os.OpenFile(path,os.O_RDWR,0600)
	if err!=nil{return err}
	keep:=false
	defer func(){if !keep{_ = f.Close()}}()
	opened,err:=f.Stat()
	if err!=nil{return err}
	if !os.SameFile(before,opened)||opened.Size()!=before.Size(){return errors.New("FI open prefix changed before recovery")}
	h:=sha256.New()
	lines:=&prefixLineCounter{}
	if _,err:=io.CopyN(io.MultiWriter(h,lines),f,p.Bytes);err!=nil{return err}
	if hex.EncodeToString(h.Sum(nil))!=p.SHA256{return ErrBatchHashMismatch}
	if lines.n!=int64(p.Records)||lines.last!='\n'{return ErrBatchCountMismatch}
	after,err:=f.Stat()
	if err!=nil{return err}
	if after.Size()!=opened.Size()||!after.ModTime().Equal(opened.ModTime()){
		return errors.New("FI open prefix changed during recovery")
	}
	// Keep the old charge even when discarding an uncommitted suffix.
	// Reserve enough for the worst future private + published footprint,
	// minus only the retained committed prefix. Do not use truncated
	// suffix bytes as physical free-space headroom.
	peak,err:=batchPeakBytes(uint64(max(w.targetBatchBytes,p.Bytes)))
	if err!=nil{return err}
	reserve:=peak-uint64(p.Bytes)
	finish,err:=w.capacity.Reserve(reserve)
	if err!=nil{return err}
	if finish==nil{return w.capacityFailure(errors.New("FI resumed allocation missing settlement"))}
	w.allocation=&batchAllocation{id:p.BatchID,reserved:reserve,precharged:uint64(opened.Size()),finish:finish}
	// The journal has not committed suffix records. Replaying their tasks
	// is mandatory; the committed prefix is never truncated.
	if opened.Size()!=p.Bytes{
		if err:=f.Truncate(p.Bytes);err!=nil{return w.capacityFailure(err)}
		if err:=f.Sync();err!=nil{return w.capacityFailure(err)}
	}
	if _,err:=f.Seek(p.Bytes,io.SeekStart);err!=nil{return w.capacityFailure(err)}
	w.file=f
	w.buffer=bufio.NewWriterSize(f,spoolWriteBufferBytes)
	w.openPath=path
	w.batchID=p.BatchID
	w.createdAt=p.CreatedAt
	w.count=p.Records
	w.dataBytes=p.Bytes
	w.dataHasher=h
	keep=true
	return nil
}
