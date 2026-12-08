// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
 "bufio"
 "crypto/sha256"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "sync"
)

const maxAccountedManifestBytes=1<<20
var ErrBatchCapacityAuthority=errors.New("FI batch capacity authority requires reconciliation")

// BatchCapacityAuthority binds the producer's admitted physical root to the
// shared capacity authority. Reserve charges the peak allocation, including
// the private and published copies. Finish charges surviving bytes, including
// abandoned partial work; it must not be called twice. Poison must stop new
// allocations on the affected volume until measured reconciliation.
// Runtime must authenticate the producer and bind this capability to the
// exact installed working volume. This adapter does not grant peer access.
type BatchCapacityAuthority struct{
 Reserve func(bytes uint64)(finish func(actualGrowth uint64)error,err error)
 Poison func()error
}

var batchCapacityMu sync.RWMutex
var configuredBatchCapacity *BatchCapacityAuthority

// ConfigureBatchCapacity is startup-only, after independent spool policy
// and native storage admission, before constructing any writer. There is
// no fallback once configured. Existing runtime does not call it yet.
func ConfigureBatchCapacity(a BatchCapacityAuthority)error{
 if !CheckpointReleaseEnabled()||a.Reserve==nil||a.Poison==nil{return ErrBatchCapacityAuthority}
 batchCapacityMu.Lock()
 defer batchCapacityMu.Unlock()
 if configuredBatchCapacity!=nil{return errors.New("FI batch capacity authority already configured")}
 configuredBatchCapacity=&a
 return nil
}
func currentBatchCapacity()*BatchCapacityAuthority{
 batchCapacityMu.RLock()
 defer batchCapacityMu.RUnlock()
 return configuredBatchCapacity
}

type batchAllocation struct{
 id string
 reserved uint64
 // precharged is the existing measured footprint on recovery. Never
 // grant a shrink credit through writer settlement.
 precharged uint64
 finish func(uint64)error
}

// Include one extra byte per copy for the existing bounded reader's
// mismatch detection. Logical lengths are charged; the authority also
// checks actual volume free-space reserve and other outstanding writers.
func batchPeakBytes(data uint64)(uint64,error){
 const overhead=2*uint64(maxAccountedManifestBytes)+2
 if data==0||data>(^uint64(0)-overhead)/2{return 0,ErrBatchCapacityAuthority}
 return 2*data+overhead,nil
}

func(w *Writer) capacityFailure(err error)error{
 w.capacityFailed=true
 return errors.Join(ErrBatchCapacityAuthority,err,w.capacity.Poison())
}

func(w *Writer) openAccountedBatch(first int64)error{
 if first<=0||w.targetBatchBytes<=0{return ErrBatchCapacityAuthority}
 peak:=w.targetBatchBytes
 if first>peak{peak=first}
 bytes,err:=batchPeakBytes(uint64(peak))
 if err!=nil{return err}
 id,err:=newBatchID()
 if err!=nil{return err}
 // Select at a new batch boundary only. An ambiguous failure cannot
 // redirect the batch or authorize a second reservation.
 if w.route!=nil{w.dir,w.workDir,w.capacity=w.route.workingDir,w.route.workingWork,w.route.working}
 finish,err:=w.capacity.Reserve(bytes)
 if err!=nil&&finish==nil&&w.route!=nil&&w.route.denied(err){
  w.dir,w.workDir,w.capacity=w.route.spillDir,w.route.spillWork,w.route.spill
  finish,err=w.capacity.Reserve(bytes)
 }
 if err!=nil{return err}
 if finish==nil{return w.capacityFailure(errors.New("FI batch reservation missing settlement"))}
 w.allocation=&batchAllocation{id:id,reserved:bytes,finish:finish}
 path:=filepath.Join(w.workDir,"batch-"+id+".open")
 f,err:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{
  // An existing name is not ours to charge or remove. Unknown partial
  // allocation also needs exclusive reconciliation, not optimistic credit.
  return w.capacityFailure(err)
 }
 w.file=f
 w.buffer=bufio.NewWriterSize(f,spoolWriteBufferBytes)
 w.openPath=path
 w.batchID=id
 w.createdAt=canonicalNow()
 w.count=0
 w.dataBytes=0
 w.dataHasher=sha256.New()
 return nil
}

// Settlement measures only this writer's exact batch names. No global
// directory scan, evidence hashing or per-record broker round trip.
// Independent release cannot precede successful writer finalization.
func(w *Writer) settleBatchAllocation()error{
 if w.allocation==nil{return nil}
 if w.capacityFailed{return ErrBatchCapacityAuthority}
 a:=w.allocation
 prefix:="batch-"+a.id
 data:=prefix+".jsonl"
 manifest:=prefix+".manifest.json"
 paths:=[]string{
  filepath.Join(w.workDir,prefix+".open"),
  filepath.Join(w.workDir,data),
  filepath.Join(w.workDir,manifest),
  filepath.Join(w.workDir,manifest+".open"),
  filepath.Join(w.dir,data),
  filepath.Join(w.dir,manifest),
  filepath.Join(w.dir,data+".fi-publish-open"),
  filepath.Join(w.dir,manifest+".fi-publish-open"),
 }
 var used uint64
 for _,path:=range paths{
  info,err:=os.Lstat(path)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil{return w.capacityFailure(err)}
  if !info.Mode().IsRegular()||info.Size()<0||uint64(info.Size())>^uint64(0)-used{return w.capacityFailure(errors.New("FI batch footprint invalid"))}
  used+=uint64(info.Size())
 }
 growth:=uint64(0)
 if used>a.precharged{growth=used-a.precharged}
 if growth>a.reserved{return w.capacityFailure(fmt.Errorf("FI batch growth %d bytes beyond %d reserved",growth,a.reserved))}
 if err:=a.finish(growth);err!=nil{return w.capacityFailure(err)}
 w.allocation=nil
 return nil
}

type batchDestinationRoute struct{
 workingDir,workingWork string
 working *BatchCapacityAuthority
 spillDir,spillWork string
 spill *BatchCapacityAuthority
 denied func(error)bool
}
