// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package rooteval

import (
 "bufio"
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
 "sync/atomic"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

const Version="fi-root-eval-work/3"
const maxTaskBytes=256*1024

type Batch struct {
 ManifestPath string `json:"manifest_path"`
 ManifestSHA256 string `json:"manifest_sha256"`
 DataSHA256 string `json:"data_sha256"`
 RecordCount int `json:"record_count"`
}
type Progress struct {
 Version string `json:"version"`
 Root string `json:"root"`
 RunID string `json:"run_id"`
 StartedUTC string `json:"started_utc"`
 Head int64 `json:"head"`
 Tail int64 `json:"tail"`
 Entries int64 `json:"entries"`
 FileObservations int64 `json:"file_observations"`
 IncompleteObservations int64 `json:"incomplete_observations"`
 CollectionErrors int64 `json:"collection_errors"`
 DelegatedNamespaces int64 `json:"delegated_namespaces,omitempty"`
 HashErrors int64 `json:"hash_errors"`
 ManifestTail int64 `json:"manifest_tail"`
 BatchCount int64 `json:"batch_count"`
 CompletionRanges string `json:"completion_ranges,omitempty"`
}
type Counters struct{ Entries,FileObservations,IncompleteObservations,CollectionErrors,HashErrors,DelegatedNamespaces int64 }
type Journal struct{
 dir string
 queue *os.File
 manifests *os.File
 progress Progress
 pendingTail int64
 pendingManifestTail int64
 completionHead int64
 completed []ByteRange
 pendingCompletions int64
 capacity *capturecapacity.Authority
}
func encodeTask(path string)([]byte,error){
 if path==""||strings.ContainsRune(path,0)||len(path)>maxTaskBytes/2{return nil,errors.New("invalid bounded root-evaluation task path")}
 data,err:=json.Marshal(path)
 if err!=nil{return nil,err}
 if len(data)>maxTaskBytes-1{return nil,errors.New("root-evaluation task exceeds bounded path length")}
 return append(data,'\n'),nil
}
func initialize(dir,root,runID,started string,capacity *capturecapacity.Authority)(*Journal,error){
 if root==""||runID==""||started==""{return nil,errors.New("root-evaluation run needs root, run id and start time")}
 task,err:=encodeTask(root)
 if err!=nil{return nil,err}
 finish,err:=reserveJournalBytes(capacity,uint64(len(task)))
 if err!=nil{return nil,err}
 if err:=os.MkdirAll(dir,0700);err!=nil{return nil,failJournalBytes(capacity,err)}
 f,err:=os.OpenFile(filepath.Join(dir,"tasks.jsonl"),os.O_CREATE|os.O_EXCL|os.O_RDWR,0600)
 if err!=nil{return nil,failJournalBytes(capacity,err)}
 m,err:=os.OpenFile(filepath.Join(dir,"manifests.jsonl"),os.O_CREATE|os.O_EXCL|os.O_RDWR,0600)
 if err!=nil{_ =f.Close();return nil,failJournalBytes(capacity,err)}
 j:=&Journal{dir:dir,queue:f,manifests:m,capacity:capacity}
 if n,err:=f.Write(task);err!=nil||n!=len(task){_ =j.Close();return nil,failJournalBytes(capacity,errors.Join(err,io.ErrShortWrite))}
 if err=f.Sync();err!=nil{_ =j.Close();return nil,failJournalBytes(capacity,err)}
 if err=m.Sync();err!=nil{_ =j.Close();return nil,failJournalBytes(capacity,err)}
 if err:=finish(uint64(len(task)));err!=nil{_ =j.Close();return nil,failJournalBytes(capacity,err)}
 j.progress=Progress{Version:Version,Root:root,RunID:runID,StartedUTC:started,
  Head:0,Tail:int64(len(task)),ManifestTail:0,BatchCount:0}
 j.pendingTail=j.progress.Tail
 if err:=j.saveProgress(true);err!=nil{_ =j.Close();return nil,err}
 return j,nil
}
// Open never guesses a lost checkpoint or moves a USN cursor. Data after the
// last committed evaluator head/tail is UNCOMMITTED staging only; FI spool
// evidence lives outside this journal and is NEVER truncated by recovery.
func Open(dir,root,runID,started string)(*Journal,error){
 return openJournal(dir,root,runID,started,nil)
}
func OpenAccounted(dir,root,runID,started string,a capturecapacity.Authority)(*Journal,error){
 if !a.Valid(){return nil,capturecapacity.ErrAuthority}
 return openJournal(dir,root,runID,started,&a)
}
func openJournal(dir,root,runID,started string,capacity *capturecapacity.Authority)(*Journal,error){
 if root==""||runID==""||started==""{return nil,errors.New("root-evaluation recovery authority incomplete")}
 raw,err:=os.ReadFile(filepath.Join(dir,"progress.json"))
 if errors.Is(err,os.ErrNotExist){
  if _,statErr:=os.Lstat(filepath.Join(dir,"tasks.jsonl"));statErr==nil{
   return nil,errors.New("queue exists but committed checkpoint is missing; cannot guess recovery position")
  }else if !errors.Is(statErr,os.ErrNotExist){return nil,statErr}
  if _,statErr:=os.Lstat(filepath.Join(dir,"manifests.jsonl"));statErr==nil{
   return nil,errors.New("manifest catalog exists without committed checkpoint")
  }else if !errors.Is(statErr,os.ErrNotExist){return nil,statErr}
  return initialize(dir,root,runID,started,capacity)
 }
 if err!=nil{return nil,err}
 var p Progress
 if err:=json.Unmarshal(raw,&p);err!=nil{return nil,fmt.Errorf("root-evaluation checkpoint invalid: %w",err)}
 if p.Version!=Version||p.Root!=root||p.RunID!=runID||p.StartedUTC!=started||
  p.Head<0||p.Tail<=0||p.Head>p.Tail||p.Entries<0||
  p.ManifestTail<0||p.BatchCount<0||p.FileObservations<0||
  p.CollectionErrors<0||p.HashErrors<0||p.IncompleteObservations<0||p.DelegatedNamespaces<0||p.DelegatedNamespaces>p.Entries{
  return nil,errors.New("root-evaluation checkpoint version, identity or offsets invalid")
 }
 f,err:=os.OpenFile(filepath.Join(dir,"tasks.jsonl"),os.O_RDWR,0600)
 if err!=nil{return nil,err}
 m,err:=os.OpenFile(filepath.Join(dir,"manifests.jsonl"),os.O_RDWR,0600)
 if err!=nil{_ =f.Close();return nil,err}
 j:=&Journal{dir:dir,queue:f,manifests:m,progress:p,capacity:capacity}
 for _,pair:=range []struct{name string;file *os.File;tail int64}{
  {"tasks",f,p.Tail},{"manifests",m,p.ManifestTail},
 }{
  info,err:=pair.file.Stat()
  if err!=nil{_ =j.Close();return nil,err}
  if info.Size()<pair.tail{
   _ =j.Close()
   return nil,fmt.Errorf("root evaluation %s truncated: length=%d committed=%d",
    pair.name,info.Size(),pair.tail)
  }
  if info.Size()>pair.tail{
   if err:=pair.file.Truncate(pair.tail);err!=nil{_ =j.Close();return nil,err}
   if err:=pair.file.Sync();err!=nil{_ =j.Close();return nil,err}
  }
 }
 j.pendingTail=p.Tail
 j.pendingManifestTail=p.ManifestTail
 if err:=j.restoreCompletionRanges();err!=nil{_ =j.Close();return nil,err}
 return j,nil
}
func (j *Journal) Dir()string{
 if j==nil{return ""}
 return j.dir
}
func (j *Journal) ManifestPath()string{
 if j==nil{return ""}
 return filepath.Join(j.dir,"manifests.jsonl")
}
func (j *Journal) Close()error{
 if j==nil{return nil}
 var errs []error
 if j.queue!=nil{errs=append(errs,j.queue.Close());j.queue=nil}
 if j.manifests!=nil{errs=append(errs,j.manifests.Close());j.manifests=nil}
 return errors.Join(errs...)
}
func (j *Journal) Status()Progress{
 if j==nil{return Progress{}}
 return j.progress
}
func (j *Journal) Next()(path string,nextHead int64,ok bool,err error){
 if j==nil{return "",0,false,errors.New("nil root evaluation journal")}
 return j.NextAt(j.progress.Head)
}
func (j *Journal) NextAt(cursor int64)(path string,nextHead int64,ok bool,err error){
 if j==nil||j.queue==nil{return "",0,false,errors.New("root-evaluation journal not open")}
 if cursor<j.progress.Head||cursor>j.progress.Tail{return "",0,false,errors.New("uncommitted evaluation queue position")}
 if cursor==j.progress.Tail{return "",cursor,false,nil}
 part:=io.NewSectionReader(j.queue,cursor,j.progress.Tail-cursor)
 reader:=bufio.NewReaderSize(part,32*1024)
 line,err:=reader.ReadBytes('\n')
 if err!=nil{return "",0,false,fmt.Errorf("root-evaluation queue entry incomplete: %w",err)}
 if len(line)>maxTaskBytes{return "",0,false,errors.New("root-evaluation queue entry exceeded path bound")}
 if err:=json.Unmarshal(bytes.TrimSpace(line),&path);err!=nil{return "",0,false,err}
 if _,err:=encodeTask(path);err!=nil{return "",0,false,err}
 return path,cursor+int64(len(line)),true,nil
}
// WindowTask is a task from the already committed journal interval.
// Neither the task nor its next byte offset is mutable by source workers.
type WindowTask struct {
    Path string
    Next int64
}

// ReadWindow scans committed task bytes with ONE buffered section reader.
// The former per-file NextAt loop repeatedly constructed a new 32-KiB reader
// and discarded most of its read-ahead for every task. The window stops at
// the authoritative committed Tail, not uncommitted appended child tasks.
func (j *Journal) ReadWindow(max int)([]WindowTask,error){
    if j==nil{return nil,errors.New("root evaluation journal not open")}
    return j.ReadWindowFrom(j.progress.Head,max)
}

// ReadWindowFrom permits a streaming dispatcher to read ahead within the
// durable queue tail. The committed Head remains exclusively owned by Commit;
// dispatching or hashing a task is never a durable source acknowledgement.
func (j *Journal) ReadWindowFrom(cursor int64,max int)([]WindowTask,error){
    if j==nil||j.queue==nil{return nil,errors.New("root evaluation journal not open")}
    if max<1||max>4096{return nil,errors.New("root evaluation window exceeds bound")}
    if cursor<j.progress.Head||cursor>j.progress.Tail{
        return nil,errors.New("root evaluation streaming reader crossed durable queue boundary")
    }
    return readQueueWindow(j.queue,cursor,j.progress.Tail,max)
}

// DispatchView is a run-local, read-only view of fully written task staging.
// It is not a recovery checkpoint. Only the journal owner exposes descendants
// after their parent's complete observation and enumeration have been accepted
// for publication. Dispatch may proceed before evidence is made durable;
// recovery still truncates everything beyond the last committed Tail.
type DispatchView struct {
    queue *os.File
    start int64
    tail atomic.Int64
    completed []ByteRange
}
func (j *Journal) NewDispatchView()(*DispatchView,error){
    if j==nil||j.queue==nil{return nil,errors.New("root evaluation journal not open")}
    v:=&DispatchView{queue:j.queue,start:j.progress.Head,completed:append([]ByteRange(nil),j.completed...)}
    v.tail.Store(j.progress.Tail)
    return v,nil
}
// ExposeStagedTasks is called ONLY by the journal's single publisher, after
// a complete parent task. The caller must join all dispatch readers before
// closing the journal. ReadAt and WriteAt operate on disjoint byte intervals.
func (j *Journal) ExposeStagedTasks(v *DispatchView)error{
    if j==nil||v==nil||v.queue!=j.queue||j.pendingTail<v.tail.Load(){
        return errors.New("invalid root evaluation staged dispatch view")
    }
    v.tail.Store(j.pendingTail)
    return nil
}
func (v *DispatchView) ReadWindowFrom(cursor int64,max int)([]WindowTask,error){
    if v==nil||v.queue==nil{return nil,errors.New("missing baseline dispatch view")}
    tail:=v.tail.Load()
    if cursor<v.start||cursor>tail||max<1||max>4096{
        return nil,errors.New("baseline dispatch crossed exposed staging boundary")
    }
    return readQueueWindow(v.queue,cursor,tail,max)
}
func (v *DispatchView) Tail()int64{return v.tail.Load()}
func readQueueWindow(queue *os.File,cursor,tail int64,max int)([]WindowTask,error){
    if cursor==tail{return nil,nil}
    reader:=bufio.NewReaderSize(io.NewSectionReader(queue,cursor,tail-cursor),64*1024)
    tasks:=make([]WindowTask,0,max)
    for len(tasks)<max&&cursor<tail{
        line,err:=reader.ReadBytes('\n')
        if err!=nil{return nil,fmt.Errorf("root evaluation window has truncated task: %w",err)}
        if len(line)>maxTaskBytes{return nil,errors.New("root evaluation task exceeds path bound")}
        var path string
        if err:=json.Unmarshal(bytes.TrimSpace(line),&path);err!=nil{return nil,err}
        if _,err:=encodeTask(path);err!=nil{return nil,err}
        cursor+=int64(len(line))
        if cursor>tail{return nil,errors.New("root evaluation window crossed exposed tail")}
        tasks=append(tasks,WindowTask{Path:path,Next:cursor})
    }
    return tasks,nil
}

func (j *Journal) AppendChild(path string)error{
 if j==nil||j.queue==nil{return errors.New("root-evaluation journal not open")}
 encoded,err:=encodeTask(path)
 if err!=nil{return err}
 finish,err:=reserveJournalBytes(j.capacity,uint64(len(encoded)))
 if err!=nil{return err}
 n,err:=j.queue.WriteAt(encoded,j.pendingTail)
 if err!=nil||n!=len(encoded){return failJournalBytes(j.capacity,errors.Join(err,io.ErrShortWrite))}
 if err:=finish(uint64(n));err!=nil{return failJournalBytes(j.capacity,err)}
 j.pendingTail+=int64(n)
 return nil
}
func (j *Journal) Commit(nextHead int64,counts Counters,newBatches []Batch)error{
 if j==nil{return errors.New("root-evaluation journal not open")}
 return j.commitThrough(nextHead,j.progress.Tail,counts,newBatches)
}
// CommitStaged commits a contiguous published prefix and its discovered
// children in ONE durable transition. Call only after all prefix evidence
// is verified. An unfinished or undiscovered task can never be acknowledged.
func (j *Journal) CommitStaged(nextHead int64,counts Counters,newBatches []Batch)error{
 if j==nil{return errors.New("root-evaluation journal not open")}
 return j.commitThrough(nextHead,j.pendingTail,counts,newBatches)
}
func (j *Journal) commitThrough(nextHead,allowedTail int64,counts Counters,newBatches []Batch)error{
 if j==nil||len(j.completed)!=0||j.pendingCompletions!=0{return errors.New("legacy contiguous commit cannot overwrite sparse completion authority")}
 if err:=j.commitThroughRanges(nextHead,allowedTail,counts,newBatches,"");err!=nil{return err}
 j.completionHead=nextHead
 return nil
}
func (j *Journal) commitThroughRanges(nextHead,allowedTail int64,counts Counters,newBatches []Batch,completed string)error{
 if j==nil||j.queue==nil||j.manifests==nil{return errors.New("root-evaluation journal not open")}
 if nextHead<j.progress.Head||nextHead>allowedTail||j.pendingTail<j.progress.Tail{
  return errors.New("invalid root-evaluation durable cursor movement")
 }
 if counts.Entries<0||counts.FileObservations<0||
  counts.CollectionErrors<0||counts.HashErrors<0||counts.IncompleteObservations<0||counts.DelegatedNamespaces<0||counts.DelegatedNamespaces>counts.Entries{
  return errors.New("negative root-evaluation evidence counts")
 }
 var catalog bytes.Buffer
 for _,b:=range newBatches{
  if b.ManifestPath==""||len(b.ManifestSHA256)!=64||
   len(b.DataSHA256)!=64||b.RecordCount<1{
   return errors.New("root-evaluation checkpoint refuses unverified batch metadata")
  }
  encoded,err:=json.Marshal(b)
  if err!=nil{return err}
  encoded=append(encoded,'\n')
  if catalog.Len()>16<<20-len(encoded){return errors.New("baseline checkpoint catalog exceeds bounded commit size")}
  catalog.Write(encoded)
 }
 if j.capacity!=nil&&j.pendingManifestTail!=j.progress.ManifestTail{return capturecapacity.ErrAuthority}
 finish,err:=reserveJournalBytes(j.capacity,uint64(catalog.Len()))
 if err!=nil{return err}
 if catalog.Len()!=0{
  n,err:=j.manifests.WriteAt(catalog.Bytes(),j.pendingManifestTail)
  if err!=nil||n!=catalog.Len(){return failJournalBytes(j.capacity,errors.Join(err,io.ErrShortWrite))}
  j.pendingManifestTail+=int64(n)
 }
 if err:=j.queue.Sync();err!=nil{return failJournalBytes(j.capacity,err)}
 if err:=j.manifests.Sync();err!=nil{return failJournalBytes(j.capacity,err)}
 if err:=finish(uint64(catalog.Len()));err!=nil{return failJournalBytes(j.capacity,err)}
 next:=j.progress
 next.Head=nextHead
 next.Tail=j.pendingTail
 next.CompletionRanges=completed
 next.Entries+=counts.Entries
 next.FileObservations+=counts.FileObservations
 next.IncompleteObservations+=counts.IncompleteObservations
 next.CollectionErrors+=counts.CollectionErrors
 next.DelegatedNamespaces+=counts.DelegatedNamespaces
 next.HashErrors+=counts.HashErrors
 next.ManifestTail=j.pendingManifestTail
 next.BatchCount+=int64(len(newBatches))
 prior:=j.progress
 j.progress=next
 if err:=j.saveProgress(false);err!=nil{j.progress=prior;return err}
 return nil
}
func (j *Journal) ForEachBatch(visit func(Batch)error)error{
 if j==nil||j.manifests==nil||visit==nil{return errors.New("root manifest journal requires visitor")}
 reader:=bufio.NewReaderSize(io.NewSectionReader(j.manifests,0,j.progress.ManifestTail),32*1024)
 count:=int64(0)
 for{
  line,err:=reader.ReadBytes('\n')
  if err==io.EOF {if len(line)!=0{return errors.New("truncated root manifest catalog")};break}
  if err!=nil{return err}
  if len(line)>maxTaskBytes{return errors.New("unbounded root manifest catalog entry")}
  var b Batch
  if err:=json.Unmarshal(bytes.TrimSpace(line),&b);err!=nil{return err}
  if b.ManifestPath==""||len(b.ManifestSHA256)!=64||
   len(b.DataSHA256)!=64||b.RecordCount<1{return errors.New("invalid root manifest record")}
  if err:=visit(b);err!=nil{return err}
  count++
 }
 if count!=j.progress.BatchCount{return errors.New("root evaluation verified-batch count does not match catalog")}
 return nil
}
func (j *Journal) CatalogSHA256()(string,error){
 if j==nil||j.manifests==nil{return "",errors.New("manifest journal not open")}
 digest:=sha256.New()
 if _,err:=io.Copy(digest,io.NewSectionReader(j.manifests,0,j.progress.ManifestTail));err!=nil{return "",err}
 return hex.EncodeToString(digest.Sum(nil)),nil
}
func (j *Journal) saveProgress(exclusive bool)error{
 data,err:=json.Marshal(j.progress)
 if err!=nil{return err}
 data=append(data,'\n')
 if j.capacity!=nil{return writeAccountedProgress(j.dir,data,exclusive,j.capacity)}
 if exclusive{
  f,err:=os.OpenFile(filepath.Join(j.dir,"progress.json"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
  if err!=nil{return err}
  if _,err=f.Write(data);err!=nil{_ =f.Close();return err}
  if err=f.Sync();err!=nil{_ =f.Close();return err}
  return f.Close()
 }
 tmp,err:=os.CreateTemp(j.dir,".checkpoint-*.tmp")
 if err!=nil{return err}
 name:=tmp.Name()
 defer os.Remove(name)
 if _,err=tmp.Write(data);err!=nil{_ =tmp.Close();return err}
 if err=tmp.Sync();err!=nil{_ =tmp.Close();return err}
 if err=tmp.Close();err!=nil{return err}
 if err=os.Rename(name,filepath.Join(j.dir,"progress.json"));err!=nil{
  return fmt.Errorf("root-evaluation atomic checkpoint replace failed: %w",err)
 }
 return nil
}
