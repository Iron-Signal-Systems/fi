// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package rooteval

import (
 "bufio"
 "bytes"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
)

const Version="fi-root-eval-work/1"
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
 CollectionErrors int64 `json:"collection_errors"`
 HashErrors int64 `json:"hash_errors"`
 Batches []Batch `json:"batches"`
}
type Counters struct{ Entries,FileObservations,CollectionErrors,HashErrors int64 }
type Journal struct{
 dir string
 queue *os.File
 progress Progress
 pendingTail int64
}
func encodeTask(path string)([]byte,error){
 if path==""||strings.ContainsRune(path,0)||len(path)>maxTaskBytes/2{return nil,errors.New("invalid bounded root-evaluation task path")}
 data,err:=json.Marshal(path)
 if err!=nil{return nil,err}
 if len(data)>maxTaskBytes-1{return nil,errors.New("root-evaluation task exceeds bounded path length")}
 return append(data,'\n'),nil
}
func initialize(dir,root,runID,started string)(*Journal,error){
 if root==""||runID==""||started==""{return nil,errors.New("root-evaluation run needs root, run id and start time")}
 if err:=os.MkdirAll(dir,0700);err!=nil{return nil,err}
 queuePath:=filepath.Join(dir,"tasks.jsonl")
 f,err:=os.OpenFile(queuePath,os.O_CREATE|os.O_EXCL|os.O_RDWR,0600)
 if err!=nil{return nil,err}
 j:=&Journal{dir:dir,queue:f}
 task,err:=encodeTask(root)
 if err!=nil{_ =f.Close();return nil,err}
 if _,err=f.Write(task);err!=nil{_ =f.Close();return nil,err}
 if err=f.Sync();err!=nil{_ =f.Close();return nil,err}
 j.progress=Progress{Version:Version,Root:root,RunID:runID,StartedUTC:started,
  Head:0,Tail:int64(len(task)),Batches:[]Batch{}}
 j.pendingTail=j.progress.Tail
 if err:=j.saveProgress(true);err!=nil{_ =f.Close();return nil,err}
 return j,nil
}
// Open resumes an EXISTING evaluation. It NEVER invents initial progress from
// the current live root or advances a cursor beyond committed work.
func Open(dir,root,runID,started string)(*Journal,error){
 if root==""||runID==""||started==""{return nil,errors.New("root-evaluation recovery authority incomplete")}
 raw,err:=os.ReadFile(filepath.Join(dir,"progress.json"))
 if errors.Is(err,os.ErrNotExist){
  if _,statErr:=os.Lstat(filepath.Join(dir,"tasks.jsonl"));statErr==nil{
   return nil,errors.New("queue exists but committed checkpoint is missing; cannot guess recovery position")
  }else if !errors.Is(statErr,os.ErrNotExist){return nil,statErr}
  return initialize(dir,root,runID,started)
 }
 if err!=nil{return nil,err}
 var p Progress
 if err:=json.Unmarshal(raw,&p);err!=nil{return nil,fmt.Errorf("root-evaluation checkpoint invalid: %w",err)}
 if p.Version!=Version||p.Root!=root||p.RunID!=runID||p.StartedUTC!=started||
  p.Head<0||p.Tail<=0||p.Head>p.Tail||p.Entries<0||
  p.FileObservations<0||p.CollectionErrors<0||p.HashErrors<0{
  return nil,errors.New("root-evaluation checkpoint version, run identity or offsets invalid")
 }
 f,err:=os.OpenFile(filepath.Join(dir,"tasks.jsonl"),os.O_RDWR,0600)
 if err!=nil{return nil,err}
 stat,err:=f.Stat()
 if err!=nil{_ =f.Close();return nil,err}
 if stat.Size()<p.Tail{
  _ =f.Close()
  return nil,fmt.Errorf("root-evaluation queue truncated: length=%d committed=%d",stat.Size(),p.Tail)
 }
 // Trailing entries came from an interrupted UNCOMMITTED directory listing.
 // This is evaluator staging, never raw USN evidence or published batches.
 if stat.Size()>p.Tail{
  if err:=f.Truncate(p.Tail);err!=nil{_ =f.Close();return nil,err}
  if err:=f.Sync();err!=nil{_ =f.Close();return nil,err}
 }
 return &Journal{dir:dir,queue:f,progress:p,pendingTail:p.Tail},nil
}
func (j *Journal) Dir()string{
 if j==nil{return ""}
 return j.dir
}
func (j *Journal) Close()error{
 if j==nil||j.queue==nil{return nil}
 return j.queue.Close()
}
func (j *Journal) Status()Progress{
 p:=j.progress
 p.Batches=append([]Batch(nil),p.Batches...)
 return p
}
func (j *Journal) Next()(path string,nextHead int64,ok bool,err error){
 if j==nil{return "",0,false,errors.New("nil root evaluation journal")}
 return j.NextAt(j.progress.Head)
}
// NextAt supports bounded checkpoint groups without moving the committed
// cursor. No new task becomes readable before its parent is durably committed.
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
func (j *Journal) AppendChild(path string)error{
 if j==nil||j.queue==nil{return errors.New("root-evaluation journal not open")}
 encoded,err:=encodeTask(path)
 if err!=nil{return err}
 n,err:=j.queue.WriteAt(encoded,j.pendingTail)
 if err!=nil{return err}
 if n!=len(encoded){return io.ErrShortWrite}
 j.pendingTail+=int64(n)
 return nil
}
// Commit happens AFTER the writer publishes and verifies all included spool
// manifests. A crash earlier replays the same task, with no false advancement.
func (j *Journal) Commit(nextHead int64,counts Counters,newBatches []Batch)error{
 if j==nil||j.queue==nil{return errors.New("root-evaluation journal not open")}
 if nextHead<j.progress.Head||nextHead>j.progress.Tail||
  j.pendingTail<j.progress.Tail{return errors.New("invalid root-evaluation durable cursor movement")}
 if counts.Entries<0||counts.FileObservations<0||
  counts.CollectionErrors<0||counts.HashErrors<0{
  return errors.New("negative root-evaluation evidence counts")
 }
 if err:=j.queue.Sync();err!=nil{return err}
 candidate:=j.progress
 candidate.Head=nextHead
 candidate.Tail=j.pendingTail
 candidate.Entries+=counts.Entries
 candidate.FileObservations+=counts.FileObservations
 candidate.CollectionErrors+=counts.CollectionErrors
 candidate.HashErrors+=counts.HashErrors
 candidate.Batches=append(append([]Batch(nil),j.progress.Batches...),newBatches...)
 prior:=j.progress
 j.progress=candidate
 if err:=j.saveProgress(false);err!=nil{j.progress=prior;return err}
 return nil
}
func (j *Journal) saveProgress(exclusive bool)error{
 data,err:=json.Marshal(j.progress)
 if err!=nil{return err}
 data=append(data,'\n')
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
