// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import (
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strconv"
 "strings"
 "sync"
)

// Logical task offsets never change. Fixed byte segments allow whole
// completed prefixes to be retired without copying the outstanding queue.
// Records may span segments. Only the durable contiguous completion head,
// not the dispatch cursor or a sparse completion, authorizes retirement.
// The native storage authority must independently admit and reclaim files;
// this stream deliberately has no live deletion or byte-credit capability.
const taskSegmentBytes int64 = 16 << 20

type taskSegmentStream struct {
 mu sync.RWMutex
 dir string
 width int64
 floor,tail int64
 closed bool
 // The single append owner keeps only the current segment open.
 writer *os.File
 writerIndex int64
}

func taskSegmentName(index int64)string{
 return fmt.Sprintf("tasks-%020d.jsonl",index)
}
func parseTaskSegmentName(name string)(int64,bool){
 if len(name)!=len(taskSegmentName(0))||!strings.HasPrefix(name,"tasks-")||!strings.HasSuffix(name,".jsonl"){return 0,false}
 n,err:=strconv.ParseInt(name[6:26],10,64)
 return n,err==nil&&n>=0&&taskSegmentName(n)==name
}

func newTaskSegmentStream(dir string,width int64)(*taskSegmentStream,error){
 if !filepath.IsAbs(dir)||width<=0||width>taskSegmentBytes{return nil,errors.New("invalid task segment stream geometry")}
 info,err:=os.Lstat(dir)
 if err!=nil{return nil,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return nil,errors.New("task segment namespace is not a real directory")}
 return &taskSegmentStream{dir:dir,width:width,writerIndex:-1},nil
}

func(q *taskSegmentStream)path(index int64)string{return filepath.Join(q.dir,taskSegmentName(index))}

// Whole segments entirely below a durable head may be retired. The
// returned floor is a byte boundary, not necessarily a task boundary.
func taskRetirementFloor(head,width int64)(int64,error){
 if head<0||width<=0||width>taskSegmentBytes{return 0,errors.New("invalid task retirement boundary")}
 return head-head%width,nil
}

// Open validates the retained interval and discards only uncommitted
// staging beyond tail. The floor MUST already have been independently
// authorized by a protected durable retirement record. Missing data in
// [floor,tail) is always fatal. Files below floor are left untouched
// for the authority's restartable reclamation, never deleted here.
func openTaskSegmentStream(dir string,width,floor,tail int64)(*taskSegmentStream,error){
 q,err:=newTaskSegmentStream(dir,width)
 if err!=nil{return nil,err}
 if floor<0||tail<floor||(floor%width!=0&&floor!=tail){return nil,errors.New("invalid retained task interval")}
 staging,truncate,truncateSize,err:=inspectTaskSegments(q,floor,tail)
 if err!=nil{return nil,err}
 // Validate the entire retained interval before any recovery mutation.
 if truncate!=""{
  f,err:=os.OpenFile(truncate,os.O_RDWR,0600)
  if err!=nil{return nil,err}
  e:=f.Truncate(truncateSize)
  if e==nil{e=f.Sync()}
  if err:=errors.Join(e,f.Close());err!=nil{return nil,err}
 }
 for _,path:=range staging{if err:=os.Remove(path);err!=nil{return nil,err}}
 q.floor,q.tail=floor,tail
 return q,nil
}

// Inspect without opening a writer or deleting uncommitted staging.
func inspectTaskSegments(q *taskSegmentStream,floor,tail int64)(staging []string,truncate string,truncateSize int64,err error){
 if q==nil||floor<0||tail<floor||(floor%q.width!=0&&floor!=tail){return nil,"",0,errors.New("invalid retained task interval")}
 entries,err:=os.ReadDir(q.dir)
 if err!=nil{return nil,"",0,err}
 return inspectTaskSegmentEntries(q,floor,tail,entries)
}

// Separate enumeration from validation for deterministic race testing.
func inspectTaskSegmentEntries(q *taskSegmentStream,floor,tail int64,entries []os.DirEntry)(staging []string,truncate string,truncateSize int64,err error){
 width:=q.width
 first:=floor/width
 if floor%width!=0{first++}
 end:=tail/width
 if tail%width!=0{end++}
 expected:=first
 // os.ReadDir returns lexical order; canonical fixed-width names
 // preserve numeric order and permit a bounded linear continuity check.
 for _,e:=range entries{
  if !strings.HasPrefix(e.Name(),"tasks-"){continue}
  index,ok:=parseTaskSegmentName(e.Name())
  if !ok{return nil,"",0,errors.New("noncanonical task segment name")}
  // Only the already authorized prefix may disappear during inspection.
  info,err:=e.Info()
  if index<first&&errors.Is(err,os.ErrNotExist){continue}
  if err!=nil{return nil,"",0,err}
  if !info.Mode().IsRegular()||info.Size()<0||info.Size()>width{return nil,"",0,errors.New("invalid task segment file")}
  if index<first{continue}
  if index>=end{staging=append(staging,q.path(index));continue}
  if index!=expected{return nil,"",0,errors.New("missing committed task segment")}
  need:=width
  if index==end-1&&tail%width!=0{need=tail%width}
  if info.Size()<need{return nil,"",0,errors.New("truncated committed task segment")}
  if info.Size()>need{truncate=q.path(index);truncateSize=need}
  expected++
 }
 if expected!=end{return nil,"",0,errors.New("missing committed task segment")}
 return staging,truncate,truncateSize,nil
}

func(q *taskSegmentStream)closeWriter()error{
 if q.writer==nil{return nil}
 err:=errors.Join(q.writer.Sync(),q.writer.Close())
 q.writer=nil
 q.writerIndex=-1
 return err
}

func(q *taskSegmentStream)appendHandle(index,offset int64)(*os.File,error){
 if q.writer!=nil&&q.writerIndex==index{return q.writer,nil}
 if err:=q.closeWriter();err!=nil{return nil,err}
 flags:=os.O_RDWR
 if offset==0{flags|=os.O_CREATE|os.O_EXCL}
 f,err:=os.OpenFile(q.path(index),flags,0600)
 if err!=nil{return nil,err}
 info,err:=f.Stat()
 if err!=nil||!info.Mode().IsRegular()||info.Size()!=offset{
  return nil,errors.Join(err,f.Close(),errors.New("task append segment length changed"))
 }
 q.writer,q.writerIndex=f,index
 return f,nil
}

// WriteAt is append-only. Existing task and completion offsets cannot
// be overwritten. A failed partial write requires caller recovery.
func(q *taskSegmentStream)WriteAt(p []byte,off int64)(int,error){
 q.mu.Lock();defer q.mu.Unlock()
 if q.closed||off!=q.tail||int64(len(p))>int64(^uint64(0)>>1)-off{return 0,errors.New("invalid task segment append offset")}
 total:=0
 for len(p)>0{
  index,within:=q.tail/q.width,q.tail%q.width
  n:=len(p)
  if int64(n)>q.width-within{n=int(q.width-within)}
  f,err:=q.appendHandle(index,within)
  if err!=nil{return total,err}
  wrote,err:=f.WriteAt(p[:n],within)
  total+=wrote
  q.tail+=int64(wrote)
  if err!=nil{return total,err}
  if wrote!=n{return total,io.ErrShortWrite}
  p=p[n:]
 }
 return total,nil
}

// Readers hold a short shared lock only during bounded ReadAt calls.
// No handle escapes the call, so a future native retire operation can
// close/pin/delete whole segments without racing a live reader.
func(q *taskSegmentStream)ReadAt(p []byte,off int64)(int,error){
 q.mu.RLock();defer q.mu.RUnlock()
 if q.closed||off<q.floor||off>q.tail{return 0,errors.New("task read outside retained interval")}
 total:=0
 for len(p)>0&&off<q.tail{
  index,within:=off/q.width,off%q.width
  n:=len(p)
  if int64(n)>q.width-within{n=int(q.width-within)}
  if int64(n)>q.tail-off{n=int(q.tail-off)}
  f,err:=os.Open(q.path(index))
  if err!=nil{return total,err}
  got,e:=f.ReadAt(p[:n],within)
  closeErr:=f.Close()
  total+=got;off+=int64(got);p=p[got:]
  if e!=nil||closeErr!=nil{return total,errors.Join(e,closeErr)}
  if got!=n{return total,io.ErrUnexpectedEOF}
 }
 if len(p)>0{return total,io.EOF}
 return total,nil
}
func(q *taskSegmentStream)Sync()error{
 q.mu.Lock();defer q.mu.Unlock()
 if q.closed{return errors.New("task stream closed")}
 // A full segment is immutable after append. Release its writable
 // handle before the checkpoint is published so the native authority
 // can pin it against writes even if there is no subsequent append.
 if q.writer!=nil{
  if q.tail%q.width==0{return q.closeWriter()}
  return q.writer.Sync()
 }
 return nil
}
func(q *taskSegmentStream)Close()error{
 q.mu.Lock();defer q.mu.Unlock()
 if q.closed{return nil}
 q.closed=true
 return q.closeWriter()
}
