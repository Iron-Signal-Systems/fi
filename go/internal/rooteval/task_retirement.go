// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import(
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
)

const taskRetirementVersion="fi-baseline-task-retirement/1"

// TaskRetirement is one constant-size, authority-owned cumulative floor.
// The digest binds the last newly authorized full segment. The broker
// must finish its deletion before replacing this marker with a successor.
type TaskRetirement struct{
 Version string
 Root string
 RunID string
 StartedUTC string
 Floor int64
 SegmentSHA256 string
}

func TaskRetirementPath(dir string)(string,error){
 p,err:=CompletedTaskCleanupPath(dir)
 if err!=nil{return "",err}
 return filepath.Join(filepath.Dir(p),strings.Replace(filepath.Base(p),"baseline-","baseline-floor-",1)),nil
}

func NewTaskRetirement(p Progress,floor int64,sha string)(TaskRetirement,error){
 r:=TaskRetirement{taskRetirementVersion,p.Root,p.RunID,p.StartedUTC,floor,sha}
 return r,r.Validate(p)
}

func(r TaskRetirement)Validate(p Progress)error{
 if p.Version!=Version||p.Head<0||p.Tail<p.Head||r.Version!=taskRetirementVersion||
  r.Root==""||r.Root!=p.Root||r.RunID==""||r.RunID!=p.RunID||r.StartedUTC==""||r.StartedUTC!=p.StartedUTC||
  r.Floor<=0||(r.Floor%taskSegmentBytes!=0&&(p.Head!=p.Tail||r.Floor!=p.Tail))||r.Floor>p.Head||!validCleanupHash(r.SegmentSHA256){
  return errors.New("baseline retirement record is outside the durable traversal prefix")
 }
 return nil
}

func ReadTaskRetirement(dir string,p Progress)(TaskRetirement,error){
 var r TaskRetirement
 path,err:=TaskRetirementPath(dir)
 if err!=nil{return r,err}
 info,err:=os.Lstat(path)
 if err!=nil{return r,err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>1<<20{return r,errors.New("invalid baseline retirement record")}
 f,err:=openTaskSnapshot(path)
 if err!=nil{return r,err}
 defer f.Close()
 actual,err:=f.Stat()
 if err!=nil||!os.SameFile(info,actual){return r,errors.Join(err,errors.New("baseline retirement record changed"))}
 raw,err:=io.ReadAll(io.LimitReader(f,1<<20))
 if err!=nil||int64(len(raw))!=info.Size(){return r,errors.Join(err,errors.New("baseline retirement record length changed"))}
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if err:=dec.Decode(&r);err!=nil{return r,err}
 canonical,err:=json.Marshal(r)
 if err!=nil||!bytes.Equal(raw,canonical){return r,errors.Join(err,errors.New("noncanonical baseline retirement record"))}
 return r,r.Validate(p)
}

func taskRetirementFloorForProgress(dir string,p Progress)(int64,error){
 // Standalone diagnostic journals have no authority retirement namespace.
 // They may never treat missing committed segments as reclaimed.
 if _,err:=TaskRetirementPath(dir);err!=nil{return 0,nil}
 r,err:=ReadTaskRetirement(dir,p)
 if errors.Is(err,os.ErrNotExist){return 0,nil}
 if err!=nil{return 0,err}
 return r.Floor,nil
}

// TaskRetirementSegment identifies the exact final segment of a cumulative
// retirement record. A short segment is eligible only at a sealed head=tail.
func TaskRetirementSegment(floor int64)(name string,size uint64,err error){
 if floor<=0{return "",0,errors.New("invalid baseline retirement floor")}
 index:=(floor-1)/taskSegmentBytes
 return taskSegmentName(index),uint64(floor-index*taskSegmentBytes),nil
}

// NextTaskRetirement advances exactly one segment. The final partial
// segment is eligible only when the entire traversal is committed.
func NextTaskRetirement(p Progress,floor int64)(int64,bool,error){
 if p.Version!=Version||floor<0||floor>p.Head||p.Head>p.Tail||
  (floor%taskSegmentBytes!=0&&(floor!=p.Head||p.Head!=p.Tail)){
  return 0,false,errors.New("invalid baseline retirement progress")
 }
 // Retain task staging while a committed open evidence prefix has not
 // become a verified catalog member. The future live path may retire
 // incrementally only after its recovery proof is complete.
 if p.OpenBatch.Records!=0{return floor,false,nil}
 if floor==p.Tail{return floor,false,nil}
 if p.Head-floor>=taskSegmentBytes{return floor+taskSegmentBytes,true,nil}
 if p.Head==p.Tail&&p.Head>floor{return p.Head,true,nil}
 return floor,false,nil
}
