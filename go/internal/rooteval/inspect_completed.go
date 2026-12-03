// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package rooteval

import (
 "bytes"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
)

// InspectCompleted is a strictly read-only completed-run verifier. The
// metadata publisher has no authority to open a producer's queue for
// writing, truncate staging or initialize a missing checkpoint.
func InspectCompleted(dir,root,runID,started string,visit func(Batch)error)(Progress,string,error){
 var zero Progress
 if root==""||runID==""||started==""||visit==nil{
  return zero,"",errors.New("completed evaluation requires exact run authority and catalog visitor")
 }
 readRegular:=func(name string)(*os.File,error){
  path:=filepath.Join(dir,name)
  before,err:=os.Lstat(path)
  if err!=nil{return nil,err}
  if !before.Mode().IsRegular(){return nil,errors.New("completed evaluation object is not regular")}
  f,err:=os.Open(path)
  if err!=nil{return nil,err}
  info,err:=f.Stat()
  if err!=nil||!os.SameFile(before,info){_ =f.Close();return nil,errors.New("completed evaluation object changed")}
  return f,nil
 }
 progress,err:=readRegular("progress.json")
 if err!=nil{return zero,"",err}
 const maxProgress=4<<20
 raw,readErr:=io.ReadAll(io.LimitReader(progress,maxProgress+1))
 if err:=errors.Join(readErr,progress.Close());err!=nil{return zero,"",err}
 if len(raw)>maxProgress{return zero,"",errors.New("completed evaluation checkpoint exceeds bound")}
 var p Progress
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if err:=dec.Decode(&p);err!=nil{return zero,"",err}
 var extra any
 if err:=dec.Decode(&extra);err!=io.EOF{return zero,"",errors.New("trailing completed evaluation checkpoint")}
 if p.Version!=Version||p.Root!=root||p.RunID!=runID||p.StartedUTC!=started||
  p.Head!=p.Tail||p.Tail<=0||p.CompletionRanges!=""||p.Entries<0||p.ManifestTail<0||p.BatchCount<0||
  p.FileObservations<0||p.IncompleteObservations<0||p.CollectionErrors<0||p.HashErrors<0||
  p.DelegatedNamespaces<0||p.DelegatedNamespaces>p.Entries{
  return zero,"",errors.New("completed evaluation identity, offsets or counters invalid")
 }
 tasks,err:=readRegular("tasks.jsonl")
 absent:=errors.Is(err,os.ErrNotExist)
 if !absent{
  if err!=nil{return zero,"",err}
  taskInfo,err:=tasks.Stat()
  closeErr:=tasks.Close()
  if err:=errors.Join(err,closeErr);err!=nil{return zero,"",err}
  if taskInfo.Size()!=p.Tail{return zero,"",errors.New("completed evaluation task file length differs from sealed checkpoint")}
 }
 manifests,err:=readRegular("manifests.jsonl")
 if err!=nil{return zero,"",err}
 defer manifests.Close()
 info,err:=manifests.Stat()
 if err!=nil{return zero,"",err}
 if info.Size()!=p.ManifestTail{return zero,"",errors.New("completed evaluation manifest length differs from sealed checkpoint")}
 j:=&Journal{manifests:manifests,progress:p}
 digest,err:=j.CatalogSHA256()
 if err!=nil{return zero,"",err}
 if err:=j.ForEachBatch(visit);err!=nil{return zero,"",err}
 after,err:=j.CatalogSHA256()
 if err!=nil{return zero,"",err}
 if after!=digest{return zero,"",fmt.Errorf("completed evaluation catalog changed during verification")}
 if absent{if err:=VerifyCompletedTaskCleanup(dir,p,digest);err!=nil{return zero,"",err}}
 return p,digest,nil
}
