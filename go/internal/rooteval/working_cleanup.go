// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import(
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const completedTaskCleanupVersion="fi-baseline-working-cleanup/1"

type CompletedTaskCleanup struct{
 Version string
 Progress Progress
 CatalogSHA256,TaskSHA256,CustodySHA256 string
}

// Only a native bounded producer run has a protected authority cleanup
// namespace. The key binds the complete producer/scope/run relative path;
// no marker is admitted from a producer-controlled run directory.
func CompletedTaskCleanupPath(dir string)(string,error){
 run:=filepath.Base(dir)
 runs:=filepath.Dir(dir)
 scope:=filepath.Dir(runs)
 family:=filepath.Dir(scope)
 state:=filepath.Dir(family)
 producer:=filepath.Dir(state)
 working:=filepath.Dir(producer)
 if !filepath.IsAbs(dir)||filepath.Base(runs)!="runs"||filepath.Base(state)!="state"||run=="."||run==".."||
  (filepath.Base(producer)!="collector"||filepath.Base(family)!="server-baselines")&&
  (filepath.Base(producer)!="governed-collector"||filepath.Base(family)!="root-evaluations"){
  return "",errors.New("completed task cleanup is not a bounded baseline run")
 }
 rel,err:=filepath.Rel(working,dir)
 if err!=nil||!filepath.IsLocal(rel){return "",errors.New("invalid baseline cleanup path")}
 h:=sha256.Sum256([]byte(strings.ToLower(filepath.ToSlash(rel))))
 return filepath.Join(working,"retirement","baseline-"+hex.EncodeToString(h[:])+".json"),nil
}
func validCleanupHash(s string)bool{
 b,err:=hex.DecodeString(s)
 return err==nil&&len(b)==32&&strings.ToLower(s)==s
}
func NewCompletedTaskCleanup(p Progress,catalog,task,proof string)(CompletedTaskCleanup,error){
 r:=CompletedTaskCleanup{completedTaskCleanupVersion,p,catalog,task,proof}
 if err:=r.Validate(p,catalog);err!=nil{return CompletedTaskCleanup{},err}
 return r,nil
}
func(r CompletedTaskCleanup)Validate(p Progress,catalog string)error{
 if r.Version!=completedTaskCleanupVersion||r.Progress!=p||p.Version!=Version||p.Head!=p.Tail||p.Tail<=0||
  p.OpenBatch!=(spool.OpenBatchPrefix{})||p.CompletionRanges!=""||r.CatalogSHA256!=catalog||!validCleanupHash(catalog)||!validCleanupHash(r.TaskSHA256)||!validCleanupHash(r.CustodySHA256){
  return errors.New("completed task cleanup proof differs from sealed baseline")
 }
 return nil
}
func ReadCompletedTaskCleanup(dir string)(CompletedTaskCleanup,error){
 var r CompletedTaskCleanup
 path,err:=CompletedTaskCleanupPath(dir)
 if err!=nil{return r,err}
 info,err:=os.Lstat(path)
 if err!=nil{return r,err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>4<<20{return r,errors.New("invalid authority cleanup marker")}
 f,err:=os.Open(path)
 if err!=nil{return r,err}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(info,opened){return r,errors.New("authority cleanup marker changed")}
 raw,err:=io.ReadAll(io.LimitReader(f,4<<20))
 if err!=nil||int64(len(raw))!=info.Size(){return r,errors.New("authority cleanup marker length differs")}
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if err:=dec.Decode(&r);err!=nil{return r,err}
 canonical,err:=json.Marshal(r)
 if err!=nil||!bytes.Equal(canonical,raw){return r,errors.New("authority cleanup marker is not canonical")}
 return r,nil
}
func VerifyCompletedTaskCleanup(dir string,p Progress,catalog string)error{
 r,err:=ReadCompletedTaskCleanup(dir)
 if err!=nil{return err}
 return r.Validate(p,catalog)
}
