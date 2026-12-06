// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import (
 "bytes"
 "errors"
 "encoding/json"
 "fmt"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

// No per-record broker calls for manifest catalogs: one reservation
// covers the complete checkpoint's catalog suffix.
func reserveJournalBytes(a *capturecapacity.Authority,n uint64)(func(uint64)error,error){
 if a==nil||n==0{return func(uint64)error{return nil},nil}
 return a.Begin(n)
}
func failJournalBytes(a *capturecapacity.Authority,err error)error{
 if a==nil{return err}
 return a.Fail(err)
}

// reserveJournalCheckpoint admits one exact transaction for catalog/task
// growth and the entire temporary checkpoint. The returned operation may
// run only after the caller has synced both journal files. Ordinary
// admission denial never changes disk state or the in-memory progress.
// No shrink credit is granted for the superseded checkpoint.
func reserveJournalCheckpoint(a *capturecapacity.Authority,dir string,next Progress,exclusive bool,appendBytes uint64)(func()error,error){
 data,err:=json.Marshal(next)
 if err!=nil{return nil,err}
 data=append(data,'\n')
 if len(data)==0||len(data)>16<<20{return nil,capturecapacity.ErrAuthority}
 if a==nil{return func()error{return writeProgressFile(dir,data,exclusive)},nil}
 path:=filepath.Join(dir,"progress.json")
 var prior uint64
 info,err:=os.Lstat(path)
 if err==nil{
  if exclusive||!info.Mode().IsRegular()||info.Size()<=0||info.Size()>16<<20{return nil,capturecapacity.ErrAuthority}
  prior=uint64(info.Size())
 }else if !errors.Is(err,os.ErrNotExist)||!exclusive{return nil,errors.Join(err,capturecapacity.ErrAuthority)}
 n:=uint64(len(data))
 if appendBytes>^uint64(0)-n{return nil,capturecapacity.ErrAuthority}
 finish,err:=a.Begin(appendBytes+n)
 if err!=nil{return nil,err}
 committed:=false
 return func()error{
  if committed{return a.Fail(capturecapacity.ErrAuthority)}
  committed=true
  if err:=writeProgressFile(dir,data,exclusive);err!=nil{return a.Fail(err)}
  got,err:=os.ReadFile(path)
  if err!=nil||!bytes.Equal(got,data){return a.Fail(errors.Join(err,capturecapacity.ErrAuthority))}
  growth:=appendBytes
  if n>prior{growth+=n-prior}
  if err:=finish(growth);err!=nil{return a.Fail(err)}
  return nil
 },nil
}

// Both accounted and diagnostic journals use the same checkpoint format
// and atomic replacement. The accounted caller reserves before any writes.
func writeProgressFile(dir string,data []byte,exclusive bool)error{
 path:=filepath.Join(dir,"progress.json")
 var file *os.File
 var err error
 if exclusive{file,err=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)}else{file,err=os.CreateTemp(dir,".checkpoint-*.tmp")}
 if err!=nil{return err}
 name:=file.Name()
 defer file.Close()
 if !exclusive{defer os.Remove(name)}
 if count,err:=file.Write(data);err!=nil||count!=len(data){return errors.Join(err,io.ErrShortWrite)}
 if err:=file.Sync();err!=nil{return err}
 if err:=file.Close();err!=nil{return err}
 if !exclusive{if err:=replaceProgressFile(name,path);err!=nil{return fmt.Errorf("root-evaluation atomic checkpoint replace failed: %w",err)}}
 return nil
}
