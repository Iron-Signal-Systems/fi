// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import (
 "bytes"
 "errors"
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
func writeAccountedProgress(dir string,data []byte,exclusive bool,a *capturecapacity.Authority)error{
 if len(data)==0||len(data)>16<<20{return capturecapacity.ErrAuthority}
 path:=filepath.Join(dir,"progress.json")
 var prior uint64
 info,err:=os.Lstat(path)
 if err==nil{
  if exclusive||!info.Mode().IsRegular()||info.Size()<=0||info.Size()>16<<20{return capturecapacity.ErrAuthority}
  prior=uint64(info.Size())
 }else if !errors.Is(err,os.ErrNotExist)||!exclusive{return errors.Join(err,capturecapacity.ErrAuthority)}
 n:=uint64(len(data))
 finish,err:=a.Begin(n)
 if err!=nil{return err}
 var file *os.File
 if exclusive{file,err=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)}else{file,err=os.CreateTemp(dir,".checkpoint-*.tmp")}
 if err!=nil{return a.Fail(err)}
 name:=file.Name()
 defer file.Close()
 if !exclusive{defer os.Remove(name)}
 if count,err:=file.Write(data);err!=nil||count!=len(data){return a.Fail(errors.Join(err,io.ErrShortWrite))}
 if err:=file.Sync();err!=nil{return a.Fail(err)}
 if err:=file.Close();err!=nil{return a.Fail(err)}
 if !exclusive{if err:=os.Rename(name,path);err!=nil{return a.Fail(err)}}
 got,err:=os.ReadFile(path)
 if err!=nil||!bytes.Equal(got,data){return a.Fail(errors.Join(err,capturecapacity.ErrAuthority))}
 var growth uint64
 if n>prior{growth=n-prior}
 if err:=finish(growth);err!=nil{return a.Fail(err)}
 return nil
}
