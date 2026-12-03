// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package operation

import (
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "golang.org/x/sys/windows"
)

// The caller is the exclusive operation owner inside an admitted state
// directory. Reserve exact append growth; never mutate on denial.
func appendAccountedOperationEntry(path string,entry JournalEntry,a capturecapacity.Authority)error{
 if !a.Valid()||!filepath.IsAbs(path){return capturecapacity.ErrAuthority}
 raw,err:=json.Marshal(entry)
 if err!=nil||len(raw)==0||len(raw)>=1<<20{return errors.Join(err,capturecapacity.ErrAuthority)}
 raw=append(raw,'\n')
 var prior int64
 info,err:=os.Lstat(path)
 if err==nil{
  if !info.Mode().IsRegular()||info.Size()<0{return capturecapacity.ErrAuthority}
  prior=info.Size()
 }else if !errors.Is(err,os.ErrNotExist){return err}
 finish,err:=a.Begin(uint64(len(raw)))
 if err!=nil{return err}
 f,err:=os.OpenFile(path,os.O_CREATE|os.O_APPEND|os.O_RDWR,0600)
 if err!=nil{return a.Fail(err)}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!opened.Mode().IsRegular()||opened.Size()!=prior||(info!=nil&&!os.SameFile(info,opened)){return a.Fail(errors.Join(err,capturecapacity.ErrAuthority))}
 if n,err:=f.Write(raw);err!=nil||n!=len(raw){return a.Fail(errors.Join(err,io.ErrShortWrite))}
 if err:=f.Sync();err!=nil{return a.Fail(err)}
 got:=make([]byte,len(raw))
 if n,err:=f.ReadAt(got,prior);err!=nil||n!=len(raw)||!bytes.Equal(got,raw){return a.Fail(errors.Join(err,capturecapacity.ErrAuthority))}
 after,err:=f.Stat()
 if err!=nil||after.Size()!=prior+int64(len(raw)){return a.Fail(errors.Join(err,capturecapacity.ErrAuthority))}
 if err:=f.Close();err!=nil{return a.Fail(err)}
 if err:=finish(uint64(len(raw)));err!=nil{return a.Fail(err)}
 return nil
}

func publishAccountedOperationRelease(path string,raw []byte,a capturecapacity.Authority)error{
 if !a.Valid()||!filepath.IsAbs(path)||len(raw)==0||len(raw)>4<<20{return capturecapacity.ErrAuthority}
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return capturecapacity.ErrAuthority}
 finish,err:=a.Begin(uint64(len(raw)))
 if err!=nil{return err}
 f,err:=os.CreateTemp(filepath.Dir(path),".fi-operation-release-")
 if err!=nil{return a.Fail(err)}
 defer f.Close()
 // On uncertain failure preserve staged bytes for native reconciliation.
 if n,err:=f.Write(raw);err!=nil||n!=len(raw){return a.Fail(errors.Join(err,io.ErrShortWrite))}
 if err:=f.Sync();err!=nil{return a.Fail(err)}
 if err:=f.Close();err!=nil{return a.Fail(err)}
 src,err:=windows.UTF16PtrFromString(f.Name())
 if err!=nil{return a.Fail(err)}
 dst,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return a.Fail(err)}
 if err:=windows.MoveFileEx(src,dst,windows.MOVEFILE_WRITE_THROUGH);err!=nil{return a.Fail(err)}
 got,err:=os.ReadFile(path)
 if err!=nil||!bytes.Equal(got,raw){return a.Fail(errors.Join(err,capturecapacity.ErrAuthority))}
 if err:=finish(uint64(len(raw)));err!=nil{return a.Fail(err)}
 return nil
}
