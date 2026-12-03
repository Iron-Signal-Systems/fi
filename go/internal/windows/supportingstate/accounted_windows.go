// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package supportingstate

import (
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

const maxAccountedStateBytes=64<<20

// A bounded producer owns this exact path. New state may be initialized
// only by its admitted owner; subsequent merges may never drop a known SID.
// Compare the caller's snapshot to disk before constructing a replacement.
func MergeAccounted(path string,current State,newSIDs []string,a capturecapacity.Authority)(State,error){
 if !a.Valid()||!filepath.IsAbs(path){return State{},capturecapacity.ErrAuthority}
 if err:=Validate(current);err!=nil{return State{},err}
 old,err:=LoadAccounted(path)
 exists:=err==nil
 if exists{
  if !reflect.DeepEqual(old,current){return State{},errors.New("supporting SID snapshot changed")}
 }else if !errors.Is(err,os.ErrNotExist){return State{},err
 }else if len(current.RelevantSIDs)!=0{return State{},errors.New("missing original supporting SID state")}
 // mergeWithSave may reuse the slice, so keep the old snapshot immutable.
 current.RelevantSIDs=append([]string(nil),current.RelevantSIDs...)
 unchanged:=false
 merged,err:=mergeWithSave(path,current,newSIDs,func(path string,value State)error{
  if exists&&equalSIDs(old.RelevantSIDs,value.RelevantSIDs){unchanged=true;return nil}
  return saveAccounted(path,value,a)
 })
 if err==nil&&unchanged{return old,nil}
 return merged,err
}

func equalSIDs(a,b []string)bool{
 if len(a)!=len(b){return false}
 for i:=range a{if a[i]!=b[i]{return false}}
 return true
}

func LoadAccounted(path string)(State,error){
 if !filepath.IsAbs(path){return State{},capturecapacity.ErrAuthority}
 info,err:=os.Lstat(path)
 if err!=nil{return State{},err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>maxAccountedStateBytes{return State{},capturecapacity.ErrAuthority}
 return Load(path)
}

func saveAccounted(path string,value State,a capturecapacity.Authority)error{
 if err:=Validate(value);err!=nil{return err}
 raw,err:=json.MarshalIndent(value,"","  ")
 if err!=nil||len(raw)>=maxAccountedStateBytes{return errors.Join(err,capturecapacity.ErrAuthority)}
 raw=append(raw,'\n')
 var prior uint64
 info,err:=os.Lstat(path)
 if err==nil{
  if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>maxAccountedStateBytes{return capturecapacity.ErrAuthority}
  prior=uint64(info.Size())
 }else if !errors.Is(err,os.ErrNotExist){return err}
 n:=uint64(len(raw))
 finish,err:=a.Begin(n)
 if err!=nil{return err}
 temp,err:=os.CreateTemp(filepath.Dir(path),".fi-supporting-sids-*.tmp")
 if err!=nil{return a.Fail(err)}
 defer temp.Close()
 // Retain any uncertain temporary file for exclusive native reconciliation.
 if count,err:=temp.Write(raw);err!=nil||count!=len(raw){return a.Fail(errors.Join(err,io.ErrShortWrite))}
 if err:=temp.Sync();err!=nil{return a.Fail(err)}
 if err:=temp.Close();err!=nil{return a.Fail(err)}
 if err:=replaceFile(temp.Name(),path);err!=nil{return a.Fail(err)}
 got,err:=os.ReadFile(path)
 if err!=nil||!bytes.Equal(got,raw){return a.Fail(errors.Join(err,capturecapacity.ErrAuthority))}
 var growth uint64
 if n>prior{growth=n-prior}
 if err:=finish(growth);err!=nil{return a.Fail(err)}
 return nil
}
