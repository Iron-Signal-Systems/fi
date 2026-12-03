// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package supportingstate

import(
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestAccountedSIDStateMergeDenialAndNoop(t *testing.T){
 path:=filepath.Join(t.TempDir(),DefaultStateFileName)
 old,err:=New("FS","fs.example.local","example.local","S-1-5-21-1-2-3",nil)
 if err!=nil{t.Fatal(err)}
 deny:=true
 denied:=errors.New("capacity denied")
 var charged uint64
 calls:=0
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  calls++
  if deny{return nil,denied}
  return func(actual uint64)error{if actual>n{t.Fatal("excess settlement")};charged+=actual;return nil},nil
 },Poison:func()error{t.Fatal("unexpected poison");return nil}}
 sid:="S-1-5-21-1-2-3-1000"
 if _,err:=MergeAccounted(path,old,[]string{sid},a);!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(path);!os.IsNotExist(err){t.Fatal("denied write")}
 deny=false
 first,err:=MergeAccounted(path,old,[]string{sid},a)
 if err!=nil{t.Fatal(err)}
 onDisk,err:=LoadAccounted(path)
 if err!=nil||!reflect.DeepEqual(first,onDisk){t.Fatal("state differs",err)}
 info,err:=os.Stat(path)
 if err!=nil||charged!=uint64(info.Size()){t.Fatal("initial charge mismatch",err)}
 before:=calls
 same,err:=MergeAccounted(path,first,[]string{sid},a)
 if err!=nil||calls!=before||!reflect.DeepEqual(same,first){t.Fatal("no-op rewrote state",err)}
 if _,err:=MergeAccounted(path,old,nil,a);err==nil{t.Fatal("stale state accepted")}
 second,err:=MergeAccounted(path,first,[]string{"S-1-5-21-1-2-3-1001"},a)
 if err!=nil||len(second.RelevantSIDs)!=2{t.Fatal("merge",err)}
 info,err=os.Stat(path)
 if err!=nil||charged!=uint64(info.Size()){t.Fatal("replacement charge mismatch",err)}
}
