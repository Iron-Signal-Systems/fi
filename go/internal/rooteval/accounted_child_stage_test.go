// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import(
 "errors"
 "os"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestAccountedChildStageReservesSpillAndQueueCopySeparately(t *testing.T){
 denied:=errors.New("capacity denied")
 deny:=false
 var charged,held uint64
 calls:=0
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  if deny{return nil,denied}
  calls++
  held+=n
  return func(growth uint64)error{if growth>n||held<n{t.Fatal("invalid settlement")};held-=n;charged+=growth;return nil},nil
 },Poison:func()error{t.Fatal("ordinary denial poisoned");return nil}}
 j,err:=OpenAccounted(t.TempDir(),"root","run","start",a);if err!=nil{t.Fatal(err)}
 defer j.Close()
 s,err:=j.NewChildStage();if err!=nil{t.Fatal(err)}
 defer s.Close()
 path:=strings.Repeat("a",8192)
 for i:=0;i<7;i++{if err:=s.Append(path);err!=nil{t.Fatal(err)}}
 initial:=s.size
 deny=true
 if err:=s.Append(path);!errors.Is(err,denied){t.Fatalf("spill denial: %v",err)}
 if s.file!=nil||s.size!=initial||held!=0{t.Fatal("denied spill mutated stage")}
 deny=false
 previousCalls:=calls
 for i:=0;i<50;i++{if err:=s.Append(path);err!=nil{t.Fatal(err)}}
 if s.file==nil||held!=1<<20||calls!=previousCalls+1{t.Fatal("spill was not chunk-reserved")}
 if err:=s.Seal();err!=nil{t.Fatal(err)}
 priorTail,priorCharge:=j.pendingTail,charged
 deny=true
 if err:=j.AppendChildStage(s);!errors.Is(err,denied){t.Fatal(err)}
 if j.pendingTail!=priorTail||charged!=priorCharge{t.Fatal("denied queue copy advanced")}
 deny=false
 if err:=j.AppendChildStage(s);err!=nil{t.Fatal(err)}
 if charged-priorCharge!=uint64(s.size)||j.pendingTail-priorTail!=s.size{t.Fatal("queue copy not charged")}
 name:=s.file.Name()
 if err:=s.Close();err!=nil{t.Fatal(err)}
 if _,err:=os.Stat(name);!errors.Is(err,os.ErrNotExist)||held!=0{t.Fatal("temporary reservation not retired")}
}
