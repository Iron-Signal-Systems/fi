// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securitycapture

import (
 "context"
 "errors"
 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestRawRetentionPreservesBookmarkAndReopens(t *testing.T){
 ctx:=context.Background()
 dir:=t.TempDir()
 a:=NewAnchor("source","",true)
 s,err:=Open(dir,a,MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 initial:=s.InitialCursor()
 if err:=s.Append(batch(1,3));err!=nil{t.Fatal(err)}
 first:=s.Cursor()
 if err:=s.Append(batch(4));err!=nil{t.Fatal(err)}
 high:=s.Cursor()
 denied:=func(context.Context,Cursor,Cursor,[]Segment)(string,bool,error){return "",false,nil}
 if _,ok,err:=s.ReclaimVerifiedPrefix(ctx,first,denied);err!=nil||ok{t.Fatalf("unproven retention: %t %v",ok,err)}
 raw,err:=os.ReadFile(filepath.Join(dir,segmentName(1)));if err!=nil{t.Fatal(err)}
 exact:=func(_ context.Context,before,after Cursor,segments []Segment)(string,bool,error){
  if before!=initial||after!=first||len(segments)!=1||len(segments[0].Batch.Events)!=2||
   segments[0].Batch.Events[1].RawXML!=event(3).RawXML{t.Fatal("raw custody verification lost exact source")}
  return strings.Repeat("a",64),true,nil
 }
 n,ok,err:=s.ReclaimVerifiedPrefix(ctx,first,exact)
 if err!=nil||!ok||n!=uint64(len(raw))||s.Cursor()!=high||s.InitialCursor()!=initial{t.Fatalf("reclaim: %d %t %v",n,ok,err)}
 if _,err:=os.Stat(filepath.Join(dir,segmentName(1)));!os.IsNotExist(err){t.Fatal("original retained")}
 // Model durable floor publication followed by interrupted source removal.
 if err:=os.WriteFile(filepath.Join(dir,segmentName(1)),raw,0600);err!=nil{t.Fatal(err)}
 reopened,err:=OpenExisting(dir,a,MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 if reopened.Cursor()!=high||reopened.InitialCursor()!=initial{t.Fatal("restart changed source anchor")}
 if _,err:=os.Stat(filepath.Join(dir,segmentName(1)));!os.IsNotExist(err){t.Fatal("interrupted cleanup not resumed")}
 if _,_,_,err:=reopened.ReadNext(initial);err==nil{t.Fatal("processing accepted retired prefix")}
 seg,next,ok,err:=reopened.ReadNext(first)
 if err!=nil||!ok||seg.Sequence!=2||next!=high{t.Fatalf("resume: %t %v",ok,err)}
 if err:=reopened.Append(batch(9));err!=nil{t.Fatal(err)}
 if reopened.Cursor().RecordID!=9||reopened.Cursor().Sequence!=3{t.Fatal("bookmark continuity lost")}
 floor,_,err:=loadRetentionFloor(dir,initial);if err!=nil{t.Fatal(err)}
 floor.After.SHA256=strings.Repeat("b",64)
 changed,err:=retentionDigest(*floor);if err!=nil{t.Fatal(err)}
 floor.SHA256=changed
 if err:=validateRetentionFloor(*floor,initial);err==nil{t.Fatal("changed floor source hash accepted")}
}

func TestRawRetentionCompressedFiles(t *testing.T){
 dir:=t.TempDir()
 a:=NewAnchor("source","",true)
 if _,err:=Open(dir,a,MaxSegmentBytes);err!=nil{t.Fatal(err)}
 s,err:=OpenExistingCompressed(dir,a,MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 b:=batch(1)
 b.Events[0].RawXML=strings.Replace(b.Events[0].RawXML,"<EventData/>","<EventData>"+strings.Repeat("x",4096)+"</EventData>",1)
 if err:=s.Append(b);err!=nil{t.Fatal(err)}
 high:=s.Cursor()
 if _,err:=os.Stat(filepath.Join(dir,segmentName(1)+".gz"));err!=nil{t.Fatal(err)}
 n,ok,err:=s.ReclaimVerifiedPrefix(context.Background(),high,func(context.Context,Cursor,Cursor,[]Segment)(string,bool,error){return strings.Repeat("c",64),true,nil})
 if err!=nil||!ok||n==0{t.Fatalf("compressed reclaim: %d %t %v",n,ok,err)}
 s,err=OpenExistingCompressed(dir,a,MaxSegmentBytes)
 if err!=nil||s.Cursor()!=high{t.Fatalf("compressed restart: %v",err)}
 if err:=s.Append(batch(2));err!=nil{t.Fatal(err)}
}

func TestRetentionCapacityDenialAndVerifiedCredit(t *testing.T){
 dir:=t.TempDir()
 s,err:=Open(dir,NewAnchor("source","",true),MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 if err:=s.Append(batch(1));err!=nil{t.Fatal(err)}
 high:=s.Cursor()
 path:=filepath.Join(dir,segmentName(1))
 raw,err:=os.Stat(path);if err!=nil{t.Fatal(err)}
 denied:=errors.New("retention headroom exhausted")
 allow:=false
 var reserved,settled,credited uint64
 if err:=s.SetCapacityAuthority(capturecapacity.Authority{
  Reserve:func(n uint64)(func(uint64)error,error){reserved=n;if !allow{return nil,denied};return func(n uint64)error{settled+=n;return nil},nil},
  Poison:func()error{t.Fatal("unexpected poison");return nil},
  Credit:func(n uint64)error{if _,err:=os.Stat(path);!os.IsNotExist(err){t.Fatal("credit before deletion")};credited+=n;return nil},
 });err!=nil{t.Fatal(err)}
 proof:=func(context.Context,Cursor,Cursor,[]Segment)(string,bool,error){return strings.Repeat("a",64),true,nil}
 if n,ok,err:=s.ReclaimVerifiedPrefix(context.Background(),high,proof);!errors.Is(err,denied)||ok||n!=0||credited!=0{t.Fatalf("denial: %d %t %v",n,ok,err)}
 if _,err:=os.Stat(path);err!=nil{t.Fatal("denial removed source",err)}
 allow=true
 if n,ok,err:=s.ReclaimVerifiedPrefix(context.Background(),high,proof);err!=nil||!ok||n!=uint64(raw.Size()){t.Fatalf("reclaim: %d %t %v",n,ok,err)}
 floor,err:=os.Stat(filepath.Join(dir,securityRetentionFloorName));if err!=nil{t.Fatal(err)}
 if reserved!=uint64(floor.Size())||settled!=reserved||credited!=uint64(raw.Size()){t.Fatalf("reserved=%d settled=%d credit=%d",reserved,settled,credited)}
 if n,ok,err:=s.ReclaimVerifiedPrefix(context.Background(),high,proof);err!=nil||ok||n!=0||credited!=uint64(raw.Size()){t.Fatalf("duplicate credit: %d %t %v",n,ok,err)}
}
