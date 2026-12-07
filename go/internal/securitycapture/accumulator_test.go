// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture

import(
 "errors"
 "strings"
 "testing"
 "time"
)

func TestAccumulatorCombinesNativeReadsAndResumesExactBookmark(t *testing.T){
 dir:=t.TempDir()
 anchor:=NewAnchor("fixture","",true)
 s,err:=Open(dir,anchor,64<<20)
 if err!=nil{t.Fatal(err)}
 a,err:=NewAccumulator(s.Append)
 if err!=nil{t.Fatal(err)}
 now:=time.Now()
 for i:=uint64(0);i<16;i++{
  ids:=make([]uint64,32)
  for j:=range ids{ids[j]=i*32+uint64(j)+1}
  if err:=a.Add(now,batch(ids...));err!=nil{t.Fatal(err)}
  if i<15&&s.Cursor().Sequence!=0{t.Fatal("native read prematurely advanced durable bookmark")}
 }
 got:=s.Cursor()
 if got.Sequence!=1||got.RecordID!=512||got.Records!=512{t.Fatalf("cursor: %+v",got)}
 if !a.Deadline().IsZero(){t.Fatal("empty segment has deadline")}
 if err:=a.Add(now,batch(513,514));err!=nil{t.Fatal(err)}
 if a.Deadline()!=now.Add(CaptureMaxAge)||s.Cursor()!=got{t.Fatal("partial capture advanced cursor")}
 if err:=a.Flush();err!=nil{t.Fatal(err)}
 reopened,err:=Open(dir,anchor,64<<20)
 if err!=nil{t.Fatal(err)}
 if reopened.Cursor()!=s.Cursor()||reopened.Cursor().RecordID!=514{t.Fatal("restart lost exact bookmark")}
}

func TestAccumulatorBytesAndAgeCloseOnlyCompleteChunks(t *testing.T){
 now:=time.Now()
 var got []Batch
 a,err:=NewAccumulator(func(b Batch)error{got=append(got,b);return nil})
 if err!=nil{t.Fatal(err)}
 b:=func(size int,mark string)Batch{return Batch{Events:[]Event{{RawXML:strings.Repeat("x",size),CapturedUTC:now}},BookmarkXML:mark}}
 if err:=a.Add(now,b(MaxEventBytes,"one"));err!=nil{t.Fatal(err)}
 if err:=a.Add(now,b(MaxEventBytes,"two"));err!=nil{t.Fatal(err)}
 if len(got)!=1||len(got[0].Events)!=2||got[0].BookmarkXML!="two"{t.Fatal("byte boundary lost membership")}
 if err:=a.Add(now,b(10,"three"));err!=nil{t.Fatal(err)}
 if err:=a.Add(now.Add(CaptureMaxAge),b(10,"four"));err!=nil{t.Fatal(err)}
 if len(got)!=2||got[1].BookmarkXML!="three"{t.Fatal("age boundary lost previous bookmark")}
 if err:=a.Flush();err!=nil{t.Fatal(err)}
 if len(got)!=3||got[2].BookmarkXML!="four"{t.Fatal("final partial lost")}
 if err:=a.Flush();err!=nil||len(got)!=3{t.Fatal("empty flush published")}
}

func TestAccumulatorFailureStopsLaterNativeChunks(t *testing.T){
 now:=time.Now()
 calls:=0
 failure:=errors.New("fixture durable failure")
 a,err:=NewAccumulator(func(Batch)error{calls++;return failure})
 if err!=nil{t.Fatal(err)}
 if err:=a.Add(now,batch(1));err!=nil{t.Fatal(err)}
 if err:=a.Add(now.Add(CaptureMaxAge),batch(2));!errors.Is(err,failure){t.Fatalf("failure: %v",err)}
 if err:=a.Add(now,batch(3));err==nil{t.Fatal("failed owner accepted later chunk")}
 if err:=a.Flush();err==nil||calls!=1{t.Fatal("failed owner retried uncertain commit")}
}
