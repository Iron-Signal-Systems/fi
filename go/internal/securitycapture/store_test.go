// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securitycapture

import (
	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func bookmark(id uint64)string{return fmt.Sprintf("<BookmarkList><Bookmark Channel=\"Security\" RecordId=\"%d\" IsCurrent=\"true\"/></BookmarkList>",id)}
func event(id uint64)Event{return Event{fmt.Sprintf("<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventRecordID>%d</EventRecordID><Channel>Security</Channel></System><EventData/></Event>",id),time.Unix(100,0).UTC()}}
func batch(ids ...uint64)Batch{
	b:=Batch{BookmarkXML:bookmark(ids[len(ids)-1])}
	for _,id:=range ids{b.Events=append(b.Events,event(id))}
	return b
}

func TestCaptureCommitRecoveryAndIdentity(t *testing.T){
	dir:=t.TempDir()
	a:=NewAnchor("iss-fs-22b.iss.local",bookmark(10),false)
	s,err:=Open(dir,a,MaxSegmentBytes)
	if err!=nil{t.Fatal(err)}
	for _,b:=range []Batch{batch(11,15),batch(16,20,25)}{if err:=s.Append(b);err!=nil{t.Fatal(err)}}
	want:=s.Cursor()
	if want.Sequence!=2||want.RecordID!=25||want.Records!=5{t.Fatalf("%+v",want)}
	s,err=Open(dir,a,MaxSegmentBytes)
	if err!=nil||s.Cursor()!=want{t.Fatalf("recovery: %v",err)}
	if err:=s.Append(batch(25));err==nil{t.Fatal("replayed event accepted")}
	bad:=batch(30);bad.BookmarkXML=bookmark(31)
	if err:=s.Append(bad);err==nil{t.Fatal("wrong bookmark accepted")}
	if s.Cursor()!=want{t.Fatal("failed append advanced cursor")}
	if err:=s.Append(batch(30));err!=nil{t.Fatal(err)}
	if s.Cursor().RecordID!=30{t.Fatal("did not continue")}
	if _,err:=Open(dir,NewAnchor("different",bookmark(10),false),MaxSegmentBytes);err==nil{t.Fatal("source identity changed")}
}

func TestCapacityAndCorruptionNeverAdvance(t *testing.T){
	dir:=t.TempDir()
	a:=NewAnchor("source","",true)
	s,err:=Open(dir,a,MaxSegmentBytes)
	if err!=nil{t.Fatal(err)}
	if err:=s.Append(batch(1));err!=nil{t.Fatal(err)}
	want:=s.Cursor()
	s,err=Open(dir,a,want.Bytes)
	if err!=nil{t.Fatal(err)}
	if err:=s.Append(batch(2));!errors.Is(err,ErrCapacity){t.Fatalf("capacity: %v",err)}
	if s.Cursor()!=want{t.Fatal("capacity failure advanced")}
	if err:=os.WriteFile(filepath.Join(dir,segmentName(1)),[]byte("{}"),0600);err!=nil{t.Fatal(err)}
	if _,err:=Open(dir,a,MaxSegmentBytes);err==nil{t.Fatal("corruption accepted")}
}

func TestMissingSegmentAndUnapprovedBootstrap(t *testing.T){
	dir:=t.TempDir()
	if _,err:=Open(dir,NewAnchor("source","",false),MaxSegmentBytes);err==nil{t.Fatal("unapproved bootstrap")}
	a:=NewAnchor("source","",true)
	s,err:=Open(dir,a,MaxSegmentBytes)
	if err!=nil{t.Fatal(err)}
	if err:=s.Append(batch(1));err!=nil{t.Fatal(err)}
	if err:=s.Append(batch(2));err!=nil{t.Fatal(err)}
	if err:=os.Remove(filepath.Join(dir,segmentName(1)));err!=nil{t.Fatal(err)}
	if _,err:=Open(dir,a,MaxSegmentBytes);err==nil{t.Fatal("missing segment accepted")}
}

func TestIndependentReadNeverAdvancesCapture(t *testing.T){
	a:=NewAnchor("source","",true)
	s,err:=Open(t.TempDir(),a,MaxSegmentBytes)
	if err!=nil{t.Fatal(err)}
	initial:=s.InitialCursor()
	if _,_,ok,err:=s.ReadNext(initial);err!=nil||ok{t.Fatalf("empty: %v %v",ok,err)}
	if err:=s.Append(batch(1,5));err!=nil{t.Fatal(err)}
	if err:=s.Append(batch(8));err!=nil{t.Fatal(err)}
	high:=s.Cursor()
	seg,next,ok,err:=s.ReadNext(initial)
	if err!=nil||!ok||seg.Sequence!=1||next.RecordID!=5{t.Fatalf("first: %+v %v %v",next,ok,err)}
	seg,last,ok,err:=s.ReadNext(next)
	if err!=nil||!ok||seg.Sequence!=2||last.RecordID!=8{t.Fatalf("second: %+v %v %v",last,ok,err)}
	if _,_,ok,err:=s.ReadNext(last);err!=nil||ok{t.Fatalf("end: %v %v",ok,err)}
	next.SHA256="wrong"
	if _,_,_,err:=s.ReadNext(next);err==nil{t.Fatal("accepted wrong processing cursor")}
	if s.Cursor()!=high{t.Fatal("read advanced capture")}
}

func TestRawCapacityChargesStoredCompression(t *testing.T){
 dir:=t.TempDir()
 a:=NewAnchor("source","",true)
 if _,err:=Open(dir,a,MaxSegmentBytes);err!=nil{t.Fatal(err)}
 s,err:=OpenExistingCompressed(dir,a,MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 denied:=errors.New("fixture capacity denial")
 allow:=false
 var peak,growth uint64
 if err:=s.SetCapacityAuthority(capturecapacity.Authority{
  Reserve:func(n uint64)(func(uint64)error,error){peak=n;if !allow{return nil,denied};return func(n uint64)error{growth=n;return nil},nil},
  Poison:func()error{t.Fatal("unexpected poison");return nil},
 });err!=nil{t.Fatal(err)}
 initial:=s.Cursor()
 if err:=s.Append(batch(1));!errors.Is(err,denied)||s.Cursor()!=initial{t.Fatalf("denial: %v",err)}
 path:=filepath.Join(dir,segmentName(1)+".gz")
 if _,err:=os.Stat(path);!errors.Is(err,os.ErrNotExist){t.Fatalf("denied write: %v",err)}
 allow=true
 if err:=s.Append(batch(1));err!=nil{t.Fatal(err)}
 info,err:=os.Stat(path);if err!=nil{t.Fatal(err)}
 if peak!=uint64(info.Size())||growth!=peak||s.Cursor().RecordID!=1{t.Fatalf("peak=%d growth=%d",peak,growth)}
}

func TestRawCapacitySettlementFailureStopsOwner(t *testing.T){
 dir:=t.TempDir()
 a:=NewAnchor("source","",true)
 s,err:=Open(dir,a,MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 poisoned:=false
 calls:=0
 if err:=s.SetCapacityAuthority(capturecapacity.Authority{
  Reserve:func(uint64)(func(uint64)error,error){calls++;return func(uint64)error{return errors.New("lost settlement")},nil},
  Poison:func()error{poisoned=true;return nil},
 });err!=nil{t.Fatal(err)}
 if err:=s.Append(batch(1));!errors.Is(err,capturecapacity.ErrAuthority)||!poisoned{t.Fatalf("settlement: %v",err)}
 if err:=s.Append(batch(2));err==nil||calls!=1{t.Fatal("poisoned owner attempted another reservation")}
 recovered,err:=Open(dir,a,MaxSegmentBytes)
 if err!=nil||recovered.Cursor().RecordID!=1{t.Fatalf("durable recovery: %v",err)}
}


func TestPreparedAppendRetriesExactEncodedSegmentWithoutAdvancing(t *testing.T){
 dir:=t.TempDir()
 a:=NewAnchor("source","",true)
 if _,err:=Open(dir,a,MaxSegmentBytes);err!=nil{t.Fatal(err)}
 s,err:=OpenExistingCompressed(dir,a,MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 denied:=errors.New("fixture capacity denial")
 allow:=false
 var peaks []uint64
 if err:=s.SetCapacityAuthority(capturecapacity.Authority{
  Reserve:func(n uint64)(func(uint64)error,error){
   peaks=append(peaks,n)
   if !allow{return nil,denied}
   return func(actual uint64)error{if actual!=n{t.Fatal("settlement differs from prepared charge")};return nil},nil
  },
  Poison:func()error{t.Fatal("unexpected poison");return nil},
 });err!=nil{t.Fatal(err)}
 b:=batch(1,2)
 want:=b.Events[0].RawXML
 initial:=s.Cursor()
 commit,err:=s.PrepareAppend(b);if err!=nil{t.Fatal(err)}
 // A caller-side change cannot alter a prepared retry.
 b.Events[0].RawXML="different"
 for i:=0;i<8;i++{
  if err:=commit();!errors.Is(err,denied){t.Fatalf("denial %d: %v",i,err)}
  if s.Cursor()!=initial{t.Fatal("denial advanced cursor")}
  if _,_,ok,err:=s.ReadNext(initial);err!=nil||ok{t.Fatalf("denial exposed data: %v %v",ok,err)}
 }
 allow=true
 if err:=commit();err!=nil{t.Fatal(err)}
 seg,next,ok,err:=s.ReadNext(initial)
 if err!=nil||!ok||next.RecordID!=2||seg.Batch.Events[0].RawXML!=want{t.Fatalf("prepared evidence changed: %v",err)}
 for _,n:=range peaks{if n!=peaks[0]{t.Fatal("prepared charge changed")}}
 if len(peaks)!=9{t.Fatal("wrong reservation count")}
 if err:=commit();err==nil||len(peaks)!=9{t.Fatal("stale prepared append was readmitted")}
}
