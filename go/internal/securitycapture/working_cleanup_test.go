// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture
import("context";"os";"path/filepath";"strings";"testing";"errors";"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity")
func TestWorkingCleanupUsesExistingCustodyAndKeepsBookmark(t *testing.T){
 dir:=t.TempDir();anchor:=NewAnchor("source","",true)
 s,err:=Open(dir,anchor,MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 initial:=s.InitialCursor()
 if err:=s.Append(batch(1));err!=nil{t.Fatal(err)}
 end:=s.Cursor()
 if err:=s.Append(batch(2));err!=nil{t.Fatal(err)}
 high:=s.Cursor()
 beforeBytes:=s.RetainedBytes()
 r,ok,err:=PrepareWorkingCleanup(context.Background(),dir,anchor,nil,initial,end,func(_ context.Context,b,e Cursor,segs []Segment)(string,bool,error){
 if b!=initial||e!=end||len(segs)!=1{t.Fatal("wrong original group")}
 return strings.Repeat("a",64),true,nil
 })
 if err!=nil||!ok{t.Fatal(ok,err)}
 receipt:=[]byte("exact verified receipt")
 originalSHA:=r.SHA256
 r,err=r.BindRetentionReceiptFile(receipt);if err!=nil{t.Fatal(err)}
 if r.SHA256==originalSHA||r.ReceiptFileSHA256!=digest(receipt)||r.ReceiptFileBytes!=uint64(len(receipt)){t.Fatal("receipt identity not sealed")}
 r,err=r.BindReleaseFile(digest([]byte("release")),7);if err!=nil{t.Fatal(err)}
 if _,err:=r.BindReleaseFile(digest([]byte("other")),5);err==nil{t.Fatal("release proof replaced")}
 changedRelease:=r;changedRelease.ReleaseFileBytes++
 if _,err:=changedRelease.Encoded();err==nil{t.Fatal("changed release footprint accepted")}
 changed:=r;changed.ReceiptFileBytes++
 if _,err:=changed.Encoded();err==nil{t.Fatal("changed receipt footprint accepted")}
 if _,err:=r.BindRetentionReceiptFile([]byte("another"));err==nil{t.Fatal("receipt proof replaced")}
 if err:=s.AdoptWorkingCleanup(r,end);err==nil{t.Fatal("credited existing files")}
 for _,f:=range r.Files(){if err:=os.Remove(filepath.Join(dir,f.Name));err!=nil{t.Fatal(err)}}
 if err:=s.AdoptWorkingCleanup(r,end);err!=nil{t.Fatal(err)}
 if err:=s.AdoptWorkingCleanup(r,end);err!=nil{t.Fatal(err)}
 if s.RetainedBytes()!=beforeBytes-r.RemovedBytes||s.Cursor()!=high{t.Fatal("capacity or bookmark changed incorrectly")}
 reopened,err:=OpenExistingCompressedAtWorkingCleanup(dir,anchor,MaxSegmentBytes,&r)
 if err!=nil||reopened.Cursor()!=high||reopened.RetainedBytes()!=s.RetainedBytes(){t.Fatal("restart",err)}
 if _,next,ok,err:=reopened.ReadNext(end);err!=nil||!ok||next!=high{t.Fatal("resume",err)}
}

func TestBoundedRawStoreUsesOnlyBrokerAdmission(t *testing.T){
 dir:=t.TempDir()
 anchor:=NewAnchor("source","",true)
 original,err:=Open(dir,anchor,MaxSegmentBytes);if err!=nil{t.Fatal(err)}
 if err:=original.Append(batch(1));err!=nil{t.Fatal(err)}
 high:=original.Cursor()
 // A full or newly downsized queue still has to be readable at startup
 // so processing and verified reclamation can make progress.
 s,err:=OpenExistingCompressedAtWorkingCleanup(dir,anchor,1,nil)
 if err!=nil||s.Cursor()!=high||s.RetainedBytes()<=1{t.Fatal("bounded startup rejected backlog",err)}
 if _,next,ok,err:=s.ReadNext(s.InitialCursor());err!=nil||!ok||next!=high{t.Fatal("cannot process retained segment",err)}
 if err:=s.Append(batch(2));!errors.Is(err,capturecapacity.ErrAuthority)||s.Cursor()!=high{t.Fatal("write without broker",err)}
 denied:=errors.New("broker capacity denied")
 allow:=false
 calls,settled:=0,0
 a:=capturecapacity.Authority{
  Reserve:func(n uint64)(func(uint64)error,error){
   calls++
   if !allow{return nil,denied}
   return func(growth uint64)error{if growth!=n{t.Fatal("incorrect compressed charge")};settled++;return nil},nil
  },
  Poison:func()error{t.Fatal("nonmutating denial poisoned");return nil},
 }
 if err:=s.SetCapacityAuthority(a);err!=nil{t.Fatal(err)}
 commit,err:=s.PrepareAppend(batch(2));if err!=nil{t.Fatal(err)}
 if err:=commit();!errors.Is(err,denied)||s.Cursor()!=high{t.Fatal("broker denial changed durable bookmark",err)}
 allow=true
 if err:=commit();err!=nil{t.Fatal("broker admission rejected by duplicate quota",err)}
 if s.Cursor().Sequence!=high.Sequence+1||calls!=2||settled!=1{t.Fatal("unexpected reservation or commit",calls,settled)}
 // The portable non-broker store retains its own explicit local bound.
 if _,err:=OpenExistingCompressed(dir,anchor,1);!errors.Is(err,ErrCapacity){t.Fatal("unbounded diagnostic path lost limit",err)}
}
