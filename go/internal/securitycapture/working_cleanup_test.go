// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture
import("context";"os";"path/filepath";"strings";"testing")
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
 if err:=s.AdoptWorkingCleanup(r,end);err==nil{t.Fatal("credited existing files")}
 for _,f:=range r.Files(){if err:=os.Remove(filepath.Join(dir,f.Name));err!=nil{t.Fatal(err)}}
 if err:=s.AdoptWorkingCleanup(r,end);err!=nil{t.Fatal(err)}
 if err:=s.AdoptWorkingCleanup(r,end);err!=nil{t.Fatal(err)}
 if s.RetainedBytes()!=beforeBytes-r.RemovedBytes||s.Cursor()!=high{t.Fatal("capacity or bookmark changed incorrectly")}
 reopened,err:=OpenExistingCompressedAtWorkingCleanup(dir,anchor,MaxSegmentBytes,&r)
 if err!=nil||reopened.Cursor()!=high||reopened.RetainedBytes()!=s.RetainedBytes(){t.Fatal("restart",err)}
 if _,next,ok,err:=reopened.ReadNext(end);err!=nil||!ok||next!=high{t.Fatal("resume",err)}
}
