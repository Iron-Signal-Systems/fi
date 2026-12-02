// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securitycapture

import(
 "bytes"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestCompressedSecurityRetentionPreservesOriginalBytes(t *testing.T){
 dir:=t.TempDir()
 a:=NewAnchor("source","",true)
 if _,err:=Open(dir,a,MaxSegmentBytes);err!=nil{t.Fatal(err)}
 s,err:=OpenExistingCompressed(dir,a,MaxSegmentBytes)
 if err!=nil{t.Fatal(err)}
 b:=batch(1,2,3)
 for i:=range b.Events{b.Events[i].RawXML=strings.Replace(b.Events[i].RawXML,"<EventData/>","<EventData>"+strings.Repeat("fixture",1000)+"</EventData>",1)}
 if err:=s.Append(b);err!=nil{t.Fatal(err)}
 want:=s.Cursor()
 if s.RetainedBytes()>=want.Bytes{t.Fatal("repetitive raw source was not compressed")}
 seg,next,ok,err:=s.ReadNext(s.InitialCursor())
 if err!=nil||!ok||next!=want||seg.Batch.Events[2].RawXML!=b.Events[2].RawXML{t.Fatalf("original bytes or cursor changed: %v",err)}
 stored:=s.RetainedBytes()
 s,err=OpenExistingCompressed(dir,a,stored)
 if err!=nil||s.Cursor()!=want||s.RetainedBytes()!=stored{t.Fatalf("recovery: %v",err)}
 if err:=s.Append(batch(4));!errors.Is(err,ErrCapacity){t.Fatalf("physical capacity: %v",err)}
 if s.Cursor()!=want{t.Fatal("capacity advanced bookmark")}
 path:=filepath.Join(dir,segmentName(1)+".gz")
 raw,err:=os.ReadFile(path)
 if err!=nil{t.Fatal(err)}
 corrupt:=append([]byte(nil),raw...)
 corrupt[len(corrupt)-5]^=0x10
 if bytes.Equal(raw,corrupt){t.Fatal("fixture not changed")}
 if err:=os.WriteFile(path,corrupt,0600);err!=nil{t.Fatal(err)}
 if _,err:=OpenExistingCompressed(dir,a,MaxSegmentBytes);err==nil{t.Fatal("corrupt compressed source accepted")}
}
