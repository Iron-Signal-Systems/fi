// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture

import (
 "os"
 "path/filepath"
 "testing"
)

func TestOrderedReaderChecksStartAndEverySuccessor(t *testing.T){
 dir:=t.TempDir()
 s,err:=Open(dir,NewAnchor("fixture","",true),MaxSegmentBytes)
 if err!=nil{t.Fatal(err)}
 for _,b:=range []Batch{batch(1,2),batch(4),batch(8)}{if err:=s.Append(b);err!=nil{t.Fatal(err)}}
 head:=s.Cursor()
 r:=s.NewOrderedReader(s.InitialCursor())
 _,first,ok,err:=r.Next()
 if err!=nil||!ok||first.RecordID!=2{t.Fatalf("first: %+v %v",first,err)}
 bad:=first;bad.SHA256="bad"
 if _,_,_,err:=s.NewOrderedReader(bad).Next();err==nil{t.Fatal("forged starting cursor accepted")}
 _,second,ok,err:=r.Next()
 if err!=nil||!ok||second.RecordID!=4{t.Fatalf("second: %+v %v",second,err)}
 if err:=os.WriteFile(filepath.Join(dir,segmentName(3)),[]byte("{}"),0600);err!=nil{t.Fatal(err)}
 if _,got,ok,err:=r.Next();err==nil||ok||got!=second{t.Fatal("corrupt successor accepted")}
 if _,_,_,err:=r.Next();err==nil{t.Fatal("failed traversal resumed")}
 if s.Cursor()!=head{t.Fatal("read mutated capture cursor")}
}

func TestOrderedReaderCanWaitAtHeadThenReadNewCapture(t *testing.T){
 s,err:=Open(t.TempDir(),NewAnchor("fixture","",true),MaxSegmentBytes)
 if err!=nil{t.Fatal(err)}
 r:=s.NewOrderedReader(s.InitialCursor())
 if _,_,ok,err:=r.Next();err!=nil||ok{t.Fatal("empty capture",err)}
 if err:=s.Append(batch(1));err!=nil{t.Fatal(err)}
 _,first,ok,err:=r.Next()
 if err!=nil||!ok||first!=s.Cursor(){t.Fatal("new capture not visible",err)}
 if _,_,ok,err:=r.Next();err!=nil||ok{t.Fatal("head not empty",err)}
 bad:=first;bad.Bytes++
 if _,_,_,err:=s.NewOrderedReader(bad).Next();err==nil{t.Fatal("forged head byte count accepted")}
 if err:=s.Append(batch(2));err!=nil{t.Fatal(err)}
 if _,last,ok,err:=r.Next();err!=nil||!ok||last!=s.Cursor(){t.Fatal("next capture not visible",err)}
}
