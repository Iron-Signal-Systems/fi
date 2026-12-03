// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securitycapture

import(
 "encoding/json"
 "reflect"
 "strings"
 "testing"
 "time"
)

func TestRawEvidenceConservesEveryCapturedXMLByte(t *testing.T){
 anchor:=NewAnchor("test.iss.local","",true)
 raw,err:=json.Marshal(anchor)
 if err!=nil{t.Fatal(err)}
 initial:=Cursor{SHA256:digest(raw),Bytes:uint64(len(raw))}
 xml:=func(id string,payload string)Event{
  return Event{RawXML:"<Event><System><Channel>Security</Channel><EventRecordID>"+id+"</EventRecordID></System><EventData><Data>"+payload+"</Data></EventData></Event>",CapturedUTC:time.Unix(1700000000,0).UTC()}
 }
 seg:=Segment{Version:version,Sequence:1,PreviousSHA256:initial.SHA256,
  Batch:Batch{Events:[]Event{xml("10",strings.Repeat("a",RawEvidenceChunkBytes)),xml("11","not selected &amp; unchanged")},
   BookmarkXML:`<BookmarkList><Bookmark Channel="Security" RecordId="11" IsCurrent="true"/></BookmarkList>`}}
 seg.SHA256,err=segmentDigest(seg)
 if err!=nil{t.Fatal(err)}
 chunks,next,err:=BuildRawEvidence(anchor,initial,initial,seg)
 if err!=nil||len(chunks)<2{t.Fatal("chunk formation",err)}
 got,after,err:=VerifyRawEvidence(anchor,initial,initial,chunks)
 if err!=nil||after!=next||!reflect.DeepEqual(got,seg){t.Fatal("lossless reconstruction",err)}
 if _,_,err:=VerifyRawEvidence(anchor,initial,initial,chunks[:len(chunks)-1]);err==nil{t.Fatal("missing chunk accepted")}
 bad:=append([]RawEvidenceChunk(nil),chunks...)
 bad[1]=bad[0]
 if _,_,err:=VerifyRawEvidence(anchor,initial,initial,bad);err==nil{t.Fatal("duplicate chunk accepted")}
 bad=append([]RawEvidenceChunk(nil),chunks...)
 bad[1].EncodedSHA256=strings.Repeat("b",64)
 if _,_,err:=VerifyRawEvidence(anchor,initial,initial,bad);err==nil{t.Fatal("mixed segment digest accepted")}
 bad=append([]RawEvidenceChunk(nil),chunks...)
 if bad[0].DataBase64[0]=='A'{bad[0].DataBase64="B"+bad[0].DataBase64[1:]}else{bad[0].DataBase64="A"+bad[0].DataBase64[1:]}
 if _,_,err:=VerifyRawEvidence(anchor,initial,initial,bad);err==nil{t.Fatal("modified XML bytes accepted")}
 if _,_,err:=VerifyRawEvidence(NewAnchor("other.iss.local","",true),initial,initial,chunks);err==nil{t.Fatal("wrong source accepted")}
}
