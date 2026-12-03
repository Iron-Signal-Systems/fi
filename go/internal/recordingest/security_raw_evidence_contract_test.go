// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package recordingest

import(
 "encoding/base64"
 "encoding/json"
 "strings"
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
)
func TestRawSecurityEvidenceAdmissionBindsAuthenticatedSource(t *testing.T){
 c:=securitycapture.RawEvidenceChunk{Version:securitycapture.RawEvidenceVersion,SourceID:"source.example",AnchorSHA256:strings.Repeat("a",64),Sequence:1,PreviousSHA256:strings.Repeat("a",64),SegmentSHA256:strings.Repeat("b",64),EncodedSHA256:strings.Repeat("c",64),EncodedBytes:3,Index:0,Count:1,DataBase64:base64.StdEncoding.EncodeToString([]byte("abc"))}
 raw,err:=json.Marshal(c);if err!=nil{t.Fatal(err)}
 got,data,err:=PrepareWindowsSecurityRawEvidence(c.SourceID,windowsSecurityRawEvidenceKind,raw)
 if err!=nil||got!=c||string(data)!="abc"{t.Fatal("valid chunk",err)}
 if _,_,err:=PrepareWindowsSecurityRawEvidence("other.example",windowsSecurityRawEvidenceKind,raw);err==nil{t.Fatal("foreign source accepted")}
 if _,_,err:=PrepareWindowsSecurityRawEvidence(c.SourceID,"WindowsSecurityEvent",raw);err==nil{t.Fatal("wrong kind accepted")}
 c.Count=2
 raw,err=json.Marshal(c);if err!=nil{t.Fatal(err)}
 if _,_,err:=PrepareWindowsSecurityRawEvidence(c.SourceID,windowsSecurityRawEvidenceKind,raw);err==nil{t.Fatal("impossible chunk count accepted")}
}
