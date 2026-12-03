// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
 "encoding/base64"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
)

func TestStoredSecurityRawChunksDistinguishMissingFromConflict(t *testing.T){
 a:=securitycapture.NewAnchor("source.example","",true)
 initial:=securitycapture.Cursor{SHA256:strings.Repeat("a",64),Bytes:1}
 c:=securitycapture.RawEvidenceChunk{
  Version:securitycapture.RawEvidenceVersion,SourceID:a.SourceID,AnchorSHA256:initial.SHA256,
  Sequence:1,PreviousSHA256:initial.SHA256,SegmentSHA256:strings.Repeat("b",64),
  EncodedSHA256:strings.Repeat("c",64),EncodedBytes:securitycapture.RawEvidenceChunkBytes+1,
  Index:1,Count:2,DataBase64:base64.StdEncoding.EncodeToString([]byte{1}),
 }
 for _,chunks:=range [][]securitycapture.RawEvidenceChunk{nil,{c}}{
  _,next,complete,err:=verifyStoredSecurityRawChunks(a,initial,initial,c.SegmentSHA256,chunks)
  if err!=nil||complete||next!=initial{t.Fatal("partial coverage misrepresented",err)}
 }
 if _,_,_,err:=verifyStoredSecurityRawChunks(a,initial,initial,c.SegmentSHA256,[]securitycapture.RawEvidenceChunk{c,c});err==nil{t.Fatal("duplicate chunk accepted")}
 bad:=c;bad.SourceID="other.example"
 if _,_,_,err:=verifyStoredSecurityRawChunks(a,initial,initial,c.SegmentSHA256,[]securitycapture.RawEvidenceChunk{bad});err==nil{t.Fatal("foreign partial chunk accepted")}
}
