// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
 "encoding/base64"
 "errors"

 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
)

const windowsSecurityRawEvidenceKind="WindowsSecurityRawEvidence"

// PrepareWindowsSecurityRawEvidence validates one authenticated source
// record before typed storage. This is not a completeness assertion:
// chunks may arrive in separate batches/generations, and the eventual
// coverage verifier must reconstruct and check the full segment.
// The outer source identity is supplied by the signed generation, never
// by the record itself. Do not turn unselected raw XML into file events.
func PrepareWindowsSecurityRawEvidence(sourceID,kind string,payload []byte)(securitycapture.RawEvidenceChunk,[]byte,error){
 var c securitycapture.RawEvidenceChunk
 if sourceID==""||kind!=windowsSecurityRawEvidenceKind{return c,nil,errors.New("FI raw Security evidence source/kind missing")}
 if err:=decodeStrictPayload(payload,&c);err!=nil{return c,nil,err}
 if c.SourceID!=sourceID{return c,nil,errors.New("FI raw Security evidence source differs from authenticated generation")}
 if err:=securitycapture.ValidateRawEvidenceChunk(c);err!=nil{return c,nil,err}
 raw,err:=base64.StdEncoding.Strict().DecodeString(c.DataBase64)
 if err!=nil{return c,nil,err}
 return c,raw,nil
}
