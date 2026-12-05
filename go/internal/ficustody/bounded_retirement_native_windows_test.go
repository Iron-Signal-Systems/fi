// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "testing"
 "golang.org/x/sys/windows"
)

func TestBoundedRetirementACLAndExactRawNames(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 state,err:=BoundedRetirementStateACL(s)
 if err!=nil{t.Fatal(err)}
 for _,a:=range state.Entries{
  if a.SID!=StorageAuthorityServiceSID&&a.Mask&0x00010002!=0{t.Fatal("non-authority state mutation",a.SID)}
 }
 if err:=ValidateBoundedRetirementStateACL(state,s);err!=nil{t.Fatal(err)}
 state.Entries[0].Mask|=2
 if err:=ValidateBoundedRetirementStateACL(state,s);err==nil{t.Fatal("altered authority ACL accepted")}
 q,err:=BoundedUSNQueueACL(s);if err!=nil{t.Fatal(err)}
 a:=q.Entries[len(q.Entries)-1]
 if a.SID!=StorageAuthorityServiceSID||a.Flags!=0||a.Mask!=0x40{t.Fatal("authority gained broader queue rights")}
 for _,build:=range []func(IndependentWriterSIDs)(string,error){BoundedUSNQueueSDDL,BoundedRetirementStateSDDL}{
  raw,err:=build(s);if err!=nil{t.Fatal(err)}
  if _,err:=windows.SecurityDescriptorFromString(raw);err!=nil{t.Fatal(err)}
 }
 for _,name:=range []string{"batch-00000000000000000001.json","directory-history-batch-00000000000000000001.json"}{if !validUSNRetirementName(name){t.Fatal(name)}}
 for _,name:=range []string{"retention-floor.json","capture.json","../batch-00000000000000000001.json","batch-00000000000000000001.json:ads","batch-1.json","directory-history-directory-history-batch-00000000000000000001.json"}{if validUSNRetirementName(name){t.Fatal("unreviewed deletion name",name)}}
}

func TestBaselineSegmentRetirementExtent(t *testing.T){
 const width=int64(16<<20)
 for _,tc:=range []struct{name string;size uint64;head,tail int64;want bool}{
  {"tasks-00000000000000000000.jsonl",uint64(width),width,2*width,true},
  {"tasks-00000000000000000001.jsonl",uint64(width),width,2*width,false},
  {"tasks-00000000000000000001.jsonl",uint64(width),2*width-1,2*width,false},
  {"tasks-00000000000000000001.jsonl",5,width+5,width+5,true},
  {"tasks-00000000000000000001.jsonl",5,width+5,2*width,false},
  {"tasks-00000000000000000001.jsonl",4,width+5,width+5,false},
  {"tasks-00000000000000000000.jsonl",0,width,width,false},
  {"tasks-00000000000000000000.jsonl",uint64(width)+1,2*width,2*width,false},
  {"tasks-00000000000000000000.jsonl",uint64(width),width,0,false},
  {"tasks-00000000000000000000.jsonl",uint64(width),-1,width,false},
  {"tasks-99999999999999999999.jsonl",uint64(width),width,width,false},
  {"tasks-00000000000000000000.jsonl:ads",uint64(width),width,width,false},
  {"../tasks-00000000000000000000.jsonl",uint64(width),width,width,false},
  {"tasks.jsonl",uint64(width),width,width,false},
 }{
  if got:=validBaselineSegmentExtent(tc.name,tc.size,tc.head,tc.tail);got!=tc.want{t.Fatalf("%+v: got %v",tc,got)}
 }
}

func TestSecurityRetentionReceiptNativeDeletionName(t *testing.T){
 for _,name:=range []string{"security-processing.json.retention-00000000000000000001.json","security-processing.json.retention-18446744073709551615.json"}{
  if !validSecurityRetentionReceiptName(name)||!validBoundedRetirementFileName(name){t.Fatal("verified receipt rejected",name)}
  if validSecurityProcessingArtifact(name){t.Fatal("receipt exposed through generic processing deletion",name)}
 }
 for _,name:=range []string{"security-processing.json","security-processing.json.retention-00000000000000000000.json","security-processing.json.retention-18446744073709551616.json","security-processing.json.retention-1.json","security-processing.json.retention-00000000000000000001.json:ads","../security-processing.json.retention-00000000000000000001.json","security-processing.json.retention-00000000000000000001.json.tmp"}{
  if validSecurityRetentionReceiptName(name)||validBoundedRetirementFileName(name){t.Fatal("unreviewed retirement name",name)}
 }
}

func TestRetirementFloorStageNamespacesStaySeparate(t *testing.T){
 const valid="baseline-floor-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json.stage"
 if !validBaselineFloorStageName(valid){t.Fatal("canonical baseline stage rejected")}
 for _,name:=range []string{BoundedSecurityFloorStageName,"security-floor.json","../"+valid,valid+":ads",valid+".tmp"}{
  if validBaselineFloorStageName(name){t.Fatal("foreign stage admitted",name)}
 }
 if validBoundedRetirementFileName(BoundedSecurityFloorStageName){t.Fatal("uncommitted floor allowed as evidence retirement")}
}
