// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package records

import (
 "encoding/json"
 "strings"
 "testing"
)

func TestExpandedUSNCustodyReceiptContract(t *testing.T){
 r:=exclusionFixture()
 root:=func(n string)NTFSObjectIdentity{return NTFSObjectIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",FileReferenceNumber:n,SequenceNumber:"1"}}
 working,pool:=root("5"),root("6")
 r.Version=USNCustodyExclusionExpandedVersion
 r.Policy=USNCustodyExclusionExpanded
 r.CustodyRootIdentity=&working
 r.SenderPoolRootIdentity=&pool
 r.RetainedRecordCount=8
 r.ExcludedRecordCount=2
 r.NativeWitnessSHA256=strings.Repeat("d",64)
 r.BeforeStateSHA256=strings.Repeat("e",64)
 r.AfterStateSHA256=strings.Repeat("f",64)
 if err:=ValidateExpandedUSNCustodyExclusionReceipt(r);err!=nil{t.Fatal(err)}
 noPool:=r;noPool.SenderPoolRootIdentity=nil
 if err:=ValidateExpandedUSNCustodyExclusionReceipt(noPool);err!=nil{t.Fatal(err)}
 raw,err:=json.Marshal(r);if err!=nil{t.Fatal(err)}
 var got USNCustodyExclusionReceipt
 if err:=json.Unmarshal(raw,&got);err!=nil{t.Fatal(err)}
 if err:=ValidateExpandedUSNCustodyExclusionReceipt(got);err!=nil{t.Fatal(err)}
 if err:=ValidateUSNCustodyExclusionReceipt(got);err!=nil{t.Fatal(err)}
 if err:=ValidateUSNCustodyExclusionReceipt(noPool);err!=nil{t.Fatal(err)}
 legacy:=r;legacy.Version=USNCustodyExclusionMultiRootVersion;legacy.Policy=USNCustodyExclusionMultiRoot
 if err:=ValidateUSNCustodyExclusionReceipt(legacy);err!=nil{t.Fatal(err)}
 legacyRaw,err:=json.Marshal(legacy);if err!=nil{t.Fatal(err)}
 // Only version and policy differ; no duplicated inventory fields.
 if strings.ReplaceAll(strings.ReplaceAll(string(raw),USNCustodyExclusionExpandedVersion,USNCustodyExclusionMultiRootVersion),USNCustodyExclusionExpanded,USNCustodyExclusionMultiRoot)!=string(legacyRaw){t.Fatal("expanded wire added fields")}
 for name,mutate:=range map[string]func(*USNCustodyExclusionReceipt){
  "missing root":func(x *USNCustodyExclusionReceipt){x.CustodyRootIdentity=nil},
  "missing commitment":func(x *USNCustodyExclusionReceipt){x.NativeWitnessSHA256=""},
  "pool alias":func(x *USNCustodyExclusionReceipt){x.SenderPoolRootIdentity=&working},
  "count mismatch":func(x *USNCustodyExclusionReceipt){x.ExcludedRecordCount++},
  "wrong interval":func(x *USNCustodyExclusionReceipt){x.NextUSN=x.StartUSN},
  "wrong policy":func(x *USNCustodyExclusionReceipt){x.Policy=USNCustodyExclusionNone},
 }{
  t.Run(name,func(t *testing.T){bad:=r;mutate(&bad);if err:=ValidateExpandedUSNCustodyExclusionReceipt(bad);err==nil{t.Fatal("invalid expanded receipt accepted")}})
 }
}

func TestExpandedNativeRootInventoryValidation(t *testing.T){
 root:=func(n string)NTFSObjectIdentity{return NTFSObjectIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",FileReferenceNumber:n,SequenceNumber:"1"}}
 working,pool:=root("5"),root("6")
 roots:=[]USNAdditionalExclusionRoot{{Role:USNRootInstall,Identity:root("7")},{Role:USNRootData,Identity:root("8")},{Role:USNRootRetained,Identity:root("10")},{Role:USNRootRetained,Identity:root("11")}}
 if err:=ValidateUSNAdditionalExclusionRoots(working,&pool,roots);err!=nil{t.Fatal(err)}
 if err:=ValidateUSNAdditionalExclusionRoots(working,nil,roots);err!=nil{t.Fatal(err)}
 if err:=ValidateUSNAdditionalExclusionRoots(working,&pool,nil);err==nil{t.Fatal("empty inventory accepted")}
 for name,mutate:=range map[string]func([]USNAdditionalExclusionRoot){
  "working alias":func(x []USNAdditionalExclusionRoot){x[0].Identity=working},
  "pool alias":func(x []USNAdditionalExclusionRoot){x[0].Identity=pool},
  "duplicate sequence":func(x []USNAdditionalExclusionRoot){x[1].Identity=root("7");x[1].Identity.SequenceNumber="2"},
  "unordered":func(x []USNAdditionalExclusionRoot){x[0],x[1]=x[1],x[0]},
  "unknown role":func(x []USNAdditionalExclusionRoot){x[0].Role="PathPrefix"},
  "duplicate singleton":func(x []USNAdditionalExclusionRoot){x[1].Role=USNRootInstall},
 }{
  t.Run(name,func(t *testing.T){bad:=append([]USNAdditionalExclusionRoot(nil),roots...);mutate(bad);if err:=ValidateUSNAdditionalExclusionRoots(working,&pool,bad);err==nil{t.Fatal("invalid native inventory accepted")}})
 }
}
