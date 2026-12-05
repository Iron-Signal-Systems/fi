// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package records

import (
 "encoding/json"
 "strings"
 "testing"
)

func TestExpandedUSNCustodyReceiptContractStaged(t *testing.T){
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
 r.ConfiguredRootInventorySHA256=strings.Repeat("a",64)
 r.AdditionalRootInventory=&USNAdditionalExclusionInventory{Roots:[]USNAdditionalExclusionRoot{
  {Role:USNRootInstall,Identity:root("7")},
  {Role:USNRootData,Identity:root("8")},
  {Role:USNRootRetained,Identity:root("10")},
  {Role:USNRootRetained,Identity:root("11")},
 }}
 if err:=ValidateExpandedUSNCustodyExclusionReceipt(r);err!=nil{t.Fatal(err)}
 noPool:=r;noPool.SenderPoolRootIdentity=nil
 if err:=ValidateExpandedUSNCustodyExclusionReceipt(noPool);err!=nil{t.Fatal(err)}
 raw,err:=json.Marshal(r);if err!=nil{t.Fatal(err)}
 var got USNCustodyExclusionReceipt
 if err:=json.Unmarshal(raw,&got);err!=nil{t.Fatal(err)}
 if err:=ValidateExpandedUSNCustodyExclusionReceipt(got);err!=nil{t.Fatal(err)}
 if err:=ValidateUSNCustodyExclusionReceipt(got);err==nil{t.Fatal("expanded receipt escaped activation gate")}
 legacy:=r;legacy.Version=USNCustodyExclusionMultiRootVersion;legacy.Policy=USNCustodyExclusionMultiRoot
 if err:=ValidateUSNCustodyExclusionReceipt(legacy);err==nil{t.Fatal("legacy receipt smuggled expanded roots")}
 legacy.AdditionalRootInventory=nil;legacy.ConfiguredRootInventorySHA256=""
 if err:=ValidateUSNCustodyExclusionReceipt(legacy);err!=nil{t.Fatal(err)}
 raw,err=json.Marshal(legacy);if err!=nil||strings.Contains(string(raw),"additional_root_inventory")||strings.Contains(string(raw),"configured_root_inventory_sha256"){t.Fatal("legacy wire changed")}
 for name,mutate:=range map[string]func(*USNCustodyExclusionReceipt){
  "missing roots":func(x *USNCustodyExclusionReceipt){x.AdditionalRootInventory=nil},
  "missing commitment":func(x *USNCustodyExclusionReceipt){x.ConfiguredRootInventorySHA256=""},
  "working alias":func(x *USNCustodyExclusionReceipt){x.AdditionalRootInventory.Roots[0].Identity=working},
  "pool alias":func(x *USNCustodyExclusionReceipt){x.AdditionalRootInventory.Roots[0].Identity=pool},
  "duplicate sequence":func(x *USNCustodyExclusionReceipt){x.AdditionalRootInventory.Roots[1].Identity=root("7");x.AdditionalRootInventory.Roots[1].Identity.SequenceNumber="2"},
  "unordered":func(x *USNCustodyExclusionReceipt){a:=x.AdditionalRootInventory.Roots;a[0],a[1]=a[1],a[0]},
  "unknown role":func(x *USNCustodyExclusionReceipt){x.AdditionalRootInventory.Roots[0].Role="PathPrefix"},
  "duplicate singleton":func(x *USNCustodyExclusionReceipt){x.AdditionalRootInventory.Roots[1].Role=USNRootInstall},
  "count mismatch":func(x *USNCustodyExclusionReceipt){x.ExcludedRecordCount++},
  "wrong interval":func(x *USNCustodyExclusionReceipt){x.NextUSN=x.StartUSN},
  "wrong policy":func(x *USNCustodyExclusionReceipt){x.Policy=USNCustodyExclusionNone},
 }{
  t.Run(name,func(t *testing.T){
   bad:=r
   bad.AdditionalRootInventory=&USNAdditionalExclusionInventory{Roots:append([]USNAdditionalExclusionRoot(nil),r.AdditionalRootInventory.Roots...)}
   mutate(&bad)
   if err:=ValidateExpandedUSNCustodyExclusionReceipt(bad);err==nil{t.Fatal("invalid expanded receipt accepted")}
  })
 }
}
