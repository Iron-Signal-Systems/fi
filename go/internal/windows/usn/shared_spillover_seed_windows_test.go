// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usn

import (
 "strconv"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
)

func TestSharedSpilloverSeedNativeAncestryAndBoundary(t *testing.T){
 id:=func(n uint64)records.NTFSObjectIdentity{
  return records.NTFSObjectIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",FileReferenceNumber:strconv.FormatUint(n,10),SequenceNumber:"1"}
 }
 volume:=records.VolumeIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",VolumeGUID:`\\?\Volume{12345678-1234-1234-1234-123456789abc}\`,VolumeSerial:"123456789"}
 working:=ficustody.BoundedRootSpec{Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`}
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`}
 parent:=pool.Path+`\.fi-spillover`
 route:=BoundedFreshSeedRoute{Drive:"G",Source:volumecoverage.Source{VolumeIdentity:volume},CustodyRoots:[]ficustody.BoundedRootSpec{working,pool}}
 plan:=[]ficustody.BoundedInstallObject{
  {Root:working,Object:ficustody.IndependentInstallObject{Path:working.Path,Directory:true}},
  {Root:pool,Object:ficustody.IndependentInstallObject{Path:pool.Path,Directory:true}},
  {Root:pool,Object:ficustody.IndependentInstallObject{Path:parent,Directory:true}},
  {Root:pool,Object:ficustody.IndependentInstallObject{Path:parent+`\c-usn`,Directory:true}},
  {Root:pool,Object:ficustody.IndependentInstallObject{Path:parent+`\g-usn`,Directory:true}},
  {Root:pool,Object:ficustody.IndependentInstallObject{Path:parent+`\g-usn\state`,Directory:true}},
  {Root:pool,Object:ficustody.IndependentInstallObject{Path:parent+`\g-usn\state\spool-publish-boundary.lock`,LeafRole:ficustody.ACLPublicationLock}},
  {Root:pool,Object:ficustody.IndependentInstallObject{Path:parent+`\g-usn\generation-raw`,Directory:true}},
 }
 var witnesses []ficustody.IndependentObjectWitness
 for i,item:=range plan{witnesses=append(witnesses,ficustody.IndependentObjectWitness{FileIndex:uint64(i+5)|(1<<48),FinalPath:item.Object.Path,ACLSHA256:strings.Repeat("a",64)})}
 snap:=ficustody.Snapshot{Volume:volume,Root:id(5),AdditionalRoots:[]records.NTFSObjectIdentity{id(6)},Directories:[]ficustody.DirectoryEdge{
  {Directory:id(7),Parent:id(6)},{Directory:id(8),Parent:id(7)},{Directory:id(9),Parent:id(7)},{Directory:id(10),Parent:id(9)},{Directory:id(12),Parent:id(9)},
 }}
 if err:=verifySpilloverSeedAncestry(route,plan,witnesses,snap);err!=nil{t.Fatal(err)}
 before,err:=BoundedVolumeBoundaryHash("G",route.CustodyRoots,plan,witnesses);if err!=nil{t.Fatal(err)}
 changed:=append([]ficustody.IndependentObjectWitness(nil),witnesses...)
 changed[3].ACLSHA256=strings.Repeat("b",64)
 after,err:=BoundedVolumeBoundaryHash("G",route.CustodyRoots,plan,changed)
 if err!=nil||before==after{t.Fatal("spillover ACL not bound",err)}
 legacy,err:=BoundedVolumeBoundaryHash("G",route.CustodyRoots,plan[:2],witnesses[:2])
 if err!=nil||legacy==before{t.Fatal("legacy boundary can substitute for shared pool",err)}
 for name,mutate:=range map[string]func(*ficustody.Snapshot){
  "missing child":func(s *ficustody.Snapshot){s.Directories=s.Directories[:2]},
  "wrong parent":func(s *ficustody.Snapshot){s.Directories[1].Parent=id(5)},
  "tainted child":func(s *ficustody.Snapshot){s.Tainted=[]records.NTFSObjectIdentity{id(8)}},
  "wrong nested parent":func(s *ficustody.Snapshot){s.Directories[3].Parent=id(7)},
  "missing nested leaf":func(s *ficustody.Snapshot){s.Directories=s.Directories[:4]},
  "wrong pool":func(s *ficustody.Snapshot){s.AdditionalRoots=[]records.NTFSObjectIdentity{id(12)}},
 }{
  t.Run(name,func(t *testing.T){bad:=snap;bad.Directories=append([]ficustody.DirectoryEdge(nil),snap.Directories...);mutate(&bad);if err:=verifySpilloverSeedAncestry(route,plan,witnesses,bad);err==nil{t.Fatal("invalid native seed accepted")}})
 }
 changed[3].FileIndex++
 if err:=verifySpilloverSeedAncestry(route,plan,changed,snap);err==nil{t.Fatal("changed directory identity accepted")}
 other:=route;other.Drive="C";other.CustodyRoots=nil
 if err:=verifySpilloverSeedAncestry(other,plan,witnesses,snap);err!=nil{t.Fatal("foreign pool should not be assigned to source drive",err)}
}
