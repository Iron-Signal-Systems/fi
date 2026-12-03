// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "errors"
 "fmt"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// mergeNativeCustodySeeds joins independently inspected initial trees
// on one physical volume. The working root remains primary. Never use
// this operation to rebuild historical ancestry on restart.
func mergeNativeCustodySeeds(seeds []Snapshot,maxDirectories int)(Snapshot,error){
 var zero Snapshot
 if len(seeds)<1||len(seeds)>2||maxDirectories<1||maxDirectories>100000{return zero,errors.New("FI bounded custody seed inventory invalid")}
 volume:=seeds[0].Volume
 if err:=records.ValidateVolumeIdentity(volume);err!=nil{return zero,err}
 out:=Snapshot{Volume:volume,Root:seeds[0].Root}
 owners:=map[records.NTFSObjectIdentity]int{}
 tainted:=map[records.NTFSObjectIdentity]bool{}
 for i,s:=range seeds{
  if s.Volume!=volume||len(s.AdditionalRoots)!=0{return zero,errors.New("FI native seed is not one disjoint tree on the original volume")}
  if err:=records.ValidateNTFSObjectIdentity(s.Root);err!=nil{return zero,err}
  if i>0{out.AdditionalRoots=append(out.AdditionalRoots,s.Root)}
  if _,ok:=owners[s.Root];ok{return zero,errors.New("FI native custody roots alias")}
  owners[s.Root]=i
  if len(owners)>maxDirectories{return zero,errors.New("FI custody seed directory budget exceeded")}
  edges:=map[records.NTFSObjectIdentity]records.NTFSObjectIdentity{}
  for _,e:=range s.Directories{
   if err:=records.ValidateNTFSObjectIdentity(e.Directory);err!=nil{return zero,err}
   if err:=records.ValidateNTFSObjectIdentity(e.Parent);err!=nil{return zero,err}
   if _,ok:=owners[e.Directory];ok{return zero,errors.New("FI native directory identity overlaps custody seed")}
   owners[e.Directory]=i
   if len(owners)>maxDirectories{return zero,errors.New("FI custody seed directory budget exceeded")}
   edges[e.Directory]=e.Parent
  }
  for id:=range edges{
   at:=id
   reached:=false
   for depth:=0;depth<256;depth++{
    if at==s.Root{reached=true;break}
    parent,ok:=edges[at]
    if !ok{break}
    at=parent
   }
   if !reached{return zero,fmt.Errorf("FI native custody seed directory %s lacks bounded ancestry to its own root",id.FileReferenceNumber)}
  }
  out.Directories=append(out.Directories,s.Directories...)
  for _,id:=range s.Tainted{
   if err:=records.ValidateNTFSObjectIdentity(id);err!=nil{return zero,err}
   tainted[id]=true
   if len(tainted)>maxDirectories{return zero,errors.New("FI native taint inventory exceeds budget")}
  }
 }
 for id:=range tainted{
  if _,ok:=owners[id];ok{return zero,errors.New("FI native custody directory tainted at initial seed")}
  out.Tainted=append(out.Tainted,id)
 }
 sortIdentities(out.Tainted)
 ids:=make([]records.NTFSObjectIdentity,0,len(out.Directories))
 parents:=map[records.NTFSObjectIdentity]records.NTFSObjectIdentity{}
 for _,e:=range out.Directories{ids=append(ids,e.Directory);parents[e.Directory]=e.Parent}
 sortIdentities(ids)
 out.Directories=out.Directories[:0]
 for _,id:=range ids{out.Directories=append(out.Directories,DirectoryEdge{Directory:id,Parent:parents[id]})}
 return out,nil
}
