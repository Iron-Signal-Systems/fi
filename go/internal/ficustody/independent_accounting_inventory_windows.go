// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "context"
 "crypto/sha256"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

// MeasureIndependentProducerInventory walks each owned subtree once,
// under its native admitted working root. Authority and sender metadata
// stay in a separate accounting domain; they are never charged to a
// producer or credited to one by metadata replacement. The existing
// configured volume limit is retained ONLY as a metadata safety bound.
// Caller must quiesce every writer before invoking this measurement.
func MeasureIndependentProducerInventory(ctx context.Context,p BoundedPlacement,roots []BoundedRootWitness,policies ProducerCapacityPolicies,maxNodes uint64)([]AccountedRoot,error){
 if ctx==nil||maxNodes==0||len(roots)!=len(p.Working)+1{return nil,ErrAccountingAccess}
 if err:=validateBoundedPlacement(p);err!=nil{return nil,err}
 plan,err:=PlanProducerCapacity(p,policies)
 if err!=nil{return nil,err}
 byDrive:=map[string]map[string]ProducerLaneCapacity{}
 for _,lane:=range plan{
  if byDrive[lane.Lane.Drive]==nil{byDrive[lane.Lane.Drive]=map[string]ProducerLaneCapacity{}}
  byDrive[lane.Lane.Drive][string(lane.Lane.Producer.ID)]=lane
 }
 var out []AccountedRoot
 seen:=map[string]bool{}
 for _,w:=range roots{
  key:=strings.ToLower(w.Spec.Path)
  if seen[key]||w.Spec.MaxBytes==0||w.Spec.MinFreeBytes==0{return nil,ErrAccountingAccess}
  seen[key]=true
  if w.Spec.Role==BoundedSenderPool{
   if w.Spec!=p.SenderPool{return nil,ErrAccountingAccess}
   items,err:=MeasureBoundedRootInventory(ctx,[]BoundedRootWitness{w},maxNodes)
   if err!=nil{return nil,err}
   out=append(out,items...)
   continue
  }
  if w.Spec.Role!=BoundedWorkingRoot{return nil,ErrAccountingAccess}
  match:=false
  for _,spec:=range p.Working{if spec==w.Spec{match=true;break}}
  if !match||len(byDrive[w.Spec.Drive])==0{return nil,ErrAccountingAccess}
  items,err:=measureIndependentWorkingRoot(ctx,w,byDrive[w.Spec.Drive],strings.EqualFold(w.Spec.Path,p.Anchor),maxNodes)
  if err!=nil{return nil,fmt.Errorf("FI independent inventory %s: %w",w.Spec.Path,err)}
  out=append(out,items...)
 }
 if len(out)!=len(plan)+len(roots){return nil,ErrAccountingAccess}
 return out,nil
}

func measureIndependentWorkingRoot(ctx context.Context,w BoundedRootWitness,lanes map[string]ProducerLaneCapacity,anchor bool,maxNodes uint64)([]AccountedRoot,error){
 current,_,guid,err:=openBoundedRoot(w.Spec.Path)
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(current,w.Identity)||!strings.EqualFold(guid,w.VolumeGUID){return nil,ErrReclamationProof}
 h,root,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{return nil,err}
 defer windows.CloseHandle(h)
 if !nativePathMatch(root,current,current.FinalPath)||root.FileIndex!=current.FileIndex{return nil,ErrReclamationProof}
 entries,err:=os.ReadDir(w.Spec.Path)
 if err!=nil{return nil,err}
 seen:=map[string]bool{}
 volume:=strings.ToLower(w.VolumeGUID)
 metadata:=AccountedRoot{ID:strings.ToLower(root.FinalPath),VolumeID:volume,LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes}
 var out []AccountedRoot
 var nodes uint64=1
 for _,e:=range entries{
  name:=strings.ToLower(e.Name())
  if seen[name]||!e.IsDir()||nodes>=maxNodes{return nil,ErrReclamationProof}
  seen[name]=true
  lane,isProducer:=lanes[name]
  if !isProducer&&name!=BoundedRetirementDirectoryName&&!(anchor&&name=="sender"){
   return nil,fmt.Errorf("unclassified FI working namespace %q",e.Name())
  }
  m:=nativeOccupancy{digest:sha256.New(),maxNodes:maxNodes-nodes}
  if err:=m.measureNativeTree(ctx,filepath.Join(w.Spec.Path,e.Name()),strings.TrimRight(root.FinalPath,"\\")+"\\"+e.Name(),root,true,1);err!=nil{return nil,err}
  nodes+=m.nodes
  if isProducer{
   id,err:=ProducerAccountingRootID(root.FinalPath,lane.Lane.Producer.ID)
   if err!=nil{return nil,err}
   out=append(out,AccountedRoot{ID:id,VolumeID:volume,ProducerID:lane.Lane.Producer.ID,LimitBytes:lane.LimitBytes,MinFreeBytes:w.Spec.MinFreeBytes,UsedBytes:m.bytes,TransactionHeadroomBytes:lane.TransactionHeadroomBytes,ProcessingHeadroomBytes:lane.ProcessingHeadroomBytes})
  }else{
   if m.bytes>^uint64(0)-metadata.UsedBytes{return nil,ErrReclamationProof}
   metadata.UsedBytes+=m.bytes
  }
 }
 for name:=range lanes{if !seen[name]{return nil,errors.New("FI admitted producer namespace missing")}}
 if !seen[BoundedRetirementDirectoryName]||anchor&&!seen["sender"]{return nil,ErrReclamationProof}
 after,_,guid,err:=openBoundedRoot(w.Spec.Path)
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(after,w.Identity)||!strings.EqualFold(guid,w.VolumeGUID){return nil,ErrReclamationProof}
 return append(out,metadata),nil
}
