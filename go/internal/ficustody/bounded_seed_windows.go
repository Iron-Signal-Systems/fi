// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "context"
 "errors"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "golang.org/x/sys/windows"
)

// BoundedNativeSeed is a read-only native ancestry inventory. It has
// no journal-cursor authority. The installer must hold ALL writers
// stopped throughout the initial seed and commit the original journal
// boundary and full installed ACL inventory in a new seed envelope.
type BoundedNativeSeed struct{
 Snapshot Snapshot
 Roots []BoundedRootWitness
 DirectoriesVisited int
 EntriesVisited int
}

// InspectBoundedNativeSeed verifies one exact working root and, if
// configured on the same volume, its separate sender pool. It never
// accepts an inferred path-prefix classification or a truncated scan.
func InspectBoundedNativeSeed(ctx context.Context,volume records.VolumeIdentity,specs []BoundedRootSpec,s IndependentWriterSIDs,maxDirectories int)(BoundedNativeSeed,error){
 var zero BoundedNativeSeed
 if ctx==nil||len(specs)<1||len(specs)>2||maxDirectories<1||maxDirectories>100000{return zero,ErrAccountingAccess}
 if err:=records.ValidateVolumeIdentity(volume);err!=nil{return zero,err}
 if specs[0].Role!=BoundedWorkingRoot{return zero,ErrAccountingAccess}
 if len(specs)==2&&(specs[1].Role!=BoundedSenderPool||specs[0].Drive!=specs[1].Drive||boundedRootsOverlap(specs[0].Path,specs[1].Path)){return zero,ErrAccountingAccess}
 out:=BoundedNativeSeed{}
 var handles []windows.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 for _,spec:=range specs{
  w,err:=AdmitBoundedAccountingRoot(spec,s,volume.VolumeGUID)
  if err!=nil{return zero,err}
  h,current,err:=openIndependentObject(spec.Path,true,false)
  if err!=nil{return zero,err}
  handles=append(handles,h)
  if current.FileIndex!=w.Identity.FileIndex||current.VolumeSerial!=w.Identity.VolumeSerial||!strings.EqualFold(current.FinalPath,w.Identity.FinalPath){return zero,ErrAccountingAccess}
  out.Roots=append(out.Roots,w)
 }
 var seeds []Snapshot
 for i,spec:=range specs{
  remaining:=maxDirectories-out.DirectoriesVisited
  if remaining<1{return zero,errors.New("FI native custody directory budget exhausted")}
  scan,err:=InspectNativeCustodyDirectories(ctx,spec.Path,remaining)
  if err!=nil{return zero,err}
  if scan.Snapshot.Volume!=volume{return zero,ErrAccountingAccess}
  id:=scan.Snapshot.Root
  record,err:=strconv.ParseUint(id.FileReferenceNumber,10,48)
  if err!=nil{return zero,err}
  sequence,err:=strconv.ParseUint(id.SequenceNumber,10,16)
  if err!=nil{return zero,err}
  if record|sequence<<48!=out.Roots[i].Identity.FileIndex{return zero,ErrAccountingAccess}
  out.DirectoriesVisited+=scan.DirectoriesVisited
  out.EntriesVisited+=scan.EntriesVisited
  seeds=append(seeds,scan.Snapshot)
 }
 for i,spec:=range specs{
  if err:=ctx.Err();err!=nil{return zero,err}
  w,err:=AdmitBoundedAccountingRoot(spec,s,volume.VolumeGUID)
  if err!=nil{return zero,err}
  if w!=out.Roots[i]{return zero,ErrAccountingAccess}
 }
 snapshot,err:=mergeNativeCustodySeeds(seeds,maxDirectories)
 if err!=nil{return zero,err}
 out.Snapshot=snapshot
 return out,nil
}
