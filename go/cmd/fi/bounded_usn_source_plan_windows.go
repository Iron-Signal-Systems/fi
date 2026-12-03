// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "errors"
 "path/filepath"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
)

// boundedUSNSourceRoute is a read-only source-to-custody mapping. Native
// ACL and original-journal seed verification must precede any mutation.
// CustodyRoots enumerates ALL FI namespaces on this physical source;
// a sender pool outside the working tree must not be silently omitted
// from the original NTFS classifier seed.
type boundedUSNSourceRoute struct{
 Group serviceUSNVolumeCapture
 Lane ficustody.BoundedProducerLane
 QueueDir string
 CustodyRoots []ficustody.BoundedRootSpec
}

// planBoundedUSNSources joins independently queried live source groups
// to their configured and discovered physical volume GUIDs. Every source
// receives exactly one local queue. No fallback to the anchor is legal.
func planBoundedUSNSources(c storagebroker.StartupConfig,groups []serviceUSNVolumeCapture)([]boundedUSNSourceRoute,error){
 if len(groups)==0||len(groups)!=len(c.SourceGUIDs){return nil,ficustody.ErrAccountingAccess}
 working:=map[string]ficustody.BoundedRootSpec{}
 for _,root:=range c.Placement.Working{
  if root.Role!=ficustody.BoundedWorkingRoot||root.Path==""||working[root.Drive].Path!=""{return nil,ficustody.ErrAccountingAccess}
  working[root.Drive]=root
 }
 pool:=c.Placement.SenderPool
 if pool.Role!=ficustody.BoundedSenderPool||pool.Path==""||c.SourceGUIDs[pool.Drive]==""{return nil,errors.New("FI bounded USN requires native source inventory for the sender pool")}
 seenDrive,seenScope,seenGUID:=map[string]bool{},map[string]bool{},map[string]bool{}
 out:=make([]boundedUSNSourceRoute,0,len(groups))
 for _,group:=range groups{
  root:=group.RepresentativeRoot
  if len(root)!=3||root[1:]!=`:\`{return nil,ficustody.ErrAccountingAccess}
  drive:=strings.ToUpper(root[:1])
  guid:=strings.ToLower(group.VolumeIdentity.VolumeGUID)
  scope,err:=usncapture.VolumeCaptureScopeID(group.VolumeIdentity)
  if err!=nil||scope!=group.CaptureScopeID||guid==""||!strings.EqualFold(guid,c.SourceGUIDs[drive])||seenDrive[drive]||seenScope[scope]||seenGUID[guid]{return nil,ficustody.ErrAccountingAccess}
  journal,err:=strconv.ParseUint(group.JournalID,10,64)
  if err!=nil||strconv.FormatUint(journal,10)!=group.JournalID{return nil,ficustody.ErrAccountingAccess}
  spec,ok:=working[drive]
  if !ok{return nil,ficustody.ErrAccountingAccess}
  lane,err:=c.Placement.Lane(drive,ficustody.USNProducer)
  if err!=nil||lane.WorkingRoot!=spec.Path||lane.Producer.Capture==""||lane.Producer.SenderStage!=""{return nil,ficustody.ErrAccountingAccess}
  // Reconstruct exact canonical lane paths rather than trusting a
  // mutable placement element or source-provided directory spelling.
  layout,err:=ficustody.NewFourProducerWindowsLayout(spec.Path)
  if err!=nil{return nil,err}
  want,err:=layout.Producer(ficustody.USNProducer)
  if err!=nil{return nil,err}
  want.SenderStage=""
  if lane.Producer!=want{return nil,ficustody.ErrAccountingAccess}
  route:=boundedUSNSourceRoute{Group:group,Lane:lane,QueueDir:filepath.Join(want.Capture,scope),CustodyRoots:[]ficustody.BoundedRootSpec{spec}}
  if drive==pool.Drive{route.CustodyRoots=append(route.CustodyRoots,pool)}
  seenDrive[drive],seenScope[scope],seenGUID[guid]=true,true,true
  out=append(out,route)
 }
 // Reject stale configured lanes and missing original volume ownership.
 count:=0
 for _,lane:=range c.Placement.Lanes{
  if lane.Producer.ID!=ficustody.USNProducer{continue}
  count++
  if !seenDrive[lane.Drive]{return nil,ficustody.ErrAccountingAccess}
 }
 if count!=len(out){return nil,ficustody.ErrAccountingAccess}
 return out,nil
}
