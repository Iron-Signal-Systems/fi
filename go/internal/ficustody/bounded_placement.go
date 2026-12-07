// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "errors"
 "fmt"
 "strings"
)

// BoundedProducerLane is a volume-specific working namespace. Drive is
// a structural selector only: installed native admission must bind it
// to the actual source volume GUID and exact working root identity.
// Security is host-wide and has exactly one lane on the anchor volume.
type BoundedProducerLane struct{
 Drive string
 WorkingRoot string
 Producer ProducerLayout
}

// BoundedPlacement has one working capacity domain per physical source
// volume and one host-wide sender pool. The old per-producer SenderStage
// path is deliberately empty: it must not be used as a second backlog.
type BoundedPlacement struct{
 Anchor string
 SenderState string
 SenderPool BoundedRootSpec
 Working []BoundedRootSpec
 Lanes []BoundedProducerLane
}

// PlanBoundedPlacement requires complete drive inventory from the
// separately verified NTFS source and governed-root inventory. Never
// infer that a configured drive is a native source or silently move a
// missing source onto the system volume. No filesystem mutations.
func PlanBoundedPlacement(anchor string,working []BoundedRootSpec,pool BoundedRootSpec,sourceDrives,governedDrives []string)(BoundedPlacement,error){
 return planBoundedPlacement(anchor,working,pool,sourceDrives,governedDrives,false)
}

// PlanFiveProducerBoundedPlacement derives both governed namespaces from
// exactly the same admitted governed volume inventory. Native activation
// remains a separate gate.
func PlanFiveProducerBoundedPlacement(anchor string,working []BoundedRootSpec,pool BoundedRootSpec,sourceDrives,governedDrives []string)(BoundedPlacement,error){
 return planBoundedPlacement(anchor,working,pool,sourceDrives,governedDrives,true)
}
func planBoundedPlacement(anchor string,working []BoundedRootSpec,pool BoundedRootSpec,sourceDrives,governedDrives []string,five bool)(BoundedPlacement,error){
 var out BoundedPlacement
 normalized,err:=normalizeWindowsDirectory(anchor)
 if err!=nil{return out,err}
 inventory,err:=BoundedRootInventory(working,pool)
 if err!=nil{return out,err}
 if len(sourceDrives)==0||len(governedDrives)==0{return out,errors.New("FI bounded placement requires complete source and governed volume inventories")}
 roots:=map[string]BoundedRootSpec{}
 for _,w:=range inventory[:len(inventory)-1]{roots[w.Drive]=w}
 anchorDrive:=normalized[:1]
 anchorRoot,ok:=roots[anchorDrive]
 if !ok||!strings.EqualFold(anchorRoot.Path,normalized){return out,errors.New("FI bounded placement anchor is not its configured working root")}
 sources:=map[string]bool{}
 for _,drive:=range sourceDrives{
  if roots[drive].Path==""||sources[drive]{return out,fmt.Errorf("FI source drive %q missing or duplicated in bounded working inventory",drive)}
  sources[drive]=true
 }
 // Several governed roots may share a volume, but a lane is per drive.
 governed:=map[string]bool{}
 for _,drive:=range governedDrives{
  if !sources[drive]{return out,fmt.Errorf("FI governed drive %q is outside admitted source inventory",drive)}
  governed[drive]=true
 }
 if !sources[anchorDrive]{return out,errors.New("FI host-wide Security requires the anchor on an admitted source volume")}
 out=BoundedPlacement{Anchor:anchorRoot.Path,SenderState:anchorRoot.Path+`\sender\state`,SenderPool:inventory[len(inventory)-1],Working:append([]BoundedRootSpec(nil),inventory[:len(inventory)-1]...)}
 for _,root:=range out.Working{
  if !sources[root.Drive]{continue}
  l,err:=NewFourProducerWindowsLayout(root.Path)
  if five{l,err=NewFiveProducerWindowsLayout(root.Path)}
  if err!=nil{return BoundedPlacement{},err}
  for _,id:=range l.ProducerIDs(){
   if (id==GovernedProducer||id==GovernedObservationProducer)&&!governed[root.Drive]{continue}
   if id==SecurityProducer&&root.Drive!=anchorDrive{continue}
   p,err:=l.Producer(id)
   if err!=nil{return BoundedPlacement{},err}
   p.SenderStage=""
   out.Lanes=append(out.Lanes,BoundedProducerLane{Drive:root.Drive,WorkingRoot:root.Path,Producer:p})
  }
 }
 return out,nil
}

func(p BoundedPlacement) Lane(drive string,id ProducerID)(BoundedProducerLane,error){
 for _,lane:=range p.Lanes{
  if lane.Drive==drive&&lane.Producer.ID==id{return lane,nil}
 }
 return BoundedProducerLane{},errors.New("FI producer has no admitted lane for that source volume")
}
