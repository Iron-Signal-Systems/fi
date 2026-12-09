// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "errors"
 "fmt"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// ProducerRuntimeLane holds a single admitted source-volume route. The
// caller routes source tasks, state/checkpoints and releases explicitly.
// RootCapacity is shared with raw capture on the same working root.
type ProducerRuntimeLane struct{
 Witness ficustody.BoundedRuntimeLaneWitness
 Writers ficustody.IndependentWriterSIDs
 Capacity *RootCapacity
 Continuity *RootCapacity
 CustodyRoutes *ProducerCustodyRoutes // exact native dual-destination capability
 Spool *spool.AccountedLane
}
type ProducerRuntime struct{
 session *CapacitySession
 lanes map[string]ProducerRuntimeLane
 ordered []string
 sharedSpillover bool
}

// OpenProducerRuntime completes native role admission and authenticated
// accounting for every selected lane before enabling any writer. The
// connection context must outlive cancellation/draining of the producer.
// It is not an authorization to exclude FI-generated USN records.
func OpenProducerRuntime(ctx context.Context,c StartupConfig,id ficustody.ProducerID,limits spool.ReplayLimits)(*ProducerRuntime,error){
 if ctx==nil||roleForProducer(id)==""||limits.MaxBatchRecords<=0||limits.MaxRecordBytes<=0||limits.TargetBatchBytes<=0{return nil,ficustody.ErrAccountingAccess}
 selected,err:=selectProducerRuntimeLanes(c,id)
 if err!=nil{return nil,err}
 var witnesses []ficustody.BoundedRuntimeLaneWitness
 for _,lane:=range selected{
  w,err:=ficustody.AdmitBoundedRuntimeLane(c.Placement,c.Writers,lane.Drive,ficustody.IndependentRuntimeRole{Producer:id},c.SourceGUIDs[lane.Drive])
  if err!=nil{return nil,fmt.Errorf("admit native %s lane on %s (%s): %w",id,lane.Drive,lane.WorkingRoot,err)}
  witnesses=append(witnesses,w)
 }
 session,err:=OpenCapacitySession(ctx)
 if err!=nil{return nil,fmt.Errorf("connect authenticated storage accounting session: %w",err)}
 fail:=func(err error)(*ProducerRuntime,error){return nil,errors.Join(err,session.Close())}
 out:=&ProducerRuntime{session:session,lanes:map[string]ProducerRuntimeLane{},sharedSpillover:c.SharedSpillover}
 for _,w:=range witnesses{
  cap,err:=session.bindAdmittedLane(c,w)
  if err!=nil{return fail(fmt.Errorf("bind storage accounting root %s: %w",w.Root.Spec.Path,err))}
  if c.independentCapacity(){
   if cap.headroom!=0{return fail(ficustody.ErrAccountingAccess)}
  }else if cap.headroom==0||cap.headroom!=c.TransactionHeadroom[w.Lane.Drive]{return fail(ficustody.ErrAccountingAccess)}
  var routes *ProducerCustodyRoutes
  if c.SharedSpillover{
   admitted,err:=ficustody.AdmitProducerSpillover(c.Placement,c.Writers,w.Lane,c.SourceGUIDs[c.Placement.SenderPool.Drive])
   if err!=nil{return fail(fmt.Errorf("admit spillover %s/%s: %w",id,w.Lane.Drive,err))}
   routes,err=session.bindProducerCustodyRoutes(c,w,admitted.Pool,admitted.Partition)
   if err!=nil{return fail(err)}
  }
  paths:=w.Lane.Producer
  reserve:=cap.Reserve
  continuity:=cap
  if id==ficustody.SecurityProducer{
   if c.independentCapacity(){continuity,err=session.bindSecurityContinuity(w);if err!=nil{return fail(err)}}
   if cap.processing==0{return fail(ficustody.ErrAccountingAccess)}
   reserve=cap.ReserveProcessing
  }
  lane,err:=spool.NewAccountedLane(spool.Policy{Directory:paths.Spool,ReleaseDirectory:paths.Release,MaxBatchRecords:limits.MaxBatchRecords,MaxRecordBytes:limits.MaxRecordBytes,TargetBatchBytes:limits.TargetBatchBytes},spool.BatchCapacityAuthority{Reserve:reserve,Poison:cap.Poison},c.StreamingTargetBatchBytes)
  if err!=nil{return fail(fmt.Errorf("construct accounted lane spool %s: %w",paths.Spool,err))}
  if routes!=nil{
   spillPath,err:=ficustody.InspectSpilloverSpool(c.Placement,c.Writers,w.Lane,c.SourceGUIDs[c.Placement.SenderPool.Drive])
   if err!=nil{return fail(err)}
   if err:=lane.BindSpillover(spillPath,spool.BatchCapacityAuthority{Reserve:routes.spillover.Reserve,Poison:routes.spillover.Poison},ficustody.IsCapacityDenial);err!=nil{return fail(err)}
  }
  if continuity!=cap{
   if err:=lane.BindReleaseCapacity(spool.BatchCapacityAuthority{Reserve:continuity.Reserve,Poison:continuity.Poison});err!=nil{return fail(err)}
  }
  out.lanes[w.Lane.Drive]=ProducerRuntimeLane{Witness:w,Writers:c.Writers,Capacity:cap,Continuity:continuity,CustodyRoutes:routes,Spool:lane}
  out.ordered=append(out.ordered,w.Lane.Drive)
 }
 return out,nil
}
func selectProducerRuntimeLanes(c StartupConfig,id ficustody.ProducerID)([]ficustody.BoundedProducerLane,error){
 if roleForProducer(id)==""{return nil,ficustody.ErrAccountingAccess}
 var selected []ficustody.BoundedProducerLane
 seen:=map[string]bool{}
 for _,lane:=range c.Placement.Lanes{
  if lane.Producer.ID!=id{continue}
  if seen[lane.Drive]||c.SourceGUIDs[lane.Drive]==""{return nil,ficustody.ErrAccountingAccess}
  seen[lane.Drive]=true
  selected=append(selected,lane)
 }
 if len(selected)==0||id==ficustody.SecurityProducer&&(len(selected)!=1||selected[0].WorkingRoot!=c.Placement.Anchor){return nil,ficustody.ErrAccountingAccess}
 return selected,nil
}

// Lane selects the exact admitted native volume. Never redirect a missing
// source to the anchor; multiple drive aliases cannot create new owners.
func(p *ProducerRuntime) Lane(drive string)(ProducerRuntimeLane,error){
 if p==nil||len(drive)!=1||drive!=strings.ToUpper(drive){return ProducerRuntimeLane{},ficustody.ErrAccountingAccess}
 lane,ok:=p.lanes[drive]
 if !ok{return ProducerRuntimeLane{},ficustody.ErrAccountingAccess}
 return lane,nil
}
func(p *ProducerRuntime) Drives()[]string{
 if p==nil{return nil}
 return append([]string(nil),p.ordered...)
}

// BindSpoolRouting is the one-way activation boundary, after the caller
// has admitted all other producer-specific state and capture contracts.
// It does not start goroutines or run any recovery.
func(p *ProducerRuntime) BindSpoolRouting()error{
 lanes,err:=p.spoolActivationLanes()
 if err!=nil{return err}
 return spool.ConfigureAccountedLanes(lanes)
}

func(p *ProducerRuntime) spoolActivationLanes()([]*spool.AccountedLane,error){
 if p==nil||p.session==nil||p.session.client==nil||len(p.ordered)==0||len(p.ordered)!=len(p.lanes){return nil,ficustody.ErrAccountingAccess}
 var lanes []*spool.AccountedLane
 seen:=map[string]bool{}
 for _,drive:=range p.ordered{
  lane,err:=p.Lane(drive)
  if err!=nil||seen[drive]||lane.Witness.Lane.Drive!=drive||lane.Spool==nil||lane.Capacity==nil||lane.Capacity.client!=p.session.client||lane.Continuity==nil||lane.Continuity.client!=p.session.client{return nil,ficustody.ErrAccountingAccess}
  seen[drive]=true
  r:=lane.CustodyRoutes
  if p.sharedSpillover!=(r!=nil){return nil,ficustody.ErrAccountingAccess}
  alternate:=""
  if r!=nil{
   if r.working==nil||r.spillover==nil||r.working.client!=p.session.client||r.spillover.client!=p.session.client||r.working.root!=lane.Capacity.root||r.spillover.root==r.working.root||r.spillover.root==""||!strings.EqualFold(r.workingPath,lane.Witness.Lane.Producer.Root){return nil,ficustody.ErrAccountingAccess}
   alternate=filepath.Join(r.spilloverPath,"spool")
  }
  if err:=lane.Spool.VerifyRouteBinding(lane.Witness.Lane.Producer.Spool,alternate);err!=nil{return nil,err}
  lanes=append(lanes,lane.Spool)
 }
 return lanes,nil
}
func(p *ProducerRuntime) Close()error{
 if p==nil||p.session==nil{return ficustody.ErrAccountingAccess}
 return p.session.Close()
}
