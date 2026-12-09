// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "fmt"
 "os"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
)

// OpenTelemetryPublisherStore binds only the already admitted sender
// metadata root. It neither starts a publisher nor grants telemetry
// record delivery. The approved peer and dedicated publication route
// must be admitted separately before AdvanceWindowsPublisher is called.
func(s *SenderRuntime) OpenTelemetryPublisherStore(c StartupConfig,service string)(*telemetrybackend.AccountedWindowsPublisherStore,error){
 if s==nil||s.session==nil||s.StateCapacity==nil||s.session.client==nil||s.StateCapacity.client!=s.session.client||s.State.Spec.Path!=c.Placement.Anchor||s.StateCapacity.root!=strings.ToLower(s.State.Identity.FinalPath)||c.SourceID==""{return nil,ficustody.ErrAccountingAccess}
 cap:=s.StateCapacity
 return telemetrybackend.NewNativeAccountedWindowsPublisherStore(c.SourceID,service,capturecapacity.Authority{Reserve:cap.Reserve,Poison:cap.Poison},func(fn func(string)error)error{
  return ficustody.WithPinnedSenderTelemetryState(c.Placement,c.Writers,s.State,fn)
 },func(path string)(*os.File,error){return ficustody.CreateSenderTelemetryStage(c.Writers,path)})
}


// Only Start's quiescent recovery calls this policy. No wire command or
// general sender-metadata deletion capability is exposed.
func recoverTelemetryCheckpointStages(ctx context.Context,a *ficustody.StorageAccounting,c StartupConfig,roots []ficustody.BoundedRootWitness)error{
 if ctx==nil||a==nil{return ficustody.ErrAccountingAccess}
 var w ficustody.BoundedRootWitness
 for _,r:=range roots{if r.Spec.Role==ficustody.BoundedWorkingRoot&&r.Spec.Path==c.Placement.Anchor{w=r;break}}
 if w.Identity.FileIndex==0{return ficustody.ErrAccountingAccess}
 return ficustody.WithPinnedSenderTelemetryRecoveryState(c.Writers,w,func(dir string,anchor ficustody.IndependentObjectWitness)error{
  for _,service:=range append(writerRolesForPlacement(c.Placement),AuthorityServiceName){
   if err:=ctx.Err();err!=nil{return err}
   if err:=telemetrybackend.VerifyCommittedWindowsPublisherSlot(dir,c.SourceID,service);err!=nil{
    // A corrupt advisory checkpoint is not source evidence corruption.
    // Retain both files and their measured charge; do not discard a
    // stage when the preceding committed state cannot be established.
    // No mutation has occurred, so evidence startup need not fail.
    _=servicediag.ReportRuntimeFailure(AuthorityServiceName,fmt.Sprintf("FI telemetry recovery blocked service=%s: %v",service,err))
    continue
   }
   name:="telemetry-"+strings.ToLower(service)+".state.stage"
   n,err:=ficustody.DiscardSenderTelemetryStage(ctx,c.Writers,dir,anchor,name,telemetrybackend.WindowsPublisherSlotBytes)
   if err!=nil{return err}
   if n!=0{if err:=a.CreditVerifiedReclamation(strings.ToLower(w.Identity.FinalPath),n);err!=nil{return err}}
  }
  return nil
 })
}
