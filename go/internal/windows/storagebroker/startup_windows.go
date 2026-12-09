// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "context"
 "errors"
 "fmt"
 "os"
 "strings"
 "sync"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

const AuthorityServiceName="FIStorageAuthority"

// All five custody writers must be stopped before reconciliation. This
// includes the sender, which can mutate frozen producer namespaces.
// Installer/SCM dependencies must prohibit writer start until this
// authority reports Running; this check is not an independent SCM lock.
var storageWriterRoles=[...]string{"FICollector","FIGovernedRootCollector","FIUSNEngine","FISecurityEngine","FISender"}

const observationWriterRole="FIGovernedObservationEngine"

// Derive the authority's complete role inventory from admitted placement,
// not a client-supplied name or a service that happens to exist.
func writerRolesForPlacement(p ficustody.BoundedPlacement)[]string{
 roles:=append([]string(nil),storageWriterRoles[:]...)
 for _,lane:=range p.Lanes{
  if lane.Producer.ID==ficustody.GovernedObservationProducer{return append(roles,observationWriterRole)}
 }
 return roles
}
func requireStoppedWriters(query func(string)(windows.SERVICE_STATUS_PROCESS,error))error{
 return requireStoppedWriterRoles(query,storageWriterRoles[:])
}
func requireStoppedWriterRoles(query func(string)(windows.SERVICE_STATUS_PROCESS,error),roles []string)error{
 for _,role:=range roles{
  status,err:=query(role)
  if err!=nil{return fmt.Errorf("FI storage authority cannot verify %s stopped: %w",role,err)}
  if status.CurrentState!=windows.SERVICE_STOPPED||status.ProcessId!=0{return fmt.Errorf("FI storage authority requires %s stopped with no process",role)}
 }
 return nil
}

func roleForProducer(id ficustody.ProducerID)string{
 switch id{
 case ficustody.ServerProducer:return storageWriterRoles[0]
 case ficustody.GovernedProducer:return storageWriterRoles[1]
 case ficustody.GovernedObservationProducer:return observationWriterRole
 case ficustody.USNProducer:return storageWriterRoles[2]
 case ficustody.SecurityProducer:return storageWriterRoles[3]
 default:return ""
 }
}

// placementGrants grants only ledger access, not file access. The sender
// needs all producer working roots for rollover plus its single pool.
// All producers on a volume share its capacity ledger; ACLs continue to
// govern evidence independently.
func placementGrants(p ficustody.BoundedPlacement,roots []ficustody.BoundedRootWitness,principals map[string]string)([]ficustody.AccountingGrant,error){
 roles:=writerRolesForPlacement(p)
 if len(roles)!=len(storageWriterRoles)||len(principals)!=len(storageWriterRoles){return nil,ficustody.ErrAccountingAccess}
 byPath:=map[string]ficustody.BoundedRootWitness{}
 seenIDs:=map[string]bool{}
 for _,r:=range roots{
  key:=strings.ToLower(r.Spec.Path)
  id:=strings.ToLower(r.Identity.FinalPath)
  if key==""||id==""||seenIDs[id]||byPath[key].Spec.Path!=""{return nil,ficustody.ErrAccountingAccess}
  seenIDs[id]=true
  byPath[key]=r
 }
 if len(roots)!=len(p.Working)+1{return nil,ficustody.ErrAccountingAccess}
 allowed:=map[string]map[string]bool{}
 seenPrincipal:=map[string]bool{}
 for _,role:=range storageWriterRoles{
  sid:=principals[role]
  if sid==""||seenPrincipal[sid]{return nil,ficustody.ErrAccountingAccess}
  seenPrincipal[sid]=true
  allowed[role]=map[string]bool{}
 }
 for _,w:=range p.Working{
  r:=byPath[strings.ToLower(w.Path)]
  if r.Spec!=w{return nil,ficustody.ErrAccountingAccess}
  allowed["FISender"][strings.ToLower(r.Identity.FinalPath)]=true
 }
 pool:=byPath[strings.ToLower(p.SenderPool.Path)]
 if pool.Spec!=p.SenderPool{return nil,ficustody.ErrAccountingAccess}
 allowed["FISender"][strings.ToLower(pool.Identity.FinalPath)]=true
 for _,lane:=range p.Lanes{
  role:=roleForProducer(lane.Producer.ID)
  r:=byPath[strings.ToLower(lane.WorkingRoot)]
  if role==""||r.Spec.Role!=ficustody.BoundedWorkingRoot||r.Spec.Drive!=lane.Drive{return nil,ficustody.ErrAccountingAccess}
  allowed[role][strings.ToLower(r.Identity.FinalPath)]=true
 }
 var out []ficustody.AccountingGrant
 for _,role:=range storageWriterRoles{
  grant:=ficustody.AccountingGrant{Principal:principals[role]}
  for _,r:=range roots{
   id:=strings.ToLower(r.Identity.FinalPath)
   if allowed[role][id]{
    grant.Roots=append(grant.Roots,id)
    if role=="FISender"&&r.Spec.Role==ficustody.BoundedWorkingRoot{grant.TransactionRoots=append(grant.TransactionRoots,id)}
    if role=="FISecurityEngine"&&r.Spec.Role==ficustody.BoundedWorkingRoot&&strings.EqualFold(r.Spec.Path,p.Anchor){grant.ProcessingRoots=append(grant.ProcessingRoots,id)}
   }
  }
  if len(grant.Roots)==0{return nil,ficustody.ErrAccountingAccess}
  out=append(out,grant)
 }
 return out,nil
}

type StartupConfig struct{
 Retirement config.RetirementSettings
 StreamingTargetBatchBytes int64
 ProducerCapacity ficustody.ProducerCapacityPolicies
 SourceID string
 Placement ficustody.BoundedPlacement
 // Explicit approved shared-pool topology, admitted before readiness.
 SharedSpillover bool
 MaxGenerationBytes uint64
 Writers ficustody.IndependentWriterSIDs
 SourceGUIDs map[string]string
 SourceScopes map[string]string // drive -> exact native capture scope
 GovernedRoots []string
 RetainedInventory string
 RetainedInventorySHA256 string
 PrivilegedAuditPath string
 MaxInventoryNodes uint64
 TransactionHeadroom map[string]uint64 // configured drive -> protected bytes
}

// verifyAuthorityProcess requires the actual SCM authority process,
// LocalSystem primary identity, and the service StartPending state.
// No standalone CLI may construct a second independent ledger.
func verifyAuthorityProcess()error{
 return verifyAuthorityProcessState(windows.SERVICE_START_PENDING)
}

func verifyAuthorityProcessState(state uint32)error{
 status,err:=serviceStatus(AuthorityServiceName)
 if err!=nil{return err}
 if status.CurrentState!=state||status.ProcessId!=uint32(os.Getpid()){return ficustody.ErrAccountingAccess}
 user,err:=windows.GetCurrentProcessToken().GetTokenUser()
 if err!=nil{return err}
 if user.User.Sid==nil||user.User.Sid.String()!="S-1-5-18"{return ficustody.ErrAccountingAccess}
 sid,_,_,err:=windows.LookupSID("",`NT SERVICE\`+AuthorityServiceName)
 if err!=nil{return err}
 if sid==nil||sid.String()!=ficustody.StorageAuthorityServiceSID{return ficustody.ErrAccountingAccess}
 groups,err:=windows.GetCurrentProcessToken().GetTokenGroups()
 if err!=nil{return err}
 for _,g:=range groups.AllGroups(){
  if g.Sid!=nil&&g.Sid.String()==sid.String()&&g.Attributes&windows.SE_GROUP_ENABLED!=0&&g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY==0{return nil}
 }
 return ficustody.ErrAccountingAccess
}

// Start reconciles and serves one authority. It must be called by the
// dedicated service while StartPending, with SCM dependencies installed.
// All measurements happen before pipe admission. A failed startup never
// publishes a ready listener or creates a fallback ledger.
func Start(ctx context.Context,c StartupConfig,ready func())error{
 if ctx==nil||ready==nil||c.MaxInventoryNodes==0||strings.TrimSpace(c.SourceID)==""||strings.TrimSpace(c.SourceID)!=c.SourceID{return ficustody.ErrAccountingAccess}
 started:=time.Now()
 phase:=started
 mark:=func(name string){
  now:=time.Now()
  _,_=fmt.Fprintf(os.Stderr,"FI_STORAGE_STARTUP phase=%s duration_ms=%d elapsed_ms=%d\n",name,now.Sub(phase).Milliseconds(),now.Sub(started).Milliseconds())
  phase=now
 }
 roles:=writerRolesForPlacement(c.Placement)
 if len(roles)>len(storageWriterRoles)&&!c.independentCapacity(){return ficustody.ErrAccountingAccess}
 if c.SharedSpillover&&(!c.independentCapacity()||len(roles)!=6){return ficustody.ErrAccountingAccess}
 if err:=verifyAuthorityProcess();err!=nil{return err}
 if err:=verifyInstalledStorageSCMRoles(roles);err!=nil{return err}
 if err:=requireStoppedWriterRoles(serviceStatus,roles);err!=nil{return err}
 mark("scm-admission")
 // Fresh installer readback is not appropriate for rotated spool ACLs.
 // Startup validates the stable root witnesses; runtime lane admission
 // and the native exclusion seed must separately admit rotated objects.
 if _,err:=ficustody.SelectedPoolInstallPlan(c.Placement,c.Writers,c.SharedSpillover);err!=nil{return err}
 roots,err:=ficustody.InspectBoundedRootInventory(c.Placement.Working,c.Placement.SenderPool,c.Writers)
 if err!=nil{return err}
 sourceByDrive:=map[string]string{}
 for _,r:=range roots{if r.Spec.Role==ficustody.BoundedWorkingRoot{sourceByDrive[r.Spec.Drive]=r.VolumeGUID}}
 seen:=map[string]bool{}
 for _,lane:=range c.Placement.Lanes{
  seen[lane.Drive]=true
  if c.SourceGUIDs[lane.Drive]==""||!strings.EqualFold(c.SourceGUIDs[lane.Drive],sourceByDrive[lane.Drive]){return ficustody.ErrAccountingAccess}
 }
 if len(seen)!=len(c.SourceGUIDs){return ficustody.ErrAccountingAccess}
 mark("native-root-admission")
 var inventory []ficustody.AccountedRoot
 if c.SharedSpillover{
  inventory,err=ficustody.MeasureSharedProducerInventory(ctx,c.Placement,roots,c.ProducerCapacity,c.Writers,c.MaxInventoryNodes)
 }else if c.independentCapacity(){inventory,err=ficustody.MeasureIndependentProducerInventory(ctx,c.Placement,roots,c.ProducerCapacity,c.MaxInventoryNodes)}else{inventory,err=ficustody.MeasureBoundedRootInventory(ctx,roots,c.MaxInventoryNodes)}
 if err!=nil{return err}
 mark("measured-inventory")
 // Recheck quiescence after potentially lengthy inventory. SCM
 // dependency enforcement is still required to close the start race.
 if err:=requireStoppedWriterRoles(serviceStatus,roles);err!=nil{return err}
 if !c.independentCapacity(){
  if err:=applyTransactionHeadroom(inventory,roots,c.TransactionHeadroom);err!=nil{return err}
  if err:=applySecurityProcessingHeadroom(inventory,roots,c.Placement.Anchor);err!=nil{return err}
 }
 if c.SharedSpillover{
  if err:=applySharedPoolDrainWorkspace(c,roots,inventory);err!=nil{return err}
 }
 a,err:=ficustody.NewStorageAccounting(inventory,ficustody.NativeVolumeFreeBytes)
 if err!=nil{return err}
 principals:=map[string]string{}
 for _,role:=range roles{
  sid,_,_,err:=windows.LookupSID("",`NT SERVICE\`+role)
  if err!=nil{return err}
  if sid==nil||!sid.IsValid(){return ficustody.ErrAccountingAccess}
  principals[role]=sid.String()
 }
 var grants []ficustody.AccountingGrant
 if c.SharedSpillover{
  grants,err=sharedSpilloverStartupGrants(c,roots,principals,inventory)
 }else if c.independentCapacity(){grants,err=independentPlacementGrants(c,roots,principals)}else{grants,err=placementGrants(c.Placement,roots,principals)}
 if err!=nil{return err}
 sessions,err:=ficustody.NewAccountingSessions(a,grants)
 if err!=nil{return err}
 if err:=verifyAuthorityProcess();err!=nil{return err}
 if err:=verifyInstalledStorageSCMRoles(roles);err!=nil{return err}
 if err:=requireStoppedWriterRoles(serviceStatus,roles);err!=nil{return err}
 mark("accounting-session-admission")
 // Both handler factories select their exact native alternate scopes
 // from the installed topology. They must succeed before any recovery
 // or listener publication; no fallback to a primary-only handler.
 // Root inventory verified the bounded pool ACL, and the current SCM
 // token contains the exact authority SID. The installed source identity
 // and sender SID are the only inputs to the native policy factory.
 reclaim,err:=newPoolReclamationHandler(ctx,a,c,roots,c.SourceID,principals["FISender"])
 if err!=nil{return err}
 workingReclaim,err:=newWorkingReclamationHandler(ctx,a,c,roots,c.SourceID,principals["FISender"])
 if err!=nil{return err}
 if reclaim==nil||workingReclaim==nil{return ficustody.ErrAccountingAccess}
 // Construct the entire cleanup inventory before invoking any recovery.
 // Each physical source has one independently scheduled worker.
 var cleanup []*usnRetirementTransaction
 for _,w:=range c.Placement.Working{
  t,err:=newUSNRetirementTransaction(a,c,roots,w.Drive)
  if err!=nil{return err}
  cleanup=append(cleanup,t)
 }
 securityCleanup,err:=newSecurityWorkingCleanup(a,c,roots)
 if err!=nil{return err}
 baselineCleanup,err:=newBaselineWorkingCleanup(a,c,roots)
 if err!=nil{return err}
 // Recovery of committed floors precedes the listener, including the
 // protected raw archive and its independent observation boundary.
 if err:=runAuthorityStartupRecovery(ctx,
  func()error{
   for _,t:=range cleanup{if err:=t.recoverCommitted(ctx);err!=nil{return err}}
   mark("usn-retirement-recovery")
   return nil
  },
  func()error{
   if err:=securityCleanup.step(ctx,true);err!=nil{return err}
   mark("security-cleanup-recovery")
   return nil
  },
  func()error{
   for _,b:=range baselineCleanup{if err:=b.step(ctx,true);err!=nil{return err}}
   mark("baseline-cleanup-recovery")
   return nil
  },
  func()error{
   if err:=verifyAuthorityProcess();err!=nil{return err}
   if err:=verifyInstalledStorageSCMRoles(roles);err!=nil{return err}
   if err:=requireStoppedWriterRoles(serviceStatus,roles);err!=nil{return err}
   if c.SharedSpillover{
    if err:=recoverTelemetryCheckpointStages(ctx,a,c,roots);err!=nil{return err}
    mark("telemetry-checkpoint-recovery")
    if err:=requireStoppedWriterRoles(serviceStatus,roles);err!=nil{return err}
   }
   if c.independentCapacity(){
    if err:=requireSingleRecoveryFault(a,c,roots,"");err!=nil{return err}
   }
   mark("recovery-admission")
   return nil
  },
 );err!=nil{return err}
 child,cancel:=context.WithCancel(ctx)
 var joined sync.WaitGroup
 defer func(){cancel();joined.Wait()}()
 err=serveWithReclamation(child,sessions,roles,func(){
  mark("listener-ready")
  ready()
  joined.Add(1)
  go func(){defer joined.Done();runAuthorityOperationalSamples(child,a,c.SourceID,inventory)}()
  joined.Add(1)
  go func(){defer joined.Done();securityCleanup.run(child)}()
  for _,b:=range baselineCleanup{joined.Add(1);go func(b *baselineWorkingCleanup){defer joined.Done();b.run(child)}(b)}
  for _,t:=range cleanup{joined.Add(1);go func(t *usnRetirementTransaction){defer joined.Done();t.run(child)}(t)}
  if c.independentCapacity(){
   joined.Add(1)
   go func(){defer joined.Done();runAutomaticProducerRecovery(child,a,sessions,c,roots,inventory)}()
  }
 },reclaim,workingReclaim)
 if ctx.Err()!=nil&&errors.Is(err,context.Canceled){return nil}
 return err
}

// Match the measured root to the installed configuration. A sender pool
// never consumes the privileged working transaction allocation class.
func applyTransactionHeadroom(inventory []ficustody.AccountedRoot,roots []ficustody.BoundedRootWitness,headroom map[string]uint64)error{
 if len(inventory)!=len(roots){return ficustody.ErrAccountingAccess}
 count:=0
 for i,w:=range roots{
  if inventory[i].ID!=strings.ToLower(w.Identity.FinalPath)||inventory[i].LimitBytes!=w.Spec.MaxBytes{return ficustody.ErrAccountingAccess}
  if w.Spec.Role==ficustody.BoundedSenderPool{continue}
  n:=headroom[w.Spec.Drive]
  if n==0||n>=w.Spec.MaxBytes{return ficustody.ErrAccountingAccess}
  inventory[i].TransactionHeadroomBytes=n
  count++
 }
 if count!=len(headroom){return ficustody.ErrAccountingAccess}
 return nil
}


// Reserve two fifths of the existing ordinary producer allowance on the
// Security anchor. This never increases the hard cap or reduces the
// independently protected sender transaction budget.
func applySecurityProcessingHeadroom(inventory []ficustody.AccountedRoot,roots []ficustody.BoundedRootWitness,anchor string)error{
 if len(inventory)!=len(roots)||anchor==""{return ficustody.ErrAccountingAccess}
 count:=0
 for i,w:=range roots{
  if w.Spec.Role!=ficustody.BoundedWorkingRoot||!strings.EqualFold(w.Spec.Path,anchor){continue}
  r:=&inventory[i]
  if r.ID!=strings.ToLower(w.Identity.FinalPath)||r.TransactionHeadroomBytes>=r.LimitBytes{return ficustody.ErrAccountingAccess}
  ordinary:=r.LimitBytes-r.TransactionHeadroomBytes
  n:=ordinary/5*2
  if n==0{return ficustody.ErrAccountingAccess}
  r.ProcessingHeadroomBytes=n
  count++
 }
 if count!=1{return ficustody.ErrAccountingAccess}
 return nil
}


// All stages must complete before Start constructs its listener. A
// cancelled or failed recovery cannot fall through to readiness.
func runAuthorityStartupRecovery(ctx context.Context,usn,security,baseline,admit func()error)error{
 if ctx==nil||usn==nil||security==nil||baseline==nil||admit==nil{return ficustody.ErrAccountingAccess}
 for _,stage:=range []struct{name string;run func()error}{
  {"USN committed recovery",usn},
  {"Security committed recovery",security},
  {"baseline committed recovery",baseline},
  {"final authority admission",admit},
 }{
  if err:=ctx.Err();err!=nil{return err}
  if err:=stage.run();err!=nil{return fmt.Errorf("FI storage startup %s: %w",stage.name,err)}
 }
 return ctx.Err()
}
