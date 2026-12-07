// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usn

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "path/filepath"
 "reflect"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/scopeidentity"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usnraw"
 "golang.org/x/sys/windows"
)

// BoundedFreshSeedRoute is a native source joined to its exact installed
// private queue and optional governed observation state. No peer write
// ownership is implied by this installation-only description.
type BoundedFreshSeedRoute struct{
 Source volumecoverage.Source
 Drive string
 QueueDir string
 ObservationDir string
 GovernedRoots []string
 CustodyRoots []ficustody.BoundedRootSpec
}

func BoundedFreshSeedRoutes(p BoundedFreshSourcePlacement,sources []volumecoverage.Source,governed []string)([]BoundedFreshSeedRoute,error){
 if len(sources)==0||len(sources)!=len(p.SourceGUIDs){return nil,ficustody.ErrAccountingAccess}
 owner:=ficustody.GovernedProducer
 for _,lane:=range p.Placement.Lanes{if lane.Producer.ID==ficustody.GovernedObservationProducer{owner=ficustody.GovernedObservationProducer;break}}
 var out []BoundedFreshSeedRoute
 seen:=map[string]bool{}
 seenScope:=map[string]bool{}
 for _,s:=range sources{
  root:=s.RepresentativeRoot
  if len(root)!=3||root[1:]!=`:\`{return nil,ficustody.ErrAccountingAccess}
  drive:=strings.ToUpper(root[:1])
  scope,err:=usncapture.VolumeCaptureScopeID(s.VolumeIdentity)
  if err!=nil||scope!=s.CaptureScopeID||seen[drive]||seenScope[scope]||!strings.EqualFold(p.SourceGUIDs[drive],s.VolumeIdentity.VolumeGUID){return nil,ficustody.ErrAccountingAccess}
  lane,err:=p.Placement.Lane(drive,ficustody.USNProducer)
  if err!=nil{return nil,err}
  r:=BoundedFreshSeedRoute{Source:s,Drive:drive,QueueDir:filepath.Join(lane.Producer.Capture,scope)}
  for _,w:=range p.Placement.Working{if w.Drive==drive{r.CustodyRoots=append(r.CustodyRoots,w)}}
  if len(r.CustodyRoots)!=1||r.CustodyRoots[0].Path!=lane.WorkingRoot{return nil,ficustody.ErrAccountingAccess}
  if p.Placement.SenderPool.Drive==drive{r.CustodyRoots=append(r.CustodyRoots,p.Placement.SenderPool)}
  for _,root:=range governed{
   if len(root)<3||root[1:3]!=`:\`{return nil,ficustody.ErrAccountingAccess}
   if strings.EqualFold(root[:1],drive){r.GovernedRoots=append(r.GovernedRoots,root)}
  }
  g,err:=p.Placement.Lane(drive,owner)
  if len(r.GovernedRoots)>0{
   if err!=nil{return nil,err}
   r.ObservationDir=filepath.Join(g.Producer.State,"observations",scope)
  }else if err==nil{return nil,ficustody.ErrAccountingAccess}
  seen[drive],seenScope[scope]=true,true
  out=append(out,r)
 }
 count:=0
 for _,r:=range out{count+=len(r.GovernedRoots)}
 if count!=len(governed){return nil,ficustody.ErrAccountingAccess}
 return out,nil
}

func BoundedWitnessHash(v any)(string,error){
 raw,err:=json.Marshal(v)
 if err!=nil{return "",err}
 sum:=sha256.Sum256(raw)
 return hex.EncodeToString(sum[:]),nil
}

// Shared installer/runtime digest. The ordered static install inventory
// is identical on both sides; dynamic seed contents are separately bound.
func BoundedVolumeBoundaryHash(drive string,roots []ficustody.BoundedRootSpec,plan []ficustody.BoundedInstallObject,objects []ficustody.IndependentObjectWitness)(string,error){
 if len(plan)!=len(objects){return "",ficustody.ErrAccountingAccess}
 type boundary struct{Path string;Witness ficustody.IndependentObjectWitness}
 var local []boundary
 for i,item:=range plan{
  if item.Root.Drive!=drive{continue}
  known:=false
  for _,root:=range roots{if root==item.Root{known=true}}
  if !known||objects[i].FileIndex==0||objects[i].FinalPath==""||len(objects[i].ACLSHA256)!=64{return "",ficustody.ErrAccountingAccess}
  local=append(local,boundary{item.Object.Path,objects[i]})
 }
 if len(local)==0{return "",ficustody.ErrAccountingAccess}
 return BoundedWitnessHash(local)
}
func boundedFreshMonitoredRoots(ctx context.Context,r BoundedFreshSeedRoute)([]usncapture.BoundedMonitoredRoot,error){
 paths:=append([]string{r.Source.RepresentativeRoot},r.GovernedRoots...)
 out:=make([]usncapture.BoundedMonitoredRoot,0,len(paths))
 for i,path:=range paths{
  if err:=ctx.Err();err!=nil{return nil,err}
  scope:=r.Source.CaptureScopeID
  if i>0{scope=scopeidentity.GovernedRootScopeID(path)}
  root,err:=ntfs.ResolveBaselineNamespace(ctx,path)
  if err!=nil{return nil,err}
  if root.Volume!=r.Source.VolumeIdentity{return nil,usncapture.ErrConflict}
  if err:=records.ValidateNTFSObjectIdentity(root.Object);err!=nil{return nil,err}
  out=append(out,usncapture.BoundedMonitoredRoot{Path:path,ScopeID:scope,Identity:root.Object})
 }
 return out,nil
}
// Fresh seed creation and pre-start verification run inside the elevated
// installer, before FIUSNReader is started. Query only the exact admitted
// native volume, through the same read-only FSCTL implementation used by
// the broker. Runtime QueryJournal remains broker-only; no fallback.
func queryFreshInstallJournal(ctx context.Context,s volumecoverage.Source)(records.USNJournalState,error){
 var zero records.USNJournalState
 if ctx==nil||!windows.GetCurrentProcessToken().IsElevated(){return zero,ficustody.ErrAccountingAccess}
 if err:=ctx.Err();err!=nil{return zero,err}
 root:=s.RepresentativeRoot
 if len(root)!=3||root[1:]!=`:\`{return zero,ficustody.ErrAccountingAccess}
 scope,err:=usncapture.VolumeCaptureScopeID(s.VolumeIdentity)
 if err!=nil||scope!=s.CaptureScopeID{return zero,errors.Join(err,ficustody.ErrAccountingAccess)}
 before,err:=queryVolumeIdentity(root)
 if err!=nil||before!=s.VolumeIdentity{return zero,errors.Join(err,usncapture.ErrConflict)}
 journal,err:=usnraw.Query(root)
 if err!=nil{return zero,err}
 after,err:=queryVolumeIdentity(root)
 if err!=nil||before!=after{return zero,errors.Join(err,usncapture.ErrConflict)}
 if err:=ctx.Err();err!=nil{return zero,err}
 state:=records.USNJournalState{
  ObservedAt:canonicalNow(),CollectionMethod:CollectionMethod,ScopeID:scope,VolumeIdentity:before,
  JournalID:strconv.FormatUint(journal.JournalID,10),
  FirstUSN:strconv.FormatUint(uint64(journal.FirstUSN),10),
  NextUSN:strconv.FormatUint(uint64(journal.NextUSN),10),
  LowestValidUSN:strconv.FormatUint(uint64(journal.LowestValidUSN),10),
  MaxUSN:strconv.FormatUint(uint64(journal.MaxUSN),10),
  MaximumSize:strconv.FormatUint(journal.MaximumSize,10),
  AllocationDelta:strconv.FormatUint(journal.AllocationDelta,10),
 }
 if err:=records.ValidateUSNJournalState(state);err!=nil{return zero,err}
 return state,nil
}

func verifyBoundedFreshJournal(s volumecoverage.Source,original records.USNJournalState,current records.USNJournalState,start string)error{
 if err:=records.ValidateUSNJournalState(current);err!=nil{return err}
 if current.ScopeID!=s.CaptureScopeID||current.VolumeIdentity!=s.VolumeIdentity||current.JournalID!=original.JournalID{return usncapture.ErrConflict}
 at,err:=strconv.ParseUint(start,10,64)
 if err!=nil||strconv.FormatUint(at,10)!=start{return usncapture.ErrCorrupt}
 first,_:=strconv.ParseUint(current.FirstUSN,10,64)
 low,_:=strconv.ParseUint(current.LowestValidUSN,10,64)
 next,_:=strconv.ParseUint(current.NextUSN,10,64)
 if at>next||first>next||low>next{return usncapture.ErrConflict}
 if at<first||(low!=0&&at<low){return usncapture.ErrGap}
 return nil
}

// PrepareBoundedFreshSeeds is called only AFTER all intended queue
// directories and seed files have been exclusively created and sealed.
// It inventories those native directories, then chooses one original
// journal boundary per physical source. All writers must remain stopped.
func PrepareBoundedFreshSeeds(ctx context.Context,p BoundedFreshSourcePlacement,sids ficustody.IndependentWriterSIDs,routes []BoundedFreshSeedRoute,auditWriter ...string)([]usncapture.BoundedSourceSeed,error){
 if ctx==nil||len(routes)==0||len(routes)!=len(p.SourceGUIDs)||len(auditWriter)>1{return nil,ficustody.ErrAccountingAccess}
 writer:=""
 if len(auditWriter)==1{writer=auditWriter[0]}
 if (p.PrivilegedAuditPath=="")!=(writer==""){return nil,ficustody.ErrAccountingAccess}
 retainedDigest,err:=verifyRetainedSeedInventory(p)
 if err!=nil{return nil,err}
 plan,err:=ficustody.SelectedPoolInstallPlan(p.Placement,sids,p.SharedSpillover)
 if err!=nil{return nil,err}
 before,err:=ficustody.VerifySelectedPoolInstalledPlacement(p.Placement,sids,p.SourceGUIDs,p.SharedSpillover)
 if err!=nil{return nil,err}
 var out []usncapture.BoundedSourceSeed
 var original []records.USNJournalState
 seen:=map[string]bool{}
 for _,r:=range routes{
  if seen[r.Drive]||!strings.EqualFold(p.SourceGUIDs[r.Drive],r.Source.VolumeIdentity.VolumeGUID){return nil,ficustody.ErrAccountingAccess}
  seen[r.Drive]=true
  first,err:=queryFreshInstallJournal(ctx,r.Source)
  if err!=nil{return nil,err}
  if err:=verifyBoundedFreshJournal(r.Source,first,first,first.NextUSN);err!=nil{return nil,err}
  monitored,err:=boundedFreshMonitoredRoots(ctx,r)
  if err!=nil{return nil,err}
  native,err:=ficustody.InspectBoundedNativeSeed(ctx,r.Source.VolumeIdentity,r.CustodyRoots,sids,1024)
  if err!=nil{return nil,err}
  if native.Snapshot.Volume!=r.Source.VolumeIdentity||len(native.Roots)!=len(r.CustodyRoots)||len(native.Snapshot.AdditionalRoots)!=len(native.Roots)-1{return nil,ficustody.ErrAccountingAccess}
  for i,w:=range native.Roots{
   found:=false
   for j,item:=range plan{if item.Root==r.CustodyRoots[i]&&item.Object.Path==item.Root.Path&&before[j]==w.Identity{found=true;break}}
   if !found{return nil,ficustody.ErrAccountingAccess}
  }
  if p.SharedSpillover{
   if err:=verifySpilloverSeedAncestry(r,plan,before,native.Snapshot);err!=nil{return nil,err}
  }
  auditWitness:=""
  if writer!=""{
   native.Snapshot,auditWitness,err=PrepareFreshConfiguredAuditSeed(ctx,p,writer,native)
   if err!=nil{return nil,err}
  }
  last,err:=queryFreshInstallJournal(ctx,r.Source)
  if err!=nil{return nil,err}
  if err:=verifyBoundedFreshJournal(r.Source,first,last,first.NextUSN);err!=nil{return nil,err}
  seed:=usncapture.BoundedSourceSeed{Source:usncapture.Cursor{Version:usncapture.SchemaVersion,ScopeID:r.Source.CaptureScopeID,JournalID:last.JournalID,VolumeIdentity:r.Source.VolumeIdentity,NextUSN:last.NextUSN},WorkingRoot:native.Snapshot.Root,MonitoredRoots:monitored,RetainedInventorySHA256:retainedDigest}
  seed.WorkingRootSHA256,err=BoundedWitnessHash(native.Roots[0].Identity)
  if err!=nil{return nil,err}
  if len(native.Roots)==2{
   pool:=native.Snapshot.AdditionalRoots[0]
   seed.PoolRoot=&pool
   seed.PoolRootSHA256,err=BoundedWitnessHash(native.Roots[1].Identity)
   if err!=nil{return nil,err}
  }
  seed.InstalledBoundarySHA256,err=BoundedVolumeBoundaryHash(r.Drive,r.CustodyRoots,plan,before)
  if err!=nil{return nil,err}
  if auditWitness!=""{
   seed.PrivilegedAuditWitnessSHA256=auditWitness
   seed.PrivilegedAuditWriterSID=writer
   seed.ConfiguredRootInventorySHA256,err=usncapture.ConfiguredRootInventoryDigest(seed.WorkingRoot,seed.PoolRoot,native.Snapshot.ConfiguredRoots)
   if err!=nil{return nil,err}
  }
  seed.InitialState,err=json.Marshal(native.Snapshot)
  if err!=nil{return nil,err}
  seed,err=usncapture.SealBoundedSourceSeed(seed)
  if err!=nil{return nil,err}
  out=append(out,seed)
  original=append(original,first)
 }
 after,err:=ficustody.VerifySelectedPoolInstalledPlacement(p.Placement,sids,p.SourceGUIDs,p.SharedSpillover)
 if err!=nil||!reflect.DeepEqual(before,after){return nil,errors.Join(err,ficustody.ErrAccountingAccess)}
 for i,r:=range routes{
  if err:=VerifyConfiguredAuditSeed(p,out[i],true);err!=nil{return nil,err}
  monitored,err:=boundedFreshMonitoredRoots(ctx,r)
  if err!=nil||!reflect.DeepEqual(monitored,out[i].MonitoredRoots){return nil,errors.Join(err,usncapture.ErrConflict)}
  current,err:=queryFreshInstallJournal(ctx,r.Source)
  if err!=nil{return nil,err}
  if err:=verifyBoundedFreshJournal(r.Source,original[i],current,out[i].Source.NextUSN);err!=nil{return nil,err}
 }
 if afterDigest,err:=verifyRetainedSeedInventory(p);err!=nil||afterDigest!=retainedDigest{return nil,errors.Join(err,usncapture.ErrConflict)}
 return out,nil
}


// VerifyBoundedFreshSeeds is read-only and never selects a replacement
// journal boundary. Repeat all native identity and original interval
// checks after installation and before any custody writer starts.
func VerifyBoundedFreshSeeds(ctx context.Context,p BoundedFreshSourcePlacement,sids ficustody.IndependentWriterSIDs,routes []BoundedFreshSeedRoute)error{
 if ctx==nil||len(routes)==0||len(routes)!=len(p.SourceGUIDs){return ficustody.ErrAccountingAccess}
 retainedDigest,err:=verifyRetainedSeedInventory(p)
 if err!=nil{return err}
 plan,err:=ficustody.SelectedPoolInstallPlan(p.Placement,sids,p.SharedSpillover)
 if err!=nil{return err}
 before,err:=ficustody.VerifySelectedPoolInstalledPlacement(p.Placement,sids,p.SourceGUIDs,p.SharedSpillover)
 if err!=nil{return err}
 seen:=map[string]bool{}
 for _,r:=range routes{
  if err:=ctx.Err();err!=nil{return err}
  if seen[r.Drive]||!strings.EqualFold(p.SourceGUIDs[r.Drive],r.Source.VolumeIdentity.VolumeGUID)||len(r.CustodyRoots)<1||len(r.CustodyRoots)>2{return ficustody.ErrAccountingAccess}
  seen[r.Drive]=true
  seed,err:=usncapture.ReadBoundedSourceSeed(r.QueueDir)
  if err!=nil{return err}
  if err:=VerifyConfiguredAuditSeed(p,seed,true);err!=nil{return err}
  if seed.RetainedInventorySHA256!=retainedDigest||seed.Source.ScopeID!=r.Source.CaptureScopeID||seed.Source.VolumeIdentity!=r.Source.VolumeIdentity||(seed.PoolRoot==nil)!=(len(r.CustodyRoots)==1){return usncapture.ErrConflict}
  if p.SharedSpillover{
   var original ficustody.Snapshot
   if err:=json.Unmarshal(seed.InitialState,&original);err!=nil{return err}
   if err:=verifySpilloverSeedAncestry(r,plan,before,original);err!=nil{return err}
  }
  digest,err:=BoundedVolumeBoundaryHash(r.Drive,r.CustodyRoots,plan,before)
  if err!=nil||digest!=seed.InstalledBoundarySHA256{return errors.Join(err,usncapture.ErrConflict)}
  for i,spec:=range r.CustodyRoots{
   w,err:=ficustody.AdmitBoundedAccountingRoot(spec,sids,r.Source.VolumeIdentity.VolumeGUID)
   if err!=nil{return err}
   digest,err:=BoundedWitnessHash(w.Identity)
   want:=seed.WorkingRootSHA256
   if i==1{want=seed.PoolRootSHA256}
   if err!=nil||digest!=want{return errors.Join(err,usncapture.ErrConflict)}
  }
  monitored,err:=boundedFreshMonitoredRoots(ctx,r)
  if err!=nil||!reflect.DeepEqual(monitored,seed.MonitoredRoots){return errors.Join(err,usncapture.ErrConflict)}
  current,err:=queryFreshInstallJournal(ctx,r.Source)
  if err!=nil{return err}
  original:=current
  original.JournalID=seed.Source.JournalID
  if err:=verifyBoundedFreshJournal(r.Source,original,current,seed.Source.NextUSN);err!=nil{return err}
  if err:=usncapture.VerifyBoundedFreshSeedPayloads(r.QueueDir,r.ObservationDir,seed);err!=nil{return err}
 }
 after,err:=ficustody.VerifySelectedPoolInstalledPlacement(p.Placement,sids,p.SourceGUIDs,p.SharedSpillover)
 if err!=nil||!reflect.DeepEqual(before,after){return errors.Join(err,ficustody.ErrAccountingAccess)}
 return nil
}
