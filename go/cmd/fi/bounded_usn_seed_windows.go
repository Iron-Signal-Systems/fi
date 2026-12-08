// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "encoding/json"
 "errors"
 "os"
 "reflect"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usnbroker"
)

// The caller must hold the fresh installation transaction, with all
// custody writers and the storage authority stopped. This is a read-only
// preflight, not a runtime reseed or permission to start a collector.
type boundedPreparedUSNSeed struct{
 Route boundedUSNSourceRoute
 Seed usncapture.BoundedSourceSeed
}

type boundedSeedReaders struct{
 Query captureQuery
 Roots func(context.Context,serviceUSNVolumeCapture)([]usncapture.BoundedMonitoredRoot,error)
 VerifyPlacement func()([]ficustody.IndependentObjectWitness,error)
 Scan func(context.Context,records.VolumeIdentity,[]ficustody.BoundedRootSpec,ficustody.IndependentWriterSIDs,int)(ficustody.BoundedNativeSeed,error)
}

func prepareBoundedNativeUSNSeeds(ctx context.Context,c storagebroker.StartupConfig,groups []serviceUSNVolumeCapture)([]boundedPreparedUSNSeed,error){
 return prepareBoundedUSNSeeds(ctx,c,groups,boundedSeedReaders{
  Query:usn.QueryJournal,
  Roots:inspectBoundedMonitoredRoots,
  VerifyPlacement:func()([]ficustody.IndependentObjectWitness,error){return ficustody.VerifyBoundedInstalledPlacement(c.Placement,c.Writers,c.SourceGUIDs)},
  Scan:ficustody.InspectBoundedNativeSeed,
 })
}

func boundedWitnessHash(v any)(string,error){return usn.BoundedWitnessHash(v)}
func boundedVolumeBoundaryHash(route boundedUSNSourceRoute,plan []ficustody.BoundedInstallObject,objects []ficustody.IndependentObjectWitness)(string,error){
 return usn.BoundedVolumeBoundaryHash(route.Lane.Drive,route.CustodyRoots,plan,objects)
}

func prepareBoundedUSNSeeds(ctx context.Context,c storagebroker.StartupConfig,groups []serviceUSNVolumeCapture,r boundedSeedReaders)([]boundedPreparedUSNSeed,error){
 if ctx==nil||r.Query==nil||r.Roots==nil||r.VerifyPlacement==nil||r.Scan==nil{return nil,ficustody.ErrAccountingAccess}
 // The old standalone bootstrap cannot seal the approved helper ACL.
 // Only the fresh installer transaction may create this expanded seed.
 if c.SharedSpillover{return nil,errors.New("FI shared spillover requires fresh installer native seed transaction")}
 if c.PrivilegedAuditPath!=""{return nil,errors.New("FI configured audit requires fresh installer native seed transaction")}
 retainedDigest,err:=usn.VerifyRetainedSeedInventory(c.RetainedInventory,c.SourceGUIDs)
 if err!=nil||retainedDigest!=c.RetainedInventorySHA256{return nil,errors.Join(err,usncapture.ErrConflict)}
 routes,err:=planBoundedUSNSources(c,groups)
 if err!=nil{return nil,err}
 plan,err:=ficustody.BoundedInstallPlan(c.Placement,c.Writers)
 if err!=nil{return nil,err}
 // Reject any existing source queue across the ENTIRE inventory before
 // preparing one seed. Partial installs must be reviewed, never adopted.
 for _,route:=range routes{
  if _,err:=os.Lstat(route.QueueDir);!errors.Is(err,os.ErrNotExist){return nil,errors.Join(err,usncapture.ErrConflict)}
 }
 before,err:=r.VerifyPlacement()
 if err!=nil{return nil,err}
 if len(before)!=len(plan){return nil,ficustody.ErrAccountingAccess}
 out:=make([]boundedPreparedUSNSeed,0,len(routes))
 for _,route:=range routes{
  if err:=ctx.Err();err!=nil{return nil,err}
  g:=route.Group
  first,err:=r.Query(ctx,g.CaptureScopeID,g.RepresentativeRoot)
  if err!=nil{return nil,err}
  if err:=validateV2NativeSourceJournal(g,first);err!=nil{return nil,err}
  monitored,err:=r.Roots(ctx,g)
  if err!=nil{return nil,err}
  native,err:=r.Scan(ctx,g.VolumeIdentity,route.CustodyRoots,c.Writers,1024)
  if err!=nil{return nil,err}
  if native.Snapshot.Volume!=g.VolumeIdentity||len(native.Roots)!=len(route.CustodyRoots)||len(native.Snapshot.AdditionalRoots)!=len(native.Roots)-1{return nil,ficustody.ErrAccountingAccess}
  for i,w:=range native.Roots{
   if w.Spec!=route.CustodyRoots[i]||w.VolumeGUID!=g.VolumeIdentity.VolumeGUID{return nil,ficustody.ErrAccountingAccess}
   found:=false
   for j,item:=range plan{
    if item.Root==w.Spec&&item.Object.Path==w.Spec.Path&&before[j]==w.Identity{found=true;break}
   }
   if !found{return nil,ficustody.ErrAccountingAccess}
  }
  last,err:=r.Query(ctx,g.CaptureScopeID,g.RepresentativeRoot)
  if err!=nil{return nil,err}
  if err:=verifyBootstrapJournalRetainsUSN(g,first.NextUSN,last);err!=nil{return nil,err}
  // The original monitoring boundary is deliberately chosen AFTER
  // native inspection, never silently backdated or changed on restart.
  seed:=usncapture.BoundedSourceSeed{
   Source:usncapture.Cursor{Version:usncapture.SchemaVersion,ScopeID:g.CaptureScopeID,JournalID:g.JournalID,VolumeIdentity:g.VolumeIdentity,NextUSN:last.NextUSN},
   WorkingRoot:native.Snapshot.Root,MonitoredRoots:monitored,RetainedInventorySHA256:c.RetainedInventorySHA256,
  }
  seed.WorkingRootSHA256,err=boundedWitnessHash(native.Roots[0].Identity)
  if err!=nil{return nil,err}
  if len(native.Roots)==2{
   pool:=native.Snapshot.AdditionalRoots[0]
   seed.PoolRoot=&pool
   seed.PoolRootSHA256,err=boundedWitnessHash(native.Roots[1].Identity)
   if err!=nil{return nil,err}
  }
  seed.InstalledBoundarySHA256,err=boundedVolumeBoundaryHash(route,plan,before)
  if err!=nil{return nil,err}
  seed.InitialState,err=json.Marshal(native.Snapshot)
  if err!=nil{return nil,err}
  seed,err=usncapture.SealBoundedSourceSeed(seed)
  if err!=nil{return nil,err}
  out=append(out,boundedPreparedUSNSeed{Route:route,Seed:seed})
 }
 after,err:=r.VerifyPlacement()
 if err!=nil||!reflect.DeepEqual(before,after){return nil,errors.Join(err,ficustody.ErrAccountingAccess)}
 // Ensure every earlier original source boundary still exists after
 // all peer scans. Nothing has been written, even if the last fails.
 for _,p:=range out{
  g:=p.Route.Group
  monitored,err:=r.Roots(ctx,g)
  if err!=nil||!reflect.DeepEqual(monitored,p.Seed.MonitoredRoots){return nil,errors.Join(err,usncapture.ErrConflict)}
  current,err:=r.Query(ctx,g.CaptureScopeID,g.RepresentativeRoot)
  if err!=nil{return nil,err}
  if err:=verifyBootstrapJournalRetainsUSN(g,p.Seed.Source.NextUSN,current);err!=nil{return nil,err}
  if _,err:=os.Lstat(p.Route.QueueDir);!errors.Is(err,os.ErrNotExist){return nil,errors.Join(err,usncapture.ErrConflict)}
 }
 if afterDigest,err:=usn.VerifyRetainedSeedInventory(c.RetainedInventory,c.SourceGUIDs);err!=nil||afterDigest!=retainedDigest{return nil,errors.Join(err,usncapture.ErrConflict)}
 return out,nil
}


// The physical source is first; governed roots retain their exact
// configured order and independent scope. Native structural identity
// is checked again after peer scans and at service admission.
func inspectBoundedMonitoredRoots(ctx context.Context,g serviceUSNVolumeCapture)([]usncapture.BoundedMonitoredRoot,error){
 paths:=append([]string{g.RepresentativeRoot},g.GovernedRoots...)
 out:=make([]usncapture.BoundedMonitoredRoot,0,len(paths))
 for i,path:=range paths{
  if err:=ctx.Err();err!=nil{return nil,err}
  scope:=g.CaptureScopeID
  if i!=0{scope=configuredScopeID(path)}
  observed,err:=ntfs.CollectPathStructural(ctx,scope,path,path)
  if err!=nil{return nil,err}
  root:=observed.GovernedRoot
  if root.VolumeIdentity!=g.VolumeIdentity{return nil,usncapture.ErrConflict}
  if err:=records.ValidateNTFSObjectIdentity(root.ObjectIdentity);err!=nil{return nil,err}
  out=append(out,usncapture.BoundedMonitoredRoot{Path:path,ScopeID:scope,Identity:root.ObjectIdentity})
 }
 return out,nil
}

// A runtime verifies the sealed per-volume root inventory against exact
// live native objects. No directory ancestry scan occurs on restart.
func verifyBoundedNativeSeedLive(ctx context.Context,route boundedUSNSourceRoute,seed usncapture.BoundedSourceSeed,c storagebroker.StartupConfig,plan []ficustody.BoundedInstallObject,objects []ficustody.IndependentObjectWitness)error{
 if err:=usncapture.ValidateBoundedSourceSeed(seed);err!=nil{return err}
 g:=route.Group
 if seed.RetainedInventorySHA256!=c.RetainedInventorySHA256||seed.Source.ScopeID!=g.CaptureScopeID||seed.Source.JournalID!=g.JournalID||seed.Source.VolumeIdentity!=g.VolumeIdentity||
  len(route.CustodyRoots)<1||len(route.CustodyRoots)>2||(seed.PoolRoot==nil)!=(len(route.CustodyRoots)==1){return usncapture.ErrConflict}
 hash,err:=boundedVolumeBoundaryHash(route,plan,objects)
 if err!=nil||hash!=seed.InstalledBoundarySHA256{return errors.Join(err,usncapture.ErrConflict)}
 for i,spec:=range route.CustodyRoots{
  witness,err:=ficustody.AdmitBoundedAccountingRoot(spec,c.Writers,g.VolumeIdentity.VolumeGUID)
  if err!=nil{return err}
  hash,err:=boundedWitnessHash(witness.Identity)
  if err!=nil{return err}
  want:=seed.WorkingRootSHA256
  if i==1{want=seed.PoolRootSHA256}
  if hash!=want||!strings.EqualFold(witness.VolumeGUID,g.VolumeIdentity.VolumeGUID){return usncapture.ErrConflict}
 }
 roots,err:=inspectBoundedMonitoredRoots(ctx,g)
 if err!=nil||!reflect.DeepEqual(roots,seed.MonitoredRoots){return errors.Join(err,usncapture.ErrConflict)}
 return nil
}

// Query the existing authenticated helper only on its configured source
// volume. A digest returned by a live readback, not a copied seed field,
// must match the installed witness before recovering the original queue.
func verifyBoundedAuditLive(ctx context.Context,seed usncapture.BoundedSourceSeed,c storagebroker.StartupConfig)(string,error){
 return verifyBoundedAuditWithReader(ctx,seed,c,usnbroker.QueryConfiguredAuditWitness)
}
func verifyBoundedAuditWithReader(ctx context.Context,seed usncapture.BoundedSourceSeed,c storagebroker.StartupConfig,read func(context.Context)(string,error))(string,error){
 if ctx==nil||read==nil{return "",ficustody.ErrAccountingAccess}
 local:=false
 if c.PrivilegedAuditPath!=""{
  if len(c.PrivilegedAuditPath)<3{return "",ficustody.ErrAccountingAccess}
  guid:=c.SourceGUIDs[strings.ToUpper(c.PrivilegedAuditPath[:1])]
  if guid==""{return "",ficustody.ErrAccountingAccess}
  local=strings.EqualFold(guid,seed.Source.VolumeIdentity.VolumeGUID)
 }
 if !local{
  if seed.ConfiguredRootInventorySHA256!=""||seed.PrivilegedAuditWitnessSHA256!=""{return "",usncapture.ErrConflict}
  return "",nil
 }
 if seed.ConfiguredRootInventorySHA256==""||seed.PrivilegedAuditWitnessSHA256==""||seed.PrivilegedAuditWriterSID==""{return "",usncapture.ErrConflict}
 actual,err:=read(ctx)
 if err!=nil||actual!=seed.PrivilegedAuditWitnessSHA256{return "",errors.Join(err,usncapture.ErrConflict)}
 return actual,nil
}
