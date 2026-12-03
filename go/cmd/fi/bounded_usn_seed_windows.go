// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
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
 VerifyPlacement func()([]ficustody.IndependentObjectWitness,error)
 Scan func(context.Context,records.VolumeIdentity,[]ficustody.BoundedRootSpec,ficustody.IndependentWriterSIDs,int)(ficustody.BoundedNativeSeed,error)
}

func prepareBoundedNativeUSNSeeds(ctx context.Context,c storagebroker.StartupConfig,groups []serviceUSNVolumeCapture)([]boundedPreparedUSNSeed,error){
 return prepareBoundedUSNSeeds(ctx,c,groups,boundedSeedReaders{
  Query:usn.QueryJournal,
  VerifyPlacement:func()([]ficustody.IndependentObjectWitness,error){return ficustody.VerifyBoundedInstalledPlacement(c.Placement,c.Writers,c.SourceGUIDs)},
  Scan:ficustody.InspectBoundedNativeSeed,
 })
}

func boundedWitnessHash(v any)(string,error){
 raw,err:=json.Marshal(v)
 if err!=nil{return "",err}
 sum:=sha256.Sum256(raw)
 return hex.EncodeToString(sum[:]),nil
}

// Hash the complete installed boundary inventory for this volume only.
// Every witness is indexed by its exact reviewed installation object,
// not by a guessed directory prefix. No peer-volume witness can replace it.
func boundedVolumeBoundaryHash(route boundedUSNSourceRoute,plan []ficustody.BoundedInstallObject,objects []ficustody.IndependentObjectWitness)(string,error){
 if len(plan)!=len(objects){return "",ficustody.ErrAccountingAccess}
 type boundary struct{
  Path string
  Witness ficustody.IndependentObjectWitness
 }
 var local []boundary
 for i,item:=range plan{
  if item.Root.Drive!=route.Lane.Drive{continue}
  known:=false
  for _,root:=range route.CustodyRoots{if root==item.Root{known=true}}
  if !known||objects[i].FileIndex==0||objects[i].FinalPath==""||len(objects[i].ACLSHA256)!=64{return "",ficustody.ErrAccountingAccess}
  local=append(local,boundary{Path:item.Object.Path,Witness:objects[i]})
 }
 if len(local)==0{return "",ficustody.ErrAccountingAccess}
 return boundedWitnessHash(local)
}

func prepareBoundedUSNSeeds(ctx context.Context,c storagebroker.StartupConfig,groups []serviceUSNVolumeCapture,r boundedSeedReaders)([]boundedPreparedUSNSeed,error){
 if ctx==nil||r.Query==nil||r.VerifyPlacement==nil||r.Scan==nil{return nil,ficustody.ErrAccountingAccess}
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
   WorkingRoot:native.Snapshot.Root,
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
  current,err:=r.Query(ctx,g.CaptureScopeID,g.RepresentativeRoot)
  if err!=nil{return nil,err}
  if err:=verifyBootstrapJournalRetainsUSN(g,p.Seed.Source.NextUSN,current);err!=nil{return nil,err}
  if _,err:=os.Lstat(p.Route.QueueDir);!errors.Is(err,os.ErrNotExist){return nil,errors.Join(err,usncapture.ErrConflict)}
 }
 return out,nil
}
