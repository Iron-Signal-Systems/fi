// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usn

import(
 "context"
 "errors"
 "fmt"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
)

type BoundedFreshSourcePlacement struct{
 Placement ficustody.BoundedPlacement
 SourceGUIDs map[string]string
 Sources []volumecoverage.Source
 RetainedInventory string
}

// VerifyBoundedFreshSourcePlacement is read-only: it proves actual local
// source volumes and every proposed working/pool/governed path before
// any directory creation. It does not authorize exclusion or service start.
func VerifyBoundedFreshSourcePlacement(value config.Config)(BoundedFreshSourcePlacement,error){
 inventory,err:=volumeinventory.Discover(context.Background())
 if err!=nil{return BoundedFreshSourcePlacement{},err}
 plan,err:=volumecoverage.Build(inventory)
 if err!=nil{return BoundedFreshSourcePlacement{},err}
 return verifyBoundedFreshSourcePlacement(value,plan.Sources,sourceStorageVolumeGUID)
}
func verifyBoundedFreshSourcePlacement(value config.Config,sources []volumecoverage.Source,resolve sourceVolumeResolver)(BoundedFreshSourcePlacement,error){
 var zero BoundedFreshSourcePlacement
 if resolve==nil||!value.BoundedStorage.Configured()||!value.ProducerResources.Configured()||value.Storage.Layout!=config.IndependentStorageLayout||value.Collector.USNMode!="volume-source-v1"{return zero,errors.New("FI bounded preflight requires complete independent configuration")}
 working,pool,err:=value.BoundedStorage.RootSpecs()
 if err!=nil{return zero,err}
 if len(working)!=len(sources){return zero,errors.New("FI bounded working inventory must match native source inventory exactly")}
 guids:=map[string]string{}
 seenGUID:=map[string]bool{}
 var drives,governed []string
 for _,source:=range sources{
  root:=source.RepresentativeRoot
  if len(root)!=3||root[1:]!=`:\`{return zero,errors.New("FI bounded source requires a drive-root mount")}
  drive:=strings.ToUpper(root[:1])
  guid:=strings.ToLower(source.VolumeIdentity.VolumeGUID)
  if !strings.HasPrefix(guid,`\\?\volume{`)||!strings.HasSuffix(guid,`}\`)||guids[drive]!=""||seenGUID[guid]{return zero,errors.New("FI bounded source identity missing or duplicated")}
  guids[drive]=guid
  seenGUID[guid]=true
  drives=append(drives,drive)
 }
 check:=func(path,drive string)error{
  want:=guids[drive]
  if want==""{return fmt.Errorf("FI bounded path %s has no admitted source volume",path)}
  actual,err:=resolve(path)
  if err!=nil{return err}
  if !strings.EqualFold(actual,want){return fmt.Errorf("FI bounded path %s resolves outside its native source volume",path)}
  return nil
 }
 for _,root:=range working{if err:=check(root.Path,root.Drive);err!=nil{return zero,err}}
 if err:=check(pool.Path,pool.Drive);err!=nil{return zero,err}
 for _,root:=range value.GovernedRoots{
  if len(root)<3||root[1:3]!=`:\`{return zero,errors.New("FI governed root requires native drive-root placement")}
  drive:=strings.ToUpper(root[:1])
  if err:=check(root,drive);err!=nil{return zero,err}
  governed=append(governed,drive)
 }
 placement,err:=ficustody.PlanBoundedPlacement(value.Storage.CustodyRoot,working,pool,drives,governed)
 if err!=nil{return zero,err}
 if value.BoundedStorage.IndependentProducerCapacityConfigured(){
  if err:=config.ValidateIndependentCapacityForPlacement(value,placement);err!=nil{return zero,err}
 }
 return BoundedFreshSourcePlacement{Placement:placement,SourceGUIDs:guids,Sources:append([]volumecoverage.Source(nil),sources...),RetainedInventory:value.Storage.RetainedInventory},nil
}

// Verify every retained identity against the current admitted source
// volume and exact non-reparse native ancestry. This is installation-only
// readback: it cannot establish historical USN membership by itself.
func verifyRetainedSeedInventory(p BoundedFreshSourcePlacement)(string,error){
 return VerifyRetainedSeedInventory(p.RetainedInventory,p.SourceGUIDs)
}

func VerifyRetainedSeedInventory(raw string,guids map[string]string)(string,error){
 items,err:=config.DecodeRetainedInventory(raw)
 if err!=nil{return "",err}
 for _,item:=range items{
  drive:=strings.ToUpper(item.Path[:1])
  if err:=ficustody.VerifyRetainedDirectoryIdentity(item.Path,item.VolumeSerial,item.FileIndex,guids[drive]);err!=nil{return "",err}
 }
 return config.RetainedInventoryDigest(raw)
}
