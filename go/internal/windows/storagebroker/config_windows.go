// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "errors"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/privilegedaudit"
)

const storageInventoryNodeLimit=10000000

// Derive source placement from actual native discovery, never from a list
// of configured drive letters alone. Reject mounted-folder-only sources
// until the raw journal reader supports them.
func StartupConfigFromSources(c config.Config,sources []volumecoverage.Source)(StartupConfig,error){
 var zero StartupConfig
 if !c.BoundedStorage.Configured()||!c.ProducerResources.Configured()||c.Storage.Layout!=config.IndependentStorageLayout||c.Collector.USNMode!="volume-source-v1"{
  return zero,errors.New("FI storage authority requires installed bounded four-producer configuration")
 }
 working,pool,err:=c.BoundedStorage.RootSpecs()
 if err!=nil{return zero,err}
 guids:=map[string]string{}
 scopes:=map[string]string{}
 var sourceDrives,governedDrives []string
 for _,source:=range sources{
  root:=source.RepresentativeRoot
  if len(root)!=3||root[1:]!=`:\`||source.VolumeIdentity.VolumeGUID==""{return zero,errors.New("FI storage authority requires native drive-root source inventory")}
  drive:=strings.ToUpper(root[:1])
  if guids[drive]!=""{return zero,errors.New("FI storage authority duplicate source drive")}
  scope,err:=usncapture.VolumeCaptureScopeID(source.VolumeIdentity)
  if err!=nil||scope!=source.CaptureScopeID{return zero,errors.New("FI storage authority source scope differs from native identity")}
  scopes[drive]=scope
  guids[drive]=source.VolumeIdentity.VolumeGUID
  sourceDrives=append(sourceDrives,drive)
 }
 for _,root:=range c.GovernedRoots{
  if len(root)<3||root[1:3]!=`:\`{return zero,errors.New("FI storage authority invalid governed root")}
  governedDrives=append(governedDrives,strings.ToUpper(root[:1]))
 }
 five:=c.ProducerResources.FiveProducerConfigured()
 if c.BoundedStorage.SharedSpillover&&!five{return zero,ficustody.ErrAccountingAccess}
 if five!=c.BoundedStorage.FiveProducerConfigured(){return zero,ficustody.ErrAccountingAccess}
 placement,err:=ficustody.PlanBoundedPlacement(c.Storage.CustodyRoot,working,pool,sourceDrives,governedDrives)
 if five{placement,err=ficustody.PlanFiveProducerBoundedPlacement(c.Storage.CustodyRoot,working,pool,sourceDrives,governedDrives)}
 if err!=nil{return zero,err}
 if c.BoundedStorage.IndependentProducerCapacityConfigured(){
  if err:=config.ValidateIndependentCapacityForPlacement(c,placement);err!=nil{return zero,err}
 }
 w:=c.Storage.IndependentWriters
 if five{err=w.ValidateFiveProducers()}else{err=w.ValidateForProducers(true)}
 if err!=nil{return zero,err}
 if strings.TrimSpace(c.Source.ID)==""||strings.TrimSpace(c.Source.ID)!=c.Source.ID{return zero,errors.New("FI storage authority requires installed source identity")}
 headroom:=map[string]uint64{}
 for _,v:=range c.BoundedStorage.Volumes{
  if v.RolloverSize==0||v.RolloverSize>^uint64(0)/2{return zero,errors.New("FI working transaction headroom overflow")}
  headroom[v.Drive]=2*v.RolloverSize
 }
 if err:=config.ResolvePublicationSettings(&c);err!=nil{return zero,err}
 retainedDigest,err:=config.RetainedInventoryDigest(c.Storage.RetainedInventory)
 if err!=nil{return zero,err}
 auditPath:=""
 if c.Storage.DataRoot!=""{
  auditPath,err=privilegedaudit.DirectoryForDataRoot(c.Storage.DataRoot)
  if err!=nil{return zero,err}
  if len(auditPath)<3||guids[strings.ToUpper(auditPath[:1])]==""{return zero,errors.New("FI configured audit path is outside admitted source inventory")}
 }
 return StartupConfig{SharedSpillover:c.BoundedStorage.SharedSpillover,MaxGenerationBytes:c.Sender.GenerationMaxEncodedBytes,Retirement:c.ProducerResources.Retirement,PrivilegedAuditPath:auditPath,RetainedInventory:c.Storage.RetainedInventory,RetainedInventorySHA256:retainedDigest,ProducerCapacity:c.BoundedStorage.ProducerCapacity,StreamingTargetBatchBytes:c.ProducerResources.Publication.StreamingTargetBatchBytes,TransactionHeadroom:headroom,SourceID:c.Source.ID,Placement:placement,SourceGUIDs:guids,SourceScopes:scopes,GovernedRoots:append([]string(nil),c.GovernedRoots...),MaxInventoryNodes:storageInventoryNodeLimit,Writers:ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender,Security:w.Security,GovernedObservation:w.GovernedObservation}},nil
}

