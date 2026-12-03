// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "errors"
 "strings"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// RootSpecs binds configuration to the native installation inventory.
// A pool on another drive must have an explicit physical free-space policy.
// Reuse the working volume reserve when the two share a configured drive.
func (b BoundedStorageSettings) RootSpecs()([]ficustody.BoundedRootSpec,ficustody.BoundedRootSpec,error){
 var zero ficustody.BoundedRootSpec
 if !b.Configured()||len(b.PoolPath)<3||b.PoolMaxSize==0{return nil,zero,errors.New("FI bounded storage root settings missing")}
 var working []ficustody.BoundedRootSpec
 drive:=strings.ToUpper(b.PoolPath[:1])
 var minFree uint64
 for _,v:=range b.Volumes{
  limit,err:=WorkingStorageLimit(v.RolloverSize,b.WorkingMultiplier)
  if err!=nil{return nil,zero,err}
  working=append(working,ficustody.BoundedRootSpec{Role:ficustody.BoundedWorkingRoot,Drive:v.Drive,Path:v.Root,MaxBytes:limit,MinFreeBytes:v.MinFree})
  if v.Drive==drive{minFree=v.MinFree}
 }
 if minFree==0{return nil,zero,errors.New("FI sender pool drive requires explicit physical volume reserve")}
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:drive,Path:b.PoolPath,MaxBytes:b.PoolMaxSize,MinFreeBytes:minFree}
 inventory,err:=ficustody.BoundedRootInventory(working,pool)
 if err!=nil{return nil,zero,err}
 return inventory[:len(inventory)-1],inventory[len(inventory)-1],nil
}
