// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)
func TestPoolReclamationScopeUsesInstalledLaneAndNativeRoot(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 c:=StartupConfig{Placement:p,SourceGUIDs:map[string]string{"C":"native-c","G":"native-g"},MaxInventoryNodes:100}
 roots:=[]ficustody.BoundedRootWitness{
  {Spec:working[0],VolumeGUID:"native-c",Identity:ficustody.IndependentObjectWitness{FileIndex:1}},
  {Spec:working[1],VolumeGUID:"native-g",Identity:ficustody.IndependentObjectWitness{FileIndex:2}},
  {Spec:pool,VolumeGUID:"native-g",Identity:ficustody.IndependentObjectWitness{FileIndex:3}},
 }
 s,err:=newPoolReclaimScope(c,roots,"source","G-governed-collector")
 if err!=nil||s.working.Spec!=working[1]||s.pool.Spec!=pool||s.route.ClaimRoot!=s.lane.Producer.FrozenRaw{t.Fatalf("scope %+v %v",s,err)}
 if _,err:=newPoolReclaimScope(c,roots,"source","C-governed-collector");err==nil{t.Fatal("uninstalled lane admitted")}
 if _,err:=newPoolReclaimScope(c,roots,"source","../pool");err==nil{t.Fatal("path input admitted")}
 roots[1].VolumeGUID="wrong"
 if _,err:=newPoolReclaimScope(c,roots,"source","G-governed-collector");err==nil{t.Fatal("wrong native volume admitted")}
}
