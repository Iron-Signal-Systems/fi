// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)
func TestSenderScheduleRoutesEachSourceVolumeWithoutLegacyStage(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 routes,err:=senderScheduleLanes(p)
 if err!=nil||len(routes)!=6{t.Fatalf("routes: %+v %v",routes,err)}
 for i,r:=range routes{
  want:=p.Lanes[i]
  if r.Spool!=want.Producer.Spool||r.ClaimRoot!=want.Producer.FrozenRaw||r.ID!=want.Drive+"-"+string(want.Producer.ID){t.Fatalf("incorrect route: %+v",r)}
  if r.ClaimRoot[:1]!=r.Spool[:1]{t.Fatal("claim crossed volume")}
 }
 p.Lanes=append(p.Lanes,p.Lanes[0])
 if _,err:=senderScheduleLanes(p);err==nil{t.Fatal("duplicate lane admitted")}
}
