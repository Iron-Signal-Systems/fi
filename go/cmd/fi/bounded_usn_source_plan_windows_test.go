// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
)

func TestBoundedUSNSourcesRouteByNativeVolumeAndIncludePool(t *testing.T){
 plan:=testHostVolumePlan(t)
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 placement,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 c:=storagebroker.StartupConfig{Placement:placement,SourceGUIDs:map[string]string{}}
 var groups []serviceUSNVolumeCapture
 for _,source:=range plan.Sources{
  c.SourceGUIDs[source.RepresentativeRoot[:1]]=source.VolumeIdentity.VolumeGUID
  groups=append(groups,serviceUSNVolumeCapture{RepresentativeRoot:source.RepresentativeRoot,CaptureScopeID:source.CaptureScopeID,VolumeIdentity:source.VolumeIdentity,JournalID:"1"})
 }
 routes,err:=planBoundedUSNSources(c,groups)
 if err!=nil||len(routes)!=2{t.Fatalf("source routes: %v %v",routes,err)}
 for _,route:=range routes{
  drive:=route.Group.RepresentativeRoot[:1]
  if route.Lane.Drive!=drive||route.QueueDir!=filepath.Join(route.Lane.Producer.Capture,route.Group.CaptureScopeID)||route.CustodyRoots[0].Drive!=drive{t.Fatal("source escaped native volume")}
  if drive=="G"&&(len(route.CustodyRoots)!=2||route.CustodyRoots[1]!=pool){t.Fatal("shared pool missing from native seed inventory")}
  if drive=="C"&&len(route.CustodyRoots)!=1{t.Fatal("foreign pool included")}
 }
 if _,err:=planBoundedUSNSources(c,groups[:1]);err==nil{t.Fatal("partial source inventory admitted")}
 bad:=append([]serviceUSNVolumeCapture(nil),groups...)
 bad[0].RepresentativeRoot=bad[1].RepresentativeRoot
 if _,err:=planBoundedUSNSources(c,bad);err==nil{t.Fatal("drive alias admitted")}
 bad=append([]serviceUSNVolumeCapture(nil),groups...)
 bad[0].CaptureScopeID=bad[1].CaptureScopeID
 if _,err:=planBoundedUSNSources(c,bad);err==nil{t.Fatal("foreign source scope admitted")}
 c.Placement.Lanes=append([]ficustody.BoundedProducerLane(nil),c.Placement.Lanes...)
 for i,l:=range c.Placement.Lanes{if l.Producer.ID==ficustody.USNProducer{c.Placement.Lanes[i].Producer.Capture=`C:\Foreign`;break}}
 if _,err:=planBoundedUSNSources(c,groups);err==nil{t.Fatal("altered capture route admitted")}
}
