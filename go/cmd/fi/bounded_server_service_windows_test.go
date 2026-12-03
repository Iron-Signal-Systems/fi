// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
)

func TestBoundedServerRoutesUseNativeVolumesAndSingleAnchor(t *testing.T){
 local:=func(guid string)context.Context{return context.WithValue(context.Background(),boundedBaselineLaneKey{},boundedBaselineLane{producer:ficustody.ServerProducer,volumeGUID:guid})}
 c,g:=local("native-c"),local("native-g")
 r:=&boundedBaselineRuntime{producer:ficustody.ServerProducer,contexts:map[string]context.Context{"C":c,"G":g},
  startup:storagebroker.StartupConfig{SourceGUIDs:map[string]string{"C":"native-c","G":"native-g"},Placement:ficustody.BoundedPlacement{Anchor:`C:\FI`}},
  discovery:volumecoverage.Plan{Sources:[]volumecoverage.Source{
   {RepresentativeRoot:`G:\`,CaptureScopeID:"scope-g",VolumeIdentity:records.VolumeIdentity{VolumeGUID:"native-g"}},
   {RepresentativeRoot:`C:\`,CaptureScopeID:"scope-c",VolumeIdentity:records.VolumeIdentity{VolumeGUID:"native-c"}},
  }},
 }
 routes,anchor,err:=r.serverRoutes()
 if err!=nil||len(routes)!=2||routes[0].ctx!=g||routes[1].ctx!=c||anchor!=c{t.Fatalf("wrong routes: %v",err)}
 r.discovery.Sources[0].VolumeIdentity.VolumeGUID="native-c"
 if _,_,err:=r.serverRoutes();err==nil{t.Fatal("foreign volume admitted")}
}
