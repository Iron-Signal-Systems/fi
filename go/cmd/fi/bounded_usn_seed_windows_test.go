// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestBoundedVolumeBoundaryHashUsesExactVolumeInventory(t *testing.T){
 a:=ficustody.BoundedRootSpec{Drive:"C",Path:`C:\FI-Work`,Role:ficustody.BoundedWorkingRoot}
 b:=ficustody.BoundedRootSpec{Drive:"G",Path:`G:\FI-Work`,Role:ficustody.BoundedWorkingRoot}
 pool:=ficustody.BoundedRootSpec{Drive:"G",Path:`G:\FI-Pool`,Role:ficustody.BoundedSenderPool}
 route:=boundedUSNSourceRoute{Lane:ficustody.BoundedProducerLane{Drive:"G"},CustodyRoots:[]ficustody.BoundedRootSpec{b,pool}}
 plan:=[]ficustody.BoundedInstallObject{
  {Root:a,Object:ficustody.IndependentInstallObject{Path:a.Path}},
  {Root:b,Object:ficustody.IndependentInstallObject{Path:b.Path}},
  {Root:pool,Object:ficustody.IndependentInstallObject{Path:pool.Path}},
 }
 objects:=[]ficustody.IndependentObjectWitness{
  {FileIndex:1,FinalPath:"C",ACLSHA256:strings.Repeat("a",64)},
  {FileIndex:2,FinalPath:"G",ACLSHA256:strings.Repeat("b",64)},
  {FileIndex:3,FinalPath:"Pool",ACLSHA256:strings.Repeat("c",64)},
 }
 first,err:=boundedVolumeBoundaryHash(route,plan,objects)
 if err!=nil||len(first)!=64{t.Fatalf("hash %q %v",first,err)}
 objects[0].FileIndex++
 again,err:=boundedVolumeBoundaryHash(route,plan,objects)
 if err!=nil||again!=first{t.Fatal("foreign volume altered local witness")}
 objects[2].FileIndex++
 again,err=boundedVolumeBoundaryHash(route,plan,objects)
 if err!=nil||again==first{t.Fatal("pool replacement not bound")}
 route.CustodyRoots=route.CustodyRoots[:1]
 if _,err:=boundedVolumeBoundaryHash(route,plan,objects);err==nil{t.Fatal("unattested pool omitted")}
 if _,err:=boundedVolumeBoundaryHash(route,plan,objects[:2]);err==nil{t.Fatal("truncated installed inventory admitted")}
}
