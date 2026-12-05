// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usn

import(
 "strings"
 "testing"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
)

func TestBoundedFreshSourcePlacementRejectsAliasesAndMissingInventory(t *testing.T){
 const c=`\\?\volume{11111111-1111-1111-1111-111111111111}\`
 const g=`\\?\volume{22222222-2222-2222-2222-222222222222}\`
 d:=adaptivework.DefaultSettings()
 v:=config.Config{
  Storage:config.StorageSettings{Layout:config.IndependentStorageLayout,CustodyRoot:`C:\FI-Work`},
  Collector:config.CollectorSettings{USNMode:"volume-source-v1"},
  ProducerResources:config.ProducerResourceSettings{Collector:d,Governed:d,USN:d,Security:d},
  GovernedRoots:[]string{`G:\FI-Test`},
  BoundedStorage:config.BoundedStorageSettings{WorkingMultiplier:3,PoolPath:`G:\FI-Pool`,PoolMode:"size",PoolMaxSize:50<<30,DeliveryWorkers:4,Volumes:[]config.WorkingVolumeSettings{
   {Drive:"C",Root:`C:\FI-Work`,RolloverSize:500<<20,MinFree:8<<30},
   {Drive:"G",Root:`G:\FI-Work`,RolloverSize:500<<20,MinFree:8<<30},
  }},
 }
 sources:=[]volumecoverage.Source{
  {RepresentativeRoot:`C:\`,VolumeIdentity:records.VolumeIdentity{VolumeGUID:c}},
  {RepresentativeRoot:`G:\`,VolumeIdentity:records.VolumeIdentity{VolumeGUID:g}},
 }
 alias:=""
 resolve:=func(path string)(string,error){
  if path==alias||strings.HasPrefix(path,`C:\`){return c,nil}
  return g,nil
 }
 got,err:=verifyBoundedFreshSourcePlacement(v,sources,resolve)
 if err!=nil||len(got.SourceGUIDs)!=2||got.Placement.SenderPool.Path!=v.BoundedStorage.PoolPath{t.Fatal("valid placement failed",err)}
 for _,path:=range []string{`G:\FI-Work`,`G:\FI-Pool`,`G:\FI-Test`}{
  alias=path
  if _,err:=verifyBoundedFreshSourcePlacement(v,sources,resolve);err==nil{t.Fatalf("native alias accepted: %s",path)}
 }
 alias=""
 t.Setenv("ProgramData",`C:\ProgramData`)
 v.Storage.DataRoot=`C:\ProgramData\FI`
 got,err=verifyBoundedFreshSourcePlacement(v,sources,resolve)
 if err!=nil||got.PrivilegedAuditPath!=filepath.Join(v.Storage.DataRoot,"privileged-access"){t.Fatal("configured helper audit path not admitted",err)}
 v.Storage.DataRoot=`C:\Other\FI`
 if _,err:=verifyBoundedFreshSourcePlacement(v,sources,resolve);err==nil{t.Fatal("different helper audit path admitted")}
 v.Storage.DataRoot=""
 if _,err:=verifyBoundedFreshSourcePlacement(v,sources[:1],resolve);err==nil{t.Fatal("missing native source accepted")}
 sources[1].VolumeIdentity.VolumeGUID=c
 if _,err:=verifyBoundedFreshSourcePlacement(v,sources,resolve);err==nil{t.Fatal("duplicate physical source accepted")}
}
