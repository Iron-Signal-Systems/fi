// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "errors"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

type routeCapacityFixture struct{
 usage map[string]ficustody.StorageUsage
 denies map[string]error
 requests []string
 settled []string
 poisoned []string
}
func(f *routeCapacityFixture)Usage(root string)(ficustody.StorageUsage,error){u,ok:=f.usage[root];if !ok{return u,ficustody.ErrAccountingAccess};return u,nil}
func(f *routeCapacityFixture)Reserve(root string,n uint64)(string,error){f.requests=append(f.requests,root);if err:=f.denies[root];err!=nil{return "",err};return root,nil}
func(f *routeCapacityFixture)Finish(id string,n uint64)error{f.settled=append(f.settled,id);return nil}
func(f *routeCapacityFixture)Poison(root string)error{f.poisoned=append(f.poisoned,root);return ficustody.ErrStorageAccountingPoisoned}
func(f *routeCapacityFixture)Close()error{return nil}

func TestProducerCustodyRouteBindingAndPreference(t *testing.T){
 c,roots,_,_,_:=spilloverGrantFixture(t)
 c.SharedSpillover=true
 lane,err:=c.Placement.Lane("C",ficustody.ServerProducer);if err!=nil{t.Fatal(err)}
 w:=ficustody.BoundedRuntimeLaneWitness{Lane:lane,Root:roots[0]}
 pool:=roots[len(roots)-1]
 parts,err:=ficustody.PlanSpilloverPartitions(c.Placement);if err!=nil{t.Fatal(err)}
 var path string
 for _,part:=range parts{if part.Lane==lane{path=part.Path}}
 if path==""{t.Fatal("missing partition")}
 own,err:=ficustody.ProducerAccountingRootID(w.Root.Identity.FinalPath,lane.Producer.ID);if err!=nil{t.Fatal(err)}
 spill:=strings.ToLower(pool.Identity.FinalPath+"\\"+ficustody.SpilloverDirectoryName+"\\"+filepath.Base(path))
 witness:=ficustody.IndependentObjectWitness{FinalPath:spill,FileIndex:100,VolumeSerial:pool.Identity.VolumeSerial,ACLSHA256:strings.Repeat("a",64)}
 policy,err:=c.laneCapacity(lane);if err!=nil{t.Fatal(err)}
 fake:=&routeCapacityFixture{usage:map[string]ficustody.StorageUsage{
  own:{LimitBytes:policy.LimitBytes,MinFreeBytes:w.Root.Spec.MinFreeBytes,TransactionHeadroomBytes:policy.TransactionHeadroomBytes,ProcessingHeadroomBytes:policy.ProcessingHeadroomBytes},
  spill:{LimitBytes:pool.Spec.MaxBytes,MinFreeBytes:pool.Spec.MinFreeBytes},
 },denies:map[string]error{}}
 s:=&CapacitySession{client:fake}
 r,err:=s.bindProducerCustodyRoutes(c,w,pool,witness);if err!=nil{t.Fatal(err)}
 if len(fake.requests)!=0{t.Fatal("binding allocated capacity")}
 x,err:=r.Reserve(100)
 if err!=nil||x.Path!=lane.Producer.Root||x.Destination!=ficustody.WorkingDestination{t.Fatal(x.Path,err)}
 if err:=x.Finish(75);err!=nil{t.Fatal(err)}
 fake.denies[own]=ficustody.ErrWorkingCapacity
 x,err=r.Reserve(100)
 if err!=nil||x.Path!=path||x.Destination!=ficustody.SpilloverDestination{t.Fatal(x.Path,err)}
 if err:=x.Finish(75);err!=nil{t.Fatal(err)}
 delete(fake.denies,own)
 x,err=r.Reserve(100)
 if err!=nil||x.Destination!=ficustody.WorkingDestination{t.Fatal("did not return to working",err)}
 if err:=x.Finish(0);err!=nil{t.Fatal(err)}
 if len(fake.settled)!=3||fake.settled[0]!=own||fake.settled[1]!=spill||fake.settled[2]!=own{t.Fatal(fake.settled)}
 fake.denies[spill]=ficustody.ErrWorkingCapacity
 before:=len(fake.requests)
 if _,err:=r.ReserveAt(ficustody.SpilloverDestination,10);!errors.Is(err,ficustody.ErrWorkingCapacity)||len(fake.requests)!=before+1||fake.requests[before]!=spill{t.Fatal("continuation switched destination",err)}
 fake.denies[own]=ficustody.ErrStorageAccountingPoisoned
 before=len(fake.requests)
 if _,err:=r.Reserve(10);!errors.Is(err,ficustody.ErrStorageAccountingPoisoned)||len(fake.requests)!=before+1{t.Fatal("uncertain working failure spilled",err)}
 bad:=witness;bad.FinalPath+="\\peer"
 if _,err:=s.bindProducerCustodyRoutes(c,w,pool,bad);err==nil{t.Fatal("foreign partition accepted")}
 bad=witness;bad.VolumeSerial++
 if _,err:=s.bindProducerCustodyRoutes(c,w,pool,bad);err==nil{t.Fatal("foreign volume accepted")}
 u:=fake.usage[spill];u.LimitBytes++;fake.usage[spill]=u
 if _,err:=s.bindProducerCustodyRoutes(c,w,pool,witness);err==nil{t.Fatal("wrong pool limit accepted")}
}
