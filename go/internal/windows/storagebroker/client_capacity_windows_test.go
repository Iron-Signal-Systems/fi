// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "errors"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

type capacityFixture struct{
 root,handle string
 reserved,actual uint64
 reserves,finishes,poisons int
 err error
 usage ficustody.StorageUsage
}
func(c *capacityFixture)Reserve(root string,n uint64)(string,error){c.root=root;c.reserved=n;c.reserves++;return "reservation",c.err}
func(c *capacityFixture)Finish(id string,n uint64)error{c.handle=id;c.actual=n;c.finishes++;return c.err}
func(c *capacityFixture)Poison(root string)error{c.root=root;c.poisons++;return ficustody.ErrStorageAccountingPoisoned}
func(c *capacityFixture)Close()error{return nil}
func(c *capacityFixture)Usage(root string)(ficustody.StorageUsage,error){c.root=root;return c.usage,c.err}

func TestBoundCapacityRootSettlement(t *testing.T){
 c:=&capacityFixture{}
 w:=ficustody.BoundedRootWitness{VolumeGUID:`\\?\volume{11111111-1111-1111-1111-111111111111}\`,Identity:ficustody.IndependentObjectWitness{FileIndex:1,FinalPath:`\\?\Volume{11111111-1111-1111-1111-111111111111}\FI-Work`}}
 r,err:=bindCapacityRoot(c,w);if err!=nil{t.Fatal(err)}
 finish,err:=r.Reserve(100);if err!=nil{t.Fatal(err)}
 if err:=finish(60);err!=nil{t.Fatal(err)}
 if c.reserves!=1||c.finishes!=1||c.actual!=60||c.handle!="reservation"||c.root!=`\\?\volume{11111111-1111-1111-1111-111111111111}\fi-work`{t.Fatalf("wrong binding: %+v",c)}
 if err:=finish(60);!errors.Is(err,ficustody.ErrAccountingAccess)||c.finishes!=1{t.Fatal("duplicate settlement")}
 finish,err=r.Reserve(20);if err!=nil{t.Fatal(err)}
 if err:=finish(21);!errors.Is(err,ficustody.ErrStorageAccountingPoisoned)||c.poisons!=1||c.finishes!=1{t.Fatal("overrun not poisoned")}
 c.err=ficustody.ErrWorkingCapacity
 if f,err:=r.Reserve(1);f!=nil||!errors.Is(err,ficustody.ErrWorkingCapacity){t.Fatal("normal backpressure lost")}
 w.Identity.FinalPath="G:\\other"
 if _,err:=bindCapacityRoot(c,w);err==nil{t.Fatal("foreign native root admitted")}
}

func TestCapacitySessionRejectsAuthorityDriftBeforeReservation(t *testing.T){
 c:=&capacityFixture{usage:ficustody.StorageUsage{LimitBytes:1000,MinFreeBytes:10}}
 s:=&CapacitySession{client:c}
 w:=ficustody.BoundedRootWitness{Spec:ficustody.BoundedRootSpec{MaxBytes:1000,MinFreeBytes:10},VolumeGUID:`\\?\volume{11111111-1111-1111-1111-111111111111}\`,Identity:ficustody.IndependentObjectWitness{FileIndex:1,FinalPath:`\\?\volume{11111111-1111-1111-1111-111111111111}\work`}}
 if _,err:=s.bindAdmittedRoot(w);err!=nil{t.Fatal(err)}
 c.usage.LimitBytes++
 if _,err:=s.bindAdmittedRoot(w);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatalf("mismatched limit: %v",err)}
 c.usage.LimitBytes--
 c.usage.Poisoned=true
 if _,err:=s.bindAdmittedRoot(w);!errors.Is(err,ficustody.ErrStorageAccountingPoisoned){t.Fatalf("poison: %v",err)}
 c.usage.Poisoned=false
 c.err=ficustody.ErrAccountingAccess
 if _,err:=s.bindAdmittedRoot(w);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatalf("unauthorized: %v",err)}
 if c.reserves!=0{t.Fatal("admission allocated bytes")}
}
