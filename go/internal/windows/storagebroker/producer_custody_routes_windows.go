// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "path/filepath"
 "strings"
 "sync"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// ProducerCustodyRoutes binds each reservation to its actual destination.
// It deliberately does not expose a reservation-only callback that would
// permit writing into working storage using a spillover allocation.
type ProducerCustodyRoutes struct{
 working,spillover *RootCapacity
 workingPath,spilloverPath string
 transactionLocks [64]sync.Mutex
}

type ProducerCustodyReservation struct{
 Destination ficustody.CustodyDestination
 Path string
 Finish func(uint64)error
 Poison func()error
}

// Reserve chooses the entire peak allocation on one destination. Every
// new transaction tries working first. A continuation must instead
// reserve its already persisted destination using ReserveAt.
func(r *ProducerCustodyRoutes) Reserve(bytes uint64)(ProducerCustodyReservation,error){
 if r==nil||r.working==nil||r.spillover==nil{return ProducerCustodyReservation{},ficustody.ErrAccountingAccess}
 dest,finish,err:=ficustody.ReservePreferredCustody(bytes,r.working.Reserve,r.spillover.Reserve)
 if err!=nil{return ProducerCustodyReservation{},err}
 return r.reservation(dest,finish),nil
}

func(r *ProducerCustodyRoutes) reservation(dest ficustody.CustodyDestination,finish func(uint64)error)ProducerCustodyReservation{
 if dest==ficustody.WorkingDestination{return ProducerCustodyReservation{dest,r.workingPath,finish,r.working.Poison}}
 return ProducerCustodyReservation{dest,r.spilloverPath,finish,r.spillover.Poison}
}

// ReserveAt never switches an existing transaction's destination after
// partial writes or an ambiguous failure. Its caller must recover the
// persisted route and exact transaction identity before invoking it.
func(r *ProducerCustodyRoutes) ReserveAt(dest ficustody.CustodyDestination,bytes uint64)(ProducerCustodyReservation,error){
 if r==nil||r.working==nil||r.spillover==nil{return ProducerCustodyReservation{},ficustody.ErrAccountingAccess}
 var cap *RootCapacity
 switch dest{
 case ficustody.WorkingDestination:cap=r.working
 case ficustody.SpilloverDestination:cap=r.spillover
 default:return ProducerCustodyReservation{},ficustody.ErrAccountingAccess
 }
 finish,err:=cap.Reserve(bytes)
 if err!=nil{return ProducerCustodyReservation{},err}
 return r.reservation(dest,finish),nil
}

// bindProducerCustodyRoutes accepts only witnesses returned by native
// admission. The pool path is derived from the admitted source lane,
// and the authenticated authority independently validates the capability.
// This is not a filesystem admission function; OpenProducerRuntime
// first obtains the exact native witness. Persistent writer routing
// and handoff are still required before activation.
func(s *CapacitySession) bindProducerCustodyRoutes(c StartupConfig,w ficustody.BoundedRuntimeLaneWitness,pool ficustody.BoundedRootWitness,partition ficustody.IndependentObjectWitness)(*ProducerCustodyRoutes,error){
 if s==nil||s.client==nil||!c.SharedSpillover||!c.independentCapacity()||pool.Spec!=c.Placement.SenderPool||
  !strings.EqualFold(pool.VolumeGUID,c.SourceGUIDs[pool.Spec.Drive])||pool.Identity.FileIndex==0||
  partition.FileIndex==0||partition.FileIndex==pool.Identity.FileIndex||partition.VolumeSerial!=pool.Identity.VolumeSerial||len(partition.ACLSHA256)!=64{return nil,ficustody.ErrAccountingAccess}
 if !strings.EqualFold(w.Root.VolumeGUID,c.SourceGUIDs[w.Lane.Drive])||w.Root.Spec.Path!=w.Lane.WorkingRoot||w.Root.Spec.Drive!=w.Lane.Drive{return nil,ficustody.ErrAccountingAccess}
 parts,err:=ficustody.PlanSpilloverPartitions(c.Placement)
 if err!=nil{return nil,err}
 var path string
 for _,part:=range parts{if part.Lane==w.Lane{if path!=""{return nil,ficustody.ErrAccountingAccess};path=part.Path}}
 if path==""{return nil,ficustody.ErrAccountingAccess}
 expected:=strings.ToLower(strings.TrimRight(pool.Identity.FinalPath,"\\")+"\\"+ficustody.SpilloverDirectoryName+"\\"+filepath.Base(path))
 if !strings.EqualFold(partition.FinalPath,expected)||len(expected)>256{return nil,ficustody.ErrAccountingAccess}
 working,err:=s.bindAdmittedLane(c,w)
 if err!=nil{return nil,err}
 spill,err:=bindCapacityRoot(s.client,pool)
 if err!=nil{return nil,err}
 spill.root=expected
 spill,err=s.verifyCapacity(spill,pool.Spec.MaxBytes,pool.Spec.MinFreeBytes)
 if err!=nil{return nil,err}
 if spill.headroom!=0||spill.processing!=0||working.root==spill.root{return nil,ficustody.ErrAccountingAccess}
 return &ProducerCustodyRoutes{working:working,spillover:spill,workingPath:w.Lane.Producer.Root,spilloverPath:path},nil
}
