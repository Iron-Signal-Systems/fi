// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "errors"
 "strings"
 "sync"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// CapacitySession is one authenticated persistent connection owned by a
// runtime. Its lifetime context must span all in-flight storage operations.
// No automatic reconnect: a lost response requires exclusive reconciliation.
type CapacitySession struct{
 client capacityConnection
}
type capacityConnection interface{
 Reserve(string,uint64)(string,error)
 Finish(string,uint64)error
 Usage(string)(ficustody.StorageUsage,error)
 Poison(string)error
 Close()error
}
func OpenCapacitySession(ctx context.Context)(*CapacitySession,error){
 c,err:=Connect(ctx,AuthorityServiceName)
 if err!=nil{return nil,err}
 return &CapacitySession{client:c},nil
}

// RootCapacity is a bound root capability, not a second capacity ledger.
// It can supply the existing spool/raw/sender reserve and poison adapters.
// No unrestricted byte-credit callback is exposed.
type RootCapacity struct{
 client capacityConnection
 root string
 limit uint64
 headroom uint64
 processing uint64
}

func(s *CapacitySession) BindRoot(spec ficustody.BoundedRootSpec,writers ficustody.IndependentWriterSIDs,expectedGUID string)(*RootCapacity,error){
 if s==nil||s.client==nil{return nil,ficustody.ErrAccountingAccess}
 w,err:=ficustody.AdmitBoundedAccountingRoot(spec,writers,expectedGUID)
 if err!=nil{return nil,err}
 return s.bindAdmittedRoot(w)
}

// bindAdmittedRoot authenticates the connection with a read-only usage
// request before permitting any storage writes. Reject configuration drift
// and poisoned authority state rather than silently selecting a fallback.
func(s *CapacitySession) bindAdmittedRoot(w ficustody.BoundedRootWitness)(*RootCapacity,error){
 if s==nil||s.client==nil{return nil,ficustody.ErrAccountingAccess}
 r,err:=bindCapacityRoot(s.client,w)
 if err!=nil{return nil,err}
 return s.verifyCapacity(r,w.Spec.MaxBytes,w.Spec.MinFreeBytes)
}

func(s *CapacitySession) bindAdmittedLane(c StartupConfig,w ficustody.BoundedRuntimeLaneWitness)(*RootCapacity,error){
 if !c.independentCapacity(){return s.bindAdmittedRoot(w.Root)}
 if s==nil||s.client==nil{return nil,ficustody.ErrAccountingAccess}
 entry,err:=c.laneCapacity(w.Lane)
 if err!=nil{return nil,err}
 r,err:=bindCapacityRoot(s.client,w.Root)
 if err!=nil{return nil,err}
 r.root,err=ficustody.ProducerAccountingRootID(r.root,w.Lane.Producer.ID)
 if err!=nil{return nil,err}
 r,err=s.verifyCapacity(r,entry.LimitBytes,w.Root.Spec.MinFreeBytes)
 if err!=nil{return nil,err}
 if r.headroom!=entry.TransactionHeadroomBytes||r.processing!=entry.ProcessingHeadroomBytes{return nil,ficustody.ErrAccountingAccess}
 return r,nil
}

func(s *CapacitySession) verifyCapacity(r *RootCapacity,limit,minFree uint64)(*RootCapacity,error){
 u,err:=s.client.Usage(r.root)
 if err!=nil{return nil,err}
 if u.Poisoned{return nil,ficustody.ErrStorageAccountingPoisoned}
 if limit==0||minFree==0||u.LimitBytes!=limit||u.MinFreeBytes!=minFree{return nil,ficustody.ErrAccountingAccess}
 if u.TransactionHeadroomBytes>=u.LimitBytes||u.ProcessingHeadroomBytes>=u.LimitBytes-u.TransactionHeadroomBytes{return nil,ficustody.ErrAccountingAccess}
 r.limit=u.LimitBytes
 r.headroom=u.TransactionHeadroomBytes
 r.processing=u.ProcessingHeadroomBytes
 return r,nil
}

func bindCapacityRoot(c capacityConnection,w ficustody.BoundedRootWitness)(*RootCapacity,error){
 id:=strings.ToLower(w.Identity.FinalPath)
 if c==nil||w.Identity.FileIndex==0||w.VolumeGUID==""||!strings.HasPrefix(id,strings.ToLower(w.VolumeGUID))||len(id)>256{
  return nil,ficustody.ErrAccountingAccess
 }
 return &RootCapacity{client:c,root:id},nil
}

func(r *RootCapacity) Reserve(bytes uint64)(func(uint64)error,error){
 return r.reserve(bytes,false)
}
func(r *RootCapacity) ReserveProcessing(bytes uint64)(func(uint64)error,error){
 return r.reserve(bytes,true)
}
func(r *RootCapacity) reserve(bytes uint64,processing bool)(func(uint64)error,error){
 if r==nil||r.client==nil||bytes==0{return nil,ficustody.ErrAccountingAccess}
 var id string
 var err error
 if processing{
  c,ok:=r.client.(interface{ReserveProcessing(string,uint64)(string,error)})
  if !ok||r.processing==0{return nil,ficustody.ErrAccountingAccess}
  id,err=c.ReserveProcessing(r.root,bytes)
 }else{id,err=r.client.Reserve(r.root,bytes)}
 if err!=nil{return nil,err}
 // Never issue another settlement for an ambiguous response or retry.
 // Any failure in the first settlement is handled as uncertain by the
 // producer's existing fail-closed capacity adapter.
 var mu sync.Mutex
 settled:=false
 return func(growth uint64)error{
  mu.Lock()
  defer mu.Unlock()
  if settled{return ficustody.ErrAccountingAccess}
  settled=true
  if growth>bytes{return errors.Join(ficustody.ErrStorageAccountingPoisoned,r.Poison())}
  return r.client.Finish(id,growth)
 },nil
}
func(r *RootCapacity) Poison()error{
 if r==nil||r.client==nil{return ficustody.ErrAccountingAccess}
 return r.client.Poison(r.root)
}
func(s *CapacitySession) Close()error{
 if s==nil||s.client==nil{return ficustody.ErrAccountingAccess}
 return s.client.Close()
}


// LimitBytes is the admitted logical capacity, never the containing
// physical working-root metadata bound.
func(r *RootCapacity) LimitBytes()uint64{
 if r==nil{return 0}
 return r.limit
}

func(r *RootCapacity) ProcessingBudget()uint64{
 if r==nil{return 0}
 return r.processing
}

func(s *CapacitySession) bindSecurityContinuity(w ficustody.BoundedRuntimeLaneWitness)(*RootCapacity,error){
 if s==nil||s.client==nil||w.Lane.Producer.ID!=ficustody.SecurityProducer{return nil,ficustody.ErrAccountingAccess}
 r,err:=bindCapacityRoot(s.client,w.Root);if err!=nil{return nil,err}
 r.root,err=ficustody.SecurityContinuityRootID(r.root);if err!=nil{return nil,err}
 r,err=s.verifyCapacity(r,w.Root.Spec.MaxBytes,w.Root.Spec.MinFreeBytes)
 if err!=nil{return nil,err}
 if r.headroom!=0||r.processing!=0{return nil,ficustody.ErrAccountingAccess}
 return r,nil
}


// Usage reads only the already authenticated root capability. Diagnostics
// cannot change capacity or select another producer's root.
func(r *RootCapacity) Usage()(ficustody.StorageUsage,error){
 if r==nil||r.client==nil{return ficustody.StorageUsage{},ficustody.ErrAccountingAccess}
 return r.client.Usage(r.root)
}
