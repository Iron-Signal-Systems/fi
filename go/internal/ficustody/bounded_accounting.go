// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "errors"
 "fmt"
 "sync"
)

// AccountedRoot is an installer/native-inventory-bound accounting scope.
// VolumeID must be the verified physical volume GUID, not a drive letter.
// UsedBytes is the initial complete measured occupancy including working
// data, temporary files and metadata. An exclusive startup reconciliation
// with all writers quiesced is required before accepting reservations.
type AccountedRoot struct{
 ID,VolumeID string
 // ProducerID identifies one host-wide budget across native volume lanes.
 // Empty is an independently bounded pool or authority metadata root.
 ProducerID ProducerID
 // SharedPoolID identifies one aggregate sender pool budget across
 // disjoint, natively admitted partitions on the same physical volume.
 // It is authority inventory metadata, never a client-supplied grant.
 // Mutually exclusive with ProducerID; empty retains existing behavior.
 SharedPoolID string
 LimitBytes,MinFreeBytes,UsedBytes uint64
 // Reserved within the root limit for trusted sender rollover only.
 TransactionHeadroomBytes uint64
 // A protected continuation allowance inside the ordinary producer budget.
 ProcessingHeadroomBytes uint64
}

type accountedVolume struct{
 mu sync.Mutex
 minFree,reserved uint64
 roots map[string]*accountedRoot
 poisoned bool
}
type accountedRoot struct{
 // Serialize only authority-owned reclamation transactions for this root.
 // Ordinary evidence writes and reservation bookkeeping do not take it.
 reclaimMu sync.Mutex
 reconciling,poisoned bool
 recoveryDirty bool
 generation uint64
 producerID ProducerID
 sharedPoolID string
 used,reserved,limit,headroom,processing uint64
 budget *producerBudget
}

// One short accounting lock per producer, shared across volumes. The
// lock order is budget then volume; neither is held during file I/O.
// Native free-space sampling remains inside the reservation decision.
type producerBudget struct{
 mu sync.Mutex
 used,reserved,limit,headroom,processing uint64
}
func(b *producerBudget) lock()func(){
 if b==nil{return func(){}}
 b.mu.Lock()
 return b.mu.Unlock
}
func(b *producerBudget) admit(bytes uint64,transaction,processing bool)error{
 if b==nil{return nil}
 limit:=b.limit
 if !transaction{limit-=b.headroom;if !processing{limit-=b.processing}}
 if b.used>limit||b.reserved>limit-b.used||bytes>limit-b.used-b.reserved{return ErrWorkingCapacity}
 return nil
}

// StorageAccounting is the core of a single trusted capacity authority.
// It does NOT grant cross-process access to peer evidence. A native broker
// must own this object, authenticate the caller and bind root IDs and
// reservation IDs to the admitted writer token. Never create independent
// copies of this authority in each producer service.
type StorageAccounting struct{
 roots map[string]*accountedVolume
 volumeIDs map[string]string
 free func(volumeID string)(uint64,error)
}

type StorageUsage struct{
 UsedBytes,ReservedBytes,LimitBytes,VolumeReservedBytes,MinFreeBytes uint64
 TransactionHeadroomBytes uint64
 ProcessingHeadroomBytes uint64
 Poisoned bool
}

var ErrStorageAccountingPoisoned=errors.New("FI storage accounting requires exclusive measured reconciliation")

func NewStorageAccounting(inventory []AccountedRoot,free func(string)(uint64,error))(*StorageAccounting,error){
 if len(inventory)==0||free==nil{return nil,errors.New("FI storage accounting requires native inventory and free-space reader")}
 a:=&StorageAccounting{roots:map[string]*accountedVolume{},volumeIDs:map[string]string{},free:free}
 volumes:=map[string]*accountedVolume{}
 budgets:=map[ProducerID]*producerBudget{}
 pools:=map[string]*producerBudget{}
 poolVolumes:=map[string]string{}
 for _,r:=range inventory{
  if r.ID==""||r.VolumeID==""||r.LimitBytes==0||r.MinFreeBytes==0||r.TransactionHeadroomBytes>=r.LimitBytes||r.ProcessingHeadroomBytes>=r.LimitBytes-r.TransactionHeadroomBytes||a.roots[r.ID]!=nil{
   return nil,errors.New("FI storage accounting root identity or limits invalid")
  }
  v:=volumes[r.VolumeID]
  if v==nil{v=&accountedVolume{minFree:r.MinFreeBytes,roots:map[string]*accountedRoot{}};volumes[r.VolumeID]=v}
  if v.minFree!=r.MinFreeBytes{return nil,errors.New("FI physical volume reserve differs between accounting roots")}
  var budget *producerBudget
  if r.SharedPoolID!=""{
   if r.ProducerID!=""{return nil,ErrAccountingAccess}
   // Only the canonical ordinary delivery root may hold protected
   // pool workspace; never multiply it by the number of partitions.
   if r.TransactionHeadroomBytes!=0||r.ProcessingHeadroomBytes!=0{
    if r.ID!=r.SharedPoolID||r.TransactionHeadroomBytes==0||r.ProcessingHeadroomBytes==0{return nil,ErrAccountingAccess}
   }
   budget=pools[r.SharedPoolID]
   if budget==nil{
    budget=&producerBudget{limit:r.LimitBytes}
    pools[r.SharedPoolID]=budget
    poolVolumes[r.SharedPoolID]=r.VolumeID
   }
   if poolVolumes[r.SharedPoolID]!=r.VolumeID{return nil,ErrAccountingAccess}
  }else if r.ProducerID!=""{
   if _,err:=(ProducerCapacityPolicies{}).For(r.ProducerID);err!=nil{return nil,err}
   budget=budgets[r.ProducerID]
   if budget==nil{budget=&producerBudget{limit:r.LimitBytes};budgets[r.ProducerID]=budget}
  }
  if budget!=nil{
   if budget.limit!=r.LimitBytes||r.UsedBytes>^uint64(0)-budget.used||r.TransactionHeadroomBytes>^uint64(0)-budget.headroom||r.ProcessingHeadroomBytes>^uint64(0)-budget.processing{return nil,ErrAccountingAccess}
   budget.used+=r.UsedBytes
   budget.headroom+=r.TransactionHeadroomBytes
   budget.processing+=r.ProcessingHeadroomBytes
  }
  v.roots[r.ID]=&accountedRoot{generation:1,producerID:r.ProducerID,sharedPoolID:r.SharedPoolID,used:r.UsedBytes,limit:r.LimitBytes,headroom:r.TransactionHeadroomBytes,processing:r.ProcessingHeadroomBytes,budget:budget}
  a.roots[r.ID]=v
  a.volumeIDs[r.ID]=r.VolumeID
 }
 for _,b:=range budgets{if b.headroom>=b.limit||b.processing>=b.limit-b.headroom{return nil,ErrAccountingAccess}}
 return a,nil
}

type StorageReservation struct{
 v *accountedVolume
 root *accountedRoot
 bytes uint64
 generation uint64
 // accessed only under v.mu
 finished bool
}

func (a *StorageAccounting) Reserve(rootID,volumeID string,bytes uint64)(*StorageReservation,error){
 return a.reserve(rootID,volumeID,bytes,false)
}

// Only the authority's installed role grant can select transaction admission.
// The client cannot select a class through the wire protocol.
func (a *StorageAccounting) reserve(rootID,volumeID string,bytes uint64,transaction bool)(*StorageReservation,error){
 return a.reserveClass(rootID,volumeID,bytes,transaction,false)
}

func (a *StorageAccounting) reserveClass(rootID,volumeID string,bytes uint64,transaction,processing bool)(*StorageReservation,error){
 v:=a.roots[rootID]
 if v==nil{return nil,errors.New("FI storage accounting root unknown")}
 // Bind the supplied volume to the exact registered volume. A caller
 // cannot select a more spacious drive for its actual reservation.
 if a.volumeIDs[rootID]!=volumeID{return nil,errors.New("FI storage accounting root/volume identity mismatch")}
 r:=v.roots[rootID]
 unlock:=r.budget.lock();defer unlock()
 v.mu.Lock()
 defer v.mu.Unlock()
 if v.poisoned||r.poisoned{return nil,ErrStorageAccountingPoisoned}
 if r.reconciling{return nil,ErrWorkingCapacity}
 if processing&&(transaction||r.processing==0){return nil,ErrAccountingAccess}
 if err:=r.budget.admit(bytes,transaction,processing);err!=nil{return nil,err}
 limit:=r.limit
 if !transaction{
  limit-=r.headroom
  if !processing{limit-=r.processing}
 }
 // Reject an impossible logical allocation before querying the physical
 // volume. Every potentially admissible request still probes live free
 // space under the original accounting locks; no cached free-space credit.
 if r.used>limit||r.reserved>limit-r.used||bytes>limit-r.used-r.reserved{return nil,ErrWorkingCapacity}
 free,err:=a.free(volumeID)
 if err!=nil{return nil,fmt.Errorf("read FI physical free space: %w",err)}
 minFree:=v.minFree
 // Preserve still-unused protected working headroom on this physical
 // volume, including against ordinary shared pool allocations.
 // An already occupied portion needs no additional free-space reserve.
 for _,peer:=range v.roots{
  if transaction&&peer==r{continue}
  protected:=peer.headroom+peer.processing
  if processing&&peer==r{protected=peer.headroom}
  if protected==0{continue}
  remaining:=uint64(0)
  if peer.sharedPoolID!=""{
   // All roots in a shared pool are on this same locked physical
   // volume. Its aggregate occupancy is the remaining workspace,
   // not the delivery root's individual occupancy.
   if r.sharedPoolID==peer.sharedPoolID{
    if transaction{continue}
    if processing{protected=peer.headroom}
   }
   b:=peer.budget
   if b.used<b.limit&&b.reserved<b.limit-b.used{remaining=b.limit-b.used-b.reserved}
  }else if peer.used<peer.limit&&peer.reserved<peer.limit-peer.used{remaining=peer.limit-peer.used-peer.reserved}
  if remaining>protected{remaining=protected}
  if remaining>^uint64(0)-minFree{return nil,ErrVolumeReserve}
  minFree+=remaining
 }
 admission:=WorkingAdmission{UsedBytes:r.used,ReservedBytes:r.reserved,NextBytes:bytes,LimitBytes:limit,
  VolumeFreeBytes:free,VolumeReservedBytes:v.reserved,MinFreeBytes:minFree}
 if err:=admission.Check();err!=nil{return nil,err}
 r.reserved+=bytes
 v.reserved+=bytes
 if r.budget!=nil{r.budget.reserved+=bytes}
 return &StorageReservation{v:v,root:r,bytes:bytes,generation:r.generation},nil
}

// ReserveRetirementMetadata admits a bounded authority-owned replacement
// through protected transaction headroom. It is never exposed to producer
// IPC. Reserve the complete new file before replacing an old floor.
func(a *StorageAccounting) ReserveRetirementMetadata(rootID,volumeID string,bytes uint64)(*StorageReservation,error){
 if bytes==0||bytes>12<<20{return nil,ErrReclamationProof}
 return a.reserve(rootID,volumeID,bytes,true)
}

// Finish converts a reservation to committed occupied bytes. All actual
// file growth (including surviving partial writes) must be charged. On
// abort, pass zero ONLY after verifying that no new bytes survive. Never
// silently forgive a caller that wrote more than it reserved: quarantine
// further allocations on that physical volume until exclusive readback.
func (r *StorageReservation) Finish(actualGrowth uint64)error{
 if r==nil||r.v==nil||r.root==nil{return errors.New("FI reservation identity missing")}
 v:=r.v
 unlock:=r.root.budget.lock();defer unlock()
 v.mu.Lock()
 defer v.mu.Unlock()
 if r.finished{return errors.New("FI reservation already settled")}
 if r.generation!=r.root.generation{return ErrAccountingStaleReservation}
 if r.root.reconciling{
  r.root.recoveryDirty=true
  return ErrAccountingRecoveryBusy
 }
 if actualGrowth>r.bytes||actualGrowth>^uint64(0)-r.root.used{
  v.poisoned=true
  return ErrStorageAccountingPoisoned
 }
 r.root.used+=actualGrowth
 if b:=r.root.budget;b!=nil{b.used+=actualGrowth;b.reserved-=r.bytes}
 r.root.reserved-=r.bytes
 v.reserved-=r.bytes
 r.finished=true
 return nil
}

// CreditVerifiedReclamation may be called only by the authority after
// proving the exact bytes were actually reclaimed. Producer publication,
// delivery attempts and elapsed time do not authorize credit.
func (a *StorageAccounting) CreditVerifiedReclamation(rootID string,bytes uint64)error{
 v:=a.roots[rootID]
 if v==nil||bytes==0{return errors.New("FI reclamation accounting identity or size invalid")}
 r:=v.roots[rootID]
 unlock:=r.budget.lock();defer unlock()
 v.mu.Lock()
 defer v.mu.Unlock()
 if v.poisoned||r.poisoned{return ErrStorageAccountingPoisoned}
 if bytes>r.used{r.poisoned=true;return ErrStorageAccountingPoisoned}
 r.used-=bytes
 if r.budget!=nil{r.budget.used-=bytes}
 return nil
}

func (a *StorageAccounting) Usage(rootID string)(StorageUsage,error){
 v:=a.roots[rootID]
 if v==nil{return StorageUsage{},errors.New("FI storage accounting root unknown")}
 v.mu.Lock()
 defer v.mu.Unlock()
 r:=v.roots[rootID]
 return StorageUsage{UsedBytes:r.used,ReservedBytes:r.reserved,LimitBytes:r.limit,
  VolumeReservedBytes:v.reserved,MinFreeBytes:v.minFree,TransactionHeadroomBytes:r.headroom,ProcessingHeadroomBytes:r.processing,Poisoned:v.poisoned||r.poisoned},nil
}

// PoisonRoot quarantines the exact admitted namespace after an uncertain
// bounded transaction. Its outstanding reservations remain charged to both
// the producer budget and physical volume. Peer roots retain normal free-space
// and budget checks. Only an actual unreserved-write breach poisons the volume.
func (a *StorageAccounting) PoisonRoot(rootID string)error{
 v:=a.roots[rootID]
 if v==nil{return errors.New("FI storage accounting root unknown")}
 v.mu.Lock()
 defer v.mu.Unlock()
 r:=v.roots[rootID]
 r.poisoned=true
 if r.reconciling{r.recoveryDirty=true}
 return ErrStorageAccountingPoisoned
}

// ReconcileQuiescentMetadata is authority-internal, never an IPC credit.
// The caller must exclude every writer to this exact metadata namespace
// for the entire measurement. Reconciliation does not clear poison, admit
// a payload budget, or mask unaccounted growth. Other roots remain active.
func(a *StorageAccounting) ReconcileQuiescentMetadata(rootID string,measure func()(uint64,error))error{
 if a==nil||measure==nil{return ErrReclamationProof}
 v:=a.roots[rootID];if v==nil{return ErrAccountingAccess}
 r:=v.roots[rootID]
 r.reclaimMu.Lock();defer r.reclaimMu.Unlock()
 v.mu.Lock()
 if v.poisoned||r.poisoned{v.mu.Unlock();return ErrStorageAccountingPoisoned}
 if r.budget!=nil||r.headroom!=0||r.processing!=0{v.mu.Unlock();return ErrAccountingAccess}
 if r.reserved!=0||r.reconciling{v.mu.Unlock();return ErrWorkingCapacity}
 before:=r.used
 r.reconciling=true
 v.mu.Unlock()
 defer func(){v.mu.Lock();r.reconciling=false;v.mu.Unlock()}()
 measured,err:=measure()
 if err!=nil{return err}
 v.mu.Lock();defer v.mu.Unlock()
 if v.poisoned||r.poisoned||r.reserved!=0||r.used!=before||measured>before{
  r.poisoned=true
  return ErrStorageAccountingPoisoned
 }
 r.used=measured
 return nil
}

// SharedPoolUsage returns the complete logical aggregate, not a sum of
// repeated per-partition limits. Individual usage and physical reserve
// remain separate. Unknown/unpartitioned roots cannot claim this view.
func(a *StorageAccounting) SharedPoolUsage(rootID string)(StorageUsage,error){
 if a==nil{return StorageUsage{},ErrAccountingAccess}
 v:=a.roots[rootID]
 if v==nil{return StorageUsage{},ErrAccountingAccess}
 r:=v.roots[rootID]
 if r.sharedPoolID==""||r.budget==nil{return StorageUsage{},ErrAccountingAccess}
 unlock:=r.budget.lock();defer unlock()
 v.mu.Lock();defer v.mu.Unlock()
 poisoned:=v.poisoned
 for _,peer:=range v.roots{
  if peer.sharedPoolID==r.sharedPoolID&&peer.poisoned{poisoned=true}
 }
 b:=r.budget
 return StorageUsage{UsedBytes:b.used,ReservedBytes:b.reserved,LimitBytes:b.limit,
  VolumeReservedBytes:v.reserved,MinFreeBytes:v.minFree,TransactionHeadroomBytes:b.headroom,ProcessingHeadroomBytes:b.processing,Poisoned:poisoned},nil
}
