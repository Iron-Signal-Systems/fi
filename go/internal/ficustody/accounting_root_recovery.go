// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import(
 "context"
 "errors"
)

var ErrAccountingStaleReservation=errors.New("FI reservation belongs to a superseded accounting generation")

// ReconcilePoisonedRoot is an authority-internal operation. The caller
// MUST already hold native exclusive ownership, stopped-writer proof
// and cleanup exclusion for the complete affected partition for the
// entire call. The trusted measurement must include every surviving
// byte, including partial transactions and temporary artifacts. It must
// revalidate native identity and return the installed limits unchanged.
// No caller-reported bytes, IPC operation, file deletion or SCM control
// belongs here. Volume breaches cannot be repaired by this method.
func(b *AccountingSessions) ReconcilePoisonedRoot(ctx context.Context,root string,measure func()(AccountedRoot,error))error{
 return b.ReconcilePoisonedRootAndRecover(ctx,root,measure,func()error{return nil})
}

// ReconcilePoisonedRootAndRecover retains the connection fence through
// committed cleanup after measured ledger replacement. Native ownership
// and the cleanup guard must remain held by the caller throughout.
// Cleanup must use normal measured reclamation, never a second credit
// for the abandoned reservation. A failed post-commit proof re-poisons
// the measured ledger; the successful measurement is not rolled back.
func(b *AccountingSessions) ReconcilePoisonedRootAndRecover(ctx context.Context,root string,measure func()(AccountedRoot,error),recoverCommitted func()error)error{
 if measure==nil||recoverCommitted==nil{return ErrAccountingAccess}
 return b.WithRootRecoveryFence(ctx,root,func()error{
  if err:=b.accounting.reconcilePoisonedRoot(ctx,root,measure);err!=nil{return err}
  if err:=recoverCommitted();err!=nil{return errors.Join(err,b.accounting.PoisonRoot(root))}
  if err:=ctx.Err();err!=nil{return errors.Join(err,b.accounting.PoisonRoot(root))}
  fault,err:=b.accounting.RecoveryFault(root)
  if err!=nil||fault!=RecoveryHealthy{return errors.Join(err,b.accounting.PoisonRoot(root))}
  return nil
 })
}

func(a *StorageAccounting)reconcilePoisonedRoot(ctx context.Context,root string,measure func()(AccountedRoot,error))error{
 v:=a.roots[root]
 if v==nil{return ErrAccountingAccess}
 r:=v.roots[root]
 r.reclaimMu.Lock()
 defer r.reclaimMu.Unlock()
 v.mu.Lock()
 if v.poisoned||!r.poisoned||r.reconciling||r.generation==^uint64(0){
  v.mu.Unlock()
  return ErrStorageAccountingPoisoned
 }
 r.reconciling=true
 r.recoveryDirty=false
 oldUsed,oldReserved,generation:=r.used,r.reserved,r.generation
 v.mu.Unlock()
 defer func(){v.mu.Lock();r.reconciling=false;r.recoveryDirty=false;v.mu.Unlock()}()
 if err:=ctx.Err();err!=nil{return err}
 // No volume or shared producer-budget lock is held over native I/O.
 measured,err:=measure()
 if err!=nil{return err}
 if err:=ctx.Err();err!=nil{return err}
 unlock:=r.budget.lock()
 defer unlock()
 v.mu.Lock()
 defer v.mu.Unlock()
 if err:=ctx.Err();err!=nil{return err}
 if v.poisoned||!r.poisoned||r.recoveryDirty||r.used!=oldUsed||r.reserved!=oldReserved||r.generation!=generation{
  return ErrStorageAccountingPoisoned
 }
 if measured.ID!=root||measured.VolumeID!=a.volumeIDs[root]||measured.ProducerID!=r.producerID||measured.SharedPoolID!=r.sharedPoolID||
  measured.LimitBytes!=r.limit||measured.MinFreeBytes!=v.minFree||
  measured.TransactionHeadroomBytes!=r.headroom||measured.ProcessingHeadroomBytes!=r.processing{
  return ErrReclamationProof
 }
 if v.reserved<oldReserved{return ErrStorageAccountingPoisoned}
 if b:=r.budget;b!=nil{
  if b.used<oldUsed||b.reserved<oldReserved||measured.UsedBytes>^uint64(0)-(b.used-oldUsed){
   return ErrStorageAccountingPoisoned
  }
  b.used=b.used-oldUsed+measured.UsedBytes
  b.reserved-=oldReserved
 }
 // A measured over-limit root is still charged in full. Normal
 // admission will deny growth, as it does on full startup inventory.
 v.reserved-=oldReserved
 r.used=measured.UsedBytes
 r.reserved=0
 r.generation++
 r.poisoned=false
 return nil
}
