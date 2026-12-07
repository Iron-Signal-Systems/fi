// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "context"
 "errors"
 "sort"
)

var ErrAccountingRecoveryBusy=errors.New("FI storage recovery root still has admitted connections or an active fence")

// RecoveryFault distinguishes an uncertain root transaction from a
// physical-volume accounting breach. The latter is not root-recoverable.
type RecoveryFault uint8
const (
 RecoveryHealthy RecoveryFault=iota
 RecoveryRoot
 RecoveryVolume
)

func(a *StorageAccounting) RecoveryFault(root string)(RecoveryFault,error){
 if a==nil||a.roots[root]==nil{return RecoveryHealthy,ErrAccountingAccess}
 v:=a.roots[root]
 v.mu.Lock()
 defer v.mu.Unlock()
 if v.poisoned{return RecoveryVolume,nil}
 if v.roots[root].poisoned{return RecoveryRoot,nil}
 return RecoveryHealthy,nil
}

func(b *AccountingSessions) detach(principal string){
 b.mu.Lock()
 defer b.mu.Unlock()
 if b.active[principal]<=1{delete(b.active,principal)}else{b.active[principal]--}
}

// RootRecoveryBlockers returns the exact authenticated principals with
// live connections whose grants include the root, even if they currently
// have no pending reservation. It is authority-only planning information.
func(b *AccountingSessions) RootRecoveryBlockers(root string)([]string,error){
 if b==nil||b.accounting.roots[root]==nil{return nil,ErrAccountingAccess}
 b.mu.Lock()
 defer b.mu.Unlock()
 return b.rootRecoveryBlockersLocked(root),nil
}
func(b *AccountingSessions) rootRecoveryBlockersLocked(root string)[]string{
 var out []string
 for principal,count:=range b.active{
  if count>0&&b.grants[principal][root]!=""{out=append(out,principal)}
 }
 sort.Strings(out)
 return out
}

// WithRootRecoveryFence excludes authenticated connections granting the
// exact root for the callback's entire lifetime. A connection spanning
// several roots is a blocker even when idle. Unrelated connections can
// continue; no registry lock is held during the callback.
//
// This is ONLY the connection-admission half of the recovery contract.
// Native orchestration must also establish stopped writer processes,
// native exclusive cleanup/ownership and stable admitted filesystem
// identity before any measured ledger replacement. The fence itself
// neither repairs the ledger nor forgives reservations. Never expose
// this callback or a caller-selected root as a client wire operation.
func(b *AccountingSessions) WithRootRecoveryFence(ctx context.Context,root string,recover func()error)error{
 if b==nil||ctx==nil||recover==nil||b.accounting.roots[root]==nil{return ErrAccountingAccess}
 if err:=ctx.Err();err!=nil{return err}
 b.mu.Lock()
 if b.fenced[root]||len(b.rootRecoveryBlockersLocked(root))!=0{
  b.mu.Unlock()
  return ErrAccountingRecoveryBusy
 }
 fault,err:=b.accounting.RecoveryFault(root)
 if err!=nil||fault!=RecoveryRoot{
  b.mu.Unlock()
  if fault==RecoveryVolume{return ErrStorageAccountingPoisoned}
  return errors.Join(err,ErrAccountingAccess)
 }
 b.fenced[root]=true
 b.mu.Unlock()
 defer func(){b.mu.Lock();delete(b.fenced,root);b.mu.Unlock()}()
 if err:=ctx.Err();err!=nil{return err}
 return recover()
}
