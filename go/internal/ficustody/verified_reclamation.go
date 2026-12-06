// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "context"
 "errors"
)

var ErrReclamationProof=errors.New("FI authority reclamation proof invalid")

// ReclamationFootprint is measured by the trusted authority, never
// supplied by a producer. Identity commits to the exact immutable object
// and admitted native file identity. Zero is the canonical absent state.
type ReclamationFootprint struct{
 Identity string
 Bytes uint64
}

// VerifiedReclamation is an authority-owned policy, not an IPC payload.
// Inspect must independently admit the exact path, reject reparse and
// hard-link aliases, verify custody/retirement eligibility and establish
// that the existing bytes are charged to this root. Reclaim must recheck
// the witness at deletion and perform only the eligible removal. Both
// callbacks must exclude competing mutations of that particular object.
// Missing means all names/aliases in the eligible footprint are absent.
// Never install a policy which merely trusts a producer's report.
type VerifiedReclamation struct{
 Inspect func(context.Context,string,string)(ReclamationFootprint,error)
 Reclaim func(context.Context,string,string,ReclamationFootprint)error
 // VerifyAbsent is an optional authority-owned native postcondition.
 // It must prove all eligible names/aliases absent and protected witnesses
 // unchanged; it need not repeat content validation of an already deleted
 // object. Other policies retain the original full Inspect fallback.
 VerifyAbsent func(context.Context,string,string)error
}

func validReclamationObjectID(id string)bool{
 if len(id)==0||len(id)>256||id[0]=='.'{return false}
 for _,c:=range id{
  if c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='-'||c=='_'||c=='.'{continue}
  return false
 }
 return true
}
func validReclamationFootprint(f ReclamationFootprint)bool{
 if f.Identity==""{return f.Bytes==0}
 return validAccountingID(f.Identity)
}

// ReclaimVerifiedObject performs the entire measurement/removal/credit
// transaction within the authority. A retry of an already absent object
// is a no-op. A partial or uncertain deletion retains the old charge and
// quarantines the root; no optimistic refund or duplicate credit.
// Callers must be trusted server code. A future wire handler must select
// an installed policy and authorize the root and object before invoking
// this method; arbitrary callbacks or client byte counts are forbidden.
func(a *StorageAccounting) ReclaimVerifiedObject(ctx context.Context,rootID,objectID string,policy VerifiedReclamation)(uint64,error){
 if a==nil||ctx==nil||!validReclamationObjectID(objectID)||policy.Inspect==nil||policy.Reclaim==nil{return 0,ErrReclamationProof}
 v:=a.roots[rootID]
 if v==nil{return 0,ErrAccountingAccess}
 root:=v.roots[rootID]
 root.reclaimMu.Lock()
 defer root.reclaimMu.Unlock()
 if err:=ctx.Err();err!=nil{return 0,err}
 check:=func(bytes uint64)error{
  v.mu.Lock()
  defer v.mu.Unlock()
  if v.poisoned||root.poisoned{return ErrStorageAccountingPoisoned}
  if bytes>root.used{root.poisoned=true;return ErrStorageAccountingPoisoned}
  return nil
 }
 if err:=check(0);err!=nil{return 0,err}
 before,err:=policy.Inspect(ctx,rootID,objectID)
 if err!=nil{return 0,err}
 if !validReclamationFootprint(before){return 0,errors.Join(ErrReclamationProof,a.PoisonRoot(rootID))}
 if before==(ReclamationFootprint{}){return 0,nil}
 if err:=check(before.Bytes);err!=nil{return 0,err}
 if err:=ctx.Err();err!=nil{return 0,err}
 if err:=policy.Reclaim(ctx,rootID,objectID,before);err!=nil{
  // A cancelled or failed removal may already have changed the namespace.
  return 0,errors.Join(err,a.PoisonRoot(rootID))
 }
 if policy.VerifyAbsent!=nil{
  if err:=policy.VerifyAbsent(ctx,rootID,objectID);err!=nil{
   return 0,errors.Join(err,ErrReclamationProof,a.PoisonRoot(rootID))
  }
 }else{
  after,err:=policy.Inspect(ctx,rootID,objectID)
  if err!=nil||after!=(ReclamationFootprint{}){
   return 0,errors.Join(err,ErrReclamationProof,a.PoisonRoot(rootID))
  }
 }
 // Do not credit a poisoned ledger, even when an unrelated concurrent
 // transaction poisoned it while the object was being removed.
 unlock:=root.budget.lock();defer unlock()
 v.mu.Lock()
 defer v.mu.Unlock()
 if v.poisoned||root.poisoned||before.Bytes>root.used{
  root.poisoned=true
  return 0,ErrStorageAccountingPoisoned
 }
 root.used-=before.Bytes
 if root.budget!=nil{root.budget.used-=before.Bytes}
 return before.Bytes,nil
}
