// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "errors"
 "fmt"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
)

// SenderRuntimeLane binds the native producer spool and same-volume claim
// root to a working-capacity capability. It grants no private producer
// state, work, or capture access.
type SenderRuntimeLane struct{
 Witness ficustody.BoundedRuntimeLaneWitness
 Schedule transportsender.IndependentPoolLane
 Capacity *RootCapacity
 ReceiptCapacity *RootCapacity
 // Nonempty only for a natively admitted alternate lane. The original
 // working witness remains the authority for source release and USN proof.
 SpilloverReleaseSource string
}
type SenderRuntime struct{
 directPool bool
 sharedSpillover bool
 session *CapacitySession
 State ficustody.BoundedRootWitness
 StateCapacity *RootCapacity
 Pool ficustody.BoundedRootWitness
 PoolCapacity *RootCapacity
 Lanes []SenderRuntimeLane
}

// OpenSenderRuntime verifies the shared sender state, single pool, and
// every producer lane before constructing the delivery scheduler. A
// separate native source attestation and ACK-gated reclamation policy
// are required before starting the scheduler. No legacy sender stage or
// process-local fallback ledger is created.
func OpenSenderRuntime(ctx context.Context,c StartupConfig,poolGUID string)(*SenderRuntime,error){
 if ctx==nil||poolGUID==""||len(c.Placement.Anchor)<3||len(c.Placement.Lanes)==0{return nil,ficustody.ErrAccountingAccess}
 state,err:=ficustody.AdmitBoundedSenderState(c.Placement,c.Writers,c.SourceGUIDs[c.Placement.Anchor[:1]])
 if err!=nil{return nil,err}
 pool,err:=ficustody.AdmitBoundedAccountingRoot(c.Placement.SenderPool,c.Writers,poolGUID)
 if err!=nil{return nil,err}
 routes,err:=senderScheduleLanes(c.Placement)
 if err!=nil{return nil,err}
 var witnesses []ficustody.BoundedRuntimeLaneWitness
 for _,lane:=range c.Placement.Lanes{
  w,err:=ficustody.AdmitBoundedRuntimeLane(c.Placement,c.Writers,lane.Drive,ficustody.IndependentRuntimeRole{Producer:lane.Producer.ID,Sender:true},c.SourceGUIDs[lane.Drive])
  if err!=nil{return nil,err}
  witnesses=append(witnesses,w)
 }
 session,err:=OpenCapacitySession(ctx)
 if err!=nil{return nil,err}
 fail:=func(err error)(*SenderRuntime,error){return nil,errors.Join(err,session.Close())}
 stateCap,err:=session.bindAdmittedRoot(state)
 if err!=nil{return fail(err)}
 if c.independentCapacity(){
  if stateCap.headroom!=0||stateCap.processing!=0{return fail(ficustody.ErrAccountingAccess)}
 }else if stateCap.headroom==0||stateCap.headroom!=c.TransactionHeadroom[state.Spec.Drive]{return fail(ficustody.ErrAccountingAccess)}
 poolCap,err:=session.bindAdmittedRoot(pool)
 if err!=nil{return fail(err)}
 if c.SharedSpillover{
  receipts,compression,err:=sharedPoolDrainWorkspace(c)
  if err!=nil{return fail(err)}
  if poolCap.headroom!=receipts||poolCap.processing!=compression{return fail(ficustody.ErrAccountingAccess)}
 }else if poolCap.headroom!=0||poolCap.processing!=0{return fail(ficustody.ErrAccountingAccess)}
 out:=&SenderRuntime{directPool:c.independentCapacity(),sharedSpillover:c.SharedSpillover,session:session,State:state,StateCapacity:stateCap,Pool:pool,PoolCapacity:poolCap}
 // Bind every lane independently. Only the legacy contract reuses
 // the containing volume capability.
 caps:=map[string]*RootCapacity{state.Identity.FinalPath:stateCap}
 for i,w:=range witnesses{
  var cap *RootCapacity
  if c.independentCapacity(){
   cap,err=session.bindAdmittedLane(c,w)
   if err!=nil{return fail(err)}
  }else{
   cap=caps[w.Root.Identity.FinalPath]
   if cap==nil{
    cap,err=session.bindAdmittedRoot(w.Root)
    if err!=nil{return fail(err)}
    caps[w.Root.Identity.FinalPath]=cap
   }
  }
  if c.independentCapacity(){
   if cap.headroom!=0{return fail(ficustody.ErrAccountingAccess)}
  }else if cap.headroom==0||cap.headroom!=c.TransactionHeadroom[w.Lane.Drive]{return fail(ficustody.ErrAccountingAccess)}
  receiptCap:=cap
  if c.independentCapacity(){
   receiptCap=caps[w.Root.Identity.FinalPath]
   if receiptCap==nil{
    receiptCap,err=session.bindAdmittedRoot(w.Root)
    if err!=nil{return fail(err)}
    caps[w.Root.Identity.FinalPath]=receiptCap
   }
   if receiptCap.headroom!=0||receiptCap.processing!=0||receiptCap.root==cap.root{return fail(ficustody.ErrAccountingAccess)}
  }
  out.Lanes=append(out.Lanes,SenderRuntimeLane{Witness:w,Schedule:routes[i],Capacity:cap,ReceiptCapacity:receiptCap})
  if c.SharedSpillover{
   if !out.directPool{return fail(ficustody.ErrAccountingAccess)}
   alt,err:=ficustody.AdmitSenderSpillover(c.Placement,c.Writers,w.Lane,poolGUID)
   if err!=nil{return fail(err)}
   if alt.Partition.Pool!=pool{return fail(ficustody.ErrReclamationProof)}
   partition,err:=bindCapacityRoot(session.client,pool)
   if err!=nil{return fail(err)}
   partition.root=strings.ToLower(alt.Partition.Partition.FinalPath)
   if partition.root==poolCap.root||len(partition.root)>256{return fail(ficustody.ErrAccountingAccess)}
   partition,err=session.verifyCapacity(partition,pool.Spec.MaxBytes,pool.Spec.MinFreeBytes)
   if err!=nil{return fail(err)}
   if partition.headroom!=0||partition.processing!=0{return fail(ficustody.ErrAccountingAccess)}
   out.Lanes=append(out.Lanes,SenderRuntimeLane{
    Witness:w,Schedule:transportsender.IndependentPoolLane{ID:routes[i].ID+"-spillover",Spool:alt.SpoolPath,ClaimRoot:alt.ClaimPath},
    Capacity:partition,ReceiptCapacity:partition,SpilloverReleaseSource:routes[i].Spool,
   })
  }
 }
 return out,nil
}

func senderScheduleLanes(p ficustody.BoundedPlacement)([]transportsender.IndependentPoolLane,error){
 var out []transportsender.IndependentPoolLane
 seen:=map[string]bool{}
 for _,l:=range p.Lanes{
  if l.Producer.Spool==""||l.Producer.FrozenRaw==""||l.Producer.SenderStage!=""||roleForProducer(l.Producer.ID)==""||len(l.Drive)!=1{return nil,ficustody.ErrAccountingAccess}
  id:=fmt.Sprintf("%s-%s",l.Drive,l.Producer.ID)
  if seen[id]{return nil,ficustody.ErrAccountingAccess}
  seen[id]=true
  out=append(out,transportsender.IndependentPoolLane{ID:id,Spool:l.Producer.Spool,ClaimRoot:l.Producer.FrozenRaw})
 }
 return out,nil
}
func(s *SenderRuntime) Close()error{
 if s==nil||s.session==nil{return ficustody.ErrAccountingAccess}
 return s.session.Close()
}

// WorkingAccounting adapts authenticated per-volume root capabilities to
// scheduler admission. A normal capacity denial is retryable; missing or
// poisoned authority remains fatal. This supplies no reclamation credits.
// Normalize only a proven non-mutating admission denial. Keep the original
// detail in the message, but do not expose an unrelated second error leaf
// to the sender retry classifier. Never downgrade uncertain mutations.
func senderCapacityError(err error)error{
 if ficustody.IsCapacityDenial(err){return fmt.Errorf("%w: %v",transportsender.ErrIndependentPoolCapacity,err)}
 return err
}

func(s *SenderRuntime) WorkingAccounting()(map[string]*transportsender.IndependentWorkingAccounting,error){
 if s==nil||len(s.Lanes)==0{return nil,ficustody.ErrAccountingAccess}
 out:=map[string]*transportsender.IndependentWorkingAccounting{}
 counts:=map[string]uint64{}
 for _,lane:=range s.Lanes{
  if lane.Capacity==nil||lane.Capacity.root==""{return nil,ficustody.ErrAccountingAccess}
  counts[lane.Capacity.root]++
 }
 for _,lane:=range s.Lanes{
  cap:=lane.Capacity
  if cap==nil||lane.Schedule.ID==""||out[lane.Schedule.ID]!=nil{return nil,ficustody.ErrAccountingAccess}
  budget:=cap.headroom/counts[cap.root]
  receipt:=cap
  if s.directPool{
   // The fixed eight MiB is an operation-format ceiling, NOT a
   // protected allocation. Actual writes reserve exact metadata bytes.
   receipt=lane.ReceiptCapacity
   if counts[cap.root]!=1||receipt==nil||receipt.limit<8<<20{return nil,ficustody.ErrAccountingAccess}
   if lane.SpilloverReleaseSource!=""{
    // The spillover partition owns both originals and sender receipts;
    // their accounting is intentionally shared. Native leaf ACLs still
    // isolate producer and sender writes.
    if receipt!=cap||!strings.HasSuffix(lane.Schedule.ID,"-spillover")||cap.headroom!=0||cap.processing!=0{return nil,ficustody.ErrAccountingAccess}
   }else if receipt.root==cap.root{return nil,ficustody.ErrAccountingAccess}
   budget=8<<20
  }else if _,err:=transportsender.WorkingGenerationCeiling(budget,^uint64(0));err!=nil{return nil,err}
  out[lane.Schedule.ID]=&transportsender.IndependentWorkingAccounting{
   TransactionBudget:budget,
   DirectPool:s.directPool,
   Reserve:func(n uint64)(func(uint64)error,error){
    finish,err:=receipt.Reserve(n)
    if err!=nil{return nil,senderCapacityError(err)}
    return finish,err
   },
   Poison:receipt.Poison,
   ReclaimWorking:func(ctx context.Context,id string)error{
    if ctx==nil{return ficustody.ErrAccountingAccess}
    if err:=ctx.Err();err!=nil{return err}
    // Do not cancel the wire while the authority owns an admitted deletion.
    // The native transport retains its connect and I/O budgets.
    client,err:=Connect(context.WithoutCancel(ctx),AuthorityServiceName)
    if err!=nil{return err}
    err=client.ReclaimWorking(cap.root,lane.Schedule.ID,id)
    return errors.Join(err,client.Close())
   },
  }
 }
 return out,nil
}

// PoolAccounting constructs the shared compressed pool adapter without
// granting the sender a general byte-credit capability. Reclamation uses
// a separate authenticated connection so hashing/deletion cannot block
// the shared reservation connection. A lost reply is not retried here.
func(s *SenderRuntime) PoolAccounting()(*transportsender.IndependentPoolAccounting,error){
 if s==nil||s.PoolCapacity==nil||len(s.Lanes)==0{return nil,ficustody.ErrAccountingAccess}
 lanes:=map[string]string{}
 for _,lane:=range s.Lanes{
  if lane.Schedule.ClaimRoot==""||lane.Schedule.ID==""||lanes[lane.Schedule.ClaimRoot]!=""{return nil,ficustody.ErrAccountingAccess}
  lanes[lane.Schedule.ClaimRoot]=lane.Schedule.ID
 }
 cap:=s.PoolCapacity
 return &transportsender.IndependentPoolAccounting{
  Reserve:func(n uint64)(func(uint64)error,error){
   reserve:=cap.Reserve
   if s.sharedSpillover{reserve=cap.ReserveProcessing}
   finish,err:=reserve(n)
   if err!=nil{return nil,senderCapacityError(err)}
   return finish,err
  },
  Poison:cap.Poison,
  ReclaimGeneration:func(ctx context.Context,w transportsender.IndependentPoolWork)error{
   lane:=lanes[w.ClaimRoot]
   if ctx==nil||lane==""{return ficustody.ErrAccountingAccess}
   if err:=ctx.Err();err!=nil{return err}
   c,err:=Connect(context.WithoutCancel(ctx),AuthorityServiceName)
   if err!=nil{return err}
   err=c.ReclaimPool(cap.root,lane,w.GenerationID)
   return errors.Join(err,c.Close())
  },
 },nil
}
