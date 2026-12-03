// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"
)

// IndependentPoolAccounting is the sender adapter to the trusted physical
// volume reservation authority. Reserve must translate normal capacity
// denial to ErrIndependentPoolCapacity, but must not translate corruption
// or loss of accounting authority into ordinary backpressure. Finish must
// charge all surviving growth, including an interrupted provisional copy.
// Poison blocks further allocation until exclusive measured reconciliation.
// No callback may grant access to another producer's private evidence.
type IndependentPoolAccounting struct{
 Reserve func(bytes uint64)(finish func(actualGrowth uint64)error,err error)
 CreditReclamation func(bytes uint64)error // legacy in-process tests only
 // ReclaimGeneration delegates the complete verified deletion and credit
 // transaction to the authority. No local deletion or byte credit follows.
 ReclaimGeneration func(context.Context,IndependentPoolWork)error
 Poison func()error
}

func (a *IndependentPoolAccounting)validate()error{
 if a==nil||a.Reserve==nil||a.Poison==nil||(a.CreditReclamation==nil)==(a.ReclaimGeneration==nil){
  return errors.New("FI pool accounting requires complete capacity authority")
 }
 return nil
}

// poolGenerationOccupancy measures one generation's entire private pool
// footprint, including interrupted staging and delivered tombstones. The
// caller exclusively owns this generation; unrelated lanes are not scanned
// recursively and cannot affect the measured delta. Logical file lengths
// are charged here; physical-volume free space is checked by the authority.
func poolGenerationOccupancy(pool,id string)(uint64,error){
 if !filepath.IsAbs(pool)||!independentClaimSafeID(id){return 0,errors.New("FI pool accounting generation identity invalid")}
 entries,err:=os.ReadDir(pool)
 if err!=nil{return 0,err}
 var total uint64
 for _,e:=range entries{
  name:=e.Name()
  if name!="generation-"+id&&name!=poolDeliveredPrefix+id&&!strings.HasPrefix(name,".pool-stage-"+id+"-"){continue}
  path:=filepath.Join(pool,name)
  if !e.IsDir()||e.Type()&os.ModeSymlink!=0{return 0,errors.New("FI pool accounting object is not a real directory")}
  err:=filepath.WalkDir(path,func(path string,entry os.DirEntry,err error)error{
   if err!=nil{return err}
   if entry.Type()&os.ModeSymlink!=0{return errors.New("FI pool accounting encountered symlink/reparse entry")}
   if entry.IsDir(){return nil}
   info,err:=entry.Info()
   if err!=nil{return err}
   if !info.Mode().IsRegular()||info.Size()<0{return errors.New("FI pool accounting encountered nonregular artifact")}
   n:=uint64(info.Size())
   if n>^uint64(0)-total{return errors.New("FI pool accounting generation size overflow")}
   total+=n
   return nil
  })
  if err!=nil{return 0,err}
 }
 return total,nil
}

func stageAccountedPoolGeneration(ctx context.Context,c IndependentPoolSchedule,lane IndependentPoolLane,id string,size uint64)error{
 a:=c.Accounting
 if err:=a.validate();err!=nil{return err}
 before,err:=poolGenerationOccupancy(c.Pool,id)
 if err!=nil{return errors.Join(err,a.Poison())}
 // Interrupted provisional files must be reconciled before retrying, not
 // silently overwritten or excluded from the shared capacity calculation.
 if before!=0{return errors.Join(errors.New("FI pool staging has existing bytes requiring recovery"),a.Poison())}
 finish,err:=a.Reserve(size)
 if err!=nil{return err}
 if finish==nil{return errors.Join(errors.New("FI pool reservation has no settlement authority"),a.Poison())}
 _,stageErr:=StageIndependentPoolGeneration(ctx,lane.ClaimRoot,c.Pool,c.SourceID,size)
 after,err:=poolGenerationOccupancy(c.Pool,id)
 if err!=nil{
  // Unknown surviving growth: never release an uncertain reservation.
  return errors.Join(stageErr,err,a.Poison())
 }
 if after>size{return errors.Join(stageErr,fmt.Errorf("FI pool grew beyond reserved bytes: %d > %d",after,size),a.Poison())}
 settleErr:=finish(after)
 if settleErr!=nil{return errors.Join(stageErr,settleErr,a.Poison())}
 if stageErr==nil&&after!=size{return errors.Join(errors.New("FI staged pool occupancy differs from exact generation"),a.Poison())}
 return stageErr
}

func reclaimAccountedPoolGeneration(ctx context.Context,c IndependentPoolSchedule,w IndependentPoolWork)error{
 a:=c.Accounting
 if err:=a.validate();err!=nil{return err}
 if a.ReclaimGeneration!=nil{return a.ReclaimGeneration(ctx,w)}
 before,err:=poolGenerationOccupancy(c.Pool,w.GenerationID)
 if err!=nil{return errors.Join(err,a.Poison())}
 reclaimErr:=ReclaimClosedPoolGeneration(ctx,c.Pool,c.SourceID,w)
 after,err:=poolGenerationOccupancy(c.Pool,w.GenerationID)
 if err!=nil{return errors.Join(reclaimErr,err,a.Poison())}
 if after>before{return errors.Join(reclaimErr,errors.New("FI pool grew during reclamation"),a.Poison())}
 // A failed but partially completed reclamation may have actually removed
 // bytes. Credit only after the exact ACK-gated routine was invoked and
 // the surviving footprint was measured. On failure retain the capacity
 // conservatively and require reconciliation instead of crediting blindly.
 if reclaimErr!=nil{
  if after!=before{return errors.Join(reclaimErr,a.Poison())}
  return reclaimErr
 }
 if before>after{
  if err:=a.CreditReclamation(before-after);err!=nil{return errors.Join(err,a.Poison())}
 }
 if after!=0{return errors.Join(errors.New("FI acknowledged pool object has remaining staging bytes"),a.Poison())}
 return nil
}
