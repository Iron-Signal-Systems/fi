// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
)

// IndependentWorkingAccounting is the sender's capability for a single
// physical working root. It is not the shared compressed pool ledger.
// No byte-credit operation is provided. Native custody and reclamation
// authority must be admitted independently before production activation.
type IndependentWorkingAccounting struct{
 // DirectPool keeps only receipts and the original source on working storage.
 DirectPool bool
 Reserve func(uint64)(func(uint64)error,error)
 Poison func()error
 // TransactionBudget is this lane's share of protected working space.
 // Zero is permitted only for the earlier diagnostic scheduler.
 TransactionBudget uint64
 // ReclaimWorking delegates exact retired originals, snapshot and local
 // sealed copy removal after both durable handoff receipts. A nil hook
 // is retained for the legacy unbounded development path only.
 ReclaimWorking func(context.Context,string)error
}
func(a *IndependentWorkingAccounting)validate()error{
 if a==nil||a.Reserve==nil||a.Poison==nil{return errors.New("FI sender working capacity authority incomplete")}
 return nil
}
func senderPrivateFootprint(path string)(uint64,error){
 info,err:=os.Lstat(path)
 if errors.Is(err,os.ErrNotExist){return 0,nil}
 if err!=nil{return 0,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return 0,errors.New("FI sender private footprint is not a real directory")}
 var total uint64
 err=filepath.WalkDir(path,func(_ string,e os.DirEntry,err error)error{
  if err!=nil{return err}
  if e.Type()&os.ModeSymlink!=0{return errors.New("FI sender private footprint contains a link")}
  if e.IsDir(){return nil}
  i,err:=e.Info();if err!=nil{return err}
  if !i.Mode().IsRegular()||i.Size()<0||uint64(i.Size())>^uint64(0)-total{return errors.New("FI sender private footprint invalid")}
  total+=uint64(i.Size());return nil
 })
 return total,err
}

// Account only positive retained growth of the exclusive private object.
// Failed operations may leave bounded private work, which must be charged.
// A shrinking footprint is never an authorization to credit the ledger.
func settleSenderWorking(a *IndependentWorkingAccounting,finish func(uint64)error,before,peak uint64,after func()(uint64,error),operationErr error)error{
 fail:=func(err error)error{return errors.Join(operationErr,err,a.Poison())}
 if finish==nil{return fail(errors.New("FI sender working reservation has no settlement"))}
 used,err:=after()
 if err!=nil{return fail(err)}
 var growth uint64
 if used>before{growth=used-before}
 if growth>peak{return fail(fmt.Errorf("FI sender working allocation exceeded reservation: %d > %d",growth,peak))}
 if err:=finish(growth);err!=nil{return fail(err)}
 return operationErr
}

// sealAccountedWorkingClaim reserves a new snapshot only if one does not
// exist, plus the hard encoded stream ceiling and signed metadata bound.
// The active claim is exclusive to this rollover worker. Closed receipts
// and producer spools are never included in this footprint measurement.
func sealAccountedWorkingClaim(ctx context.Context,c IndependentPoolSchedule,lane IndependentPoolLane,claim IndependentClaim,a *IndependentWorkingAccounting)(g TransportGeneration,err error){
 if err=a.validate();err!=nil{return g,err}
 if err=claim.validate();err!=nil{return g,err}
 active:=independentClaimDir(lane.ClaimRoot)
 before,err:=senderPrivateFootprint(active)
 if err!=nil{return g,errors.Join(err,a.Poison())}
 // Metadata encoder enforces a 512 KiB bound; reserve one MiB to
 // leave headroom without trusting a client-reported certificate size.
 const metadata=uint64(1<<20)
 if c.MaxGenerationBytes>^uint64(0)-metadata{return g,errors.New("FI sender seal capacity overflow")}
 peak:=c.MaxGenerationBytes+metadata
 snapshot:=filepath.Join(active,"snapshot")
 if _,err:=os.Lstat(snapshot);errors.Is(err,os.ErrNotExist){
  var snapshotBytes uint64
  for _,m:=range claim.Members{
   path:=filepath.Join(lane.Spool,"batch-"+m.BatchID+".manifest.json")
   proof,err:=readIndependentClaimMember(path)
   if err!=nil||proof!=m{return g,errors.Join(err,errors.New("FI snapshot reservation differs from immutable claim"))}
   info,err:=os.Lstat(path)
   if err!=nil{return g,err}
   if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>1<<20{return g,errors.New("FI snapshot reservation manifest invalid")}
   n:=uint64(m.DataBytes)
   if n>^uint64(0)-uint64(info.Size()){return g,errors.New("FI snapshot capacity overflow")}
   n+=uint64(info.Size())
   if n>^uint64(0)-snapshotBytes{return g,errors.New("FI snapshot capacity overflow")}
   snapshotBytes+=n
  }
  if snapshotBytes>c.MaxGenerationBytes||snapshotBytes>^uint64(0)-peak{return g,errors.New("FI snapshot exceeds generation bound")}
  peak+=snapshotBytes
 }else if err!=nil{return g,err}
 finish,err:=a.Reserve(peak)
 if err!=nil{return g,err}
 if finish==nil{return g,errors.Join(errors.New("FI sender working reservation has no settlement"),a.Poison())}
 if c.SealBounded!=nil{g,err=c.SealBounded(ctx,lane,c.MaxGenerationBytes)}else{g,err=c.Seal(ctx,lane)}
 err=settleSenderWorking(a,finish,before,peak,func()(uint64,error){return senderPrivateFootprint(active)},err)
 return g,err
}

// The caller has already checked for a durable, exact existing receipt.
// This helper owns only the new temporary and final file. It never
// scans peer claims and never credits previously accounted bytes.
func persistAccountedSenderReceipt(dir,name,prefix string,raw []byte,a *IndependentWorkingAccounting)error{
 return persistBoundedAccountedSenderReceipt(dir,name,prefix,raw,1<<20,a)
}

// Only explicitly reviewed receipt formats may request a larger bound.
func persistBoundedAccountedSenderReceipt(dir,name,prefix string,raw []byte,max int,a *IndependentWorkingAccounting)(retErr error){
 if err:=a.validate();err!=nil{return err}
 if max<=0||max>4<<20||len(raw)==0||len(raw)>max{return errors.New("FI sender receipt exceeds bound")}
 path:=filepath.Join(dir,name)
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return errors.Join(err,errors.New("FI receipt appeared before reservation"))}
 peak:=uint64(len(raw))
 finish,err:=a.Reserve(peak)
 if err!=nil{return err}
 if finish==nil{return errors.Join(errors.New("FI receipt reservation missing settlement"),a.Poison())}
 var temporary string
 defer func(){
  retErr=settleSenderWorking(a,finish,0,peak,func()(uint64,error){
   var used uint64
   for _,p:=range []string{temporary,path}{
    if p==""{continue}
    info,err:=os.Lstat(p)
    if errors.Is(err,os.ErrNotExist){continue}
    if err!=nil{return 0,err}
    if !info.Mode().IsRegular()||info.Size()<0||uint64(info.Size())>^uint64(0)-used{return 0,errors.New("FI receipt footprint invalid")}
    used+=uint64(info.Size())
   }
   return used,nil
  },retErr)
 }()
 f,err:=os.CreateTemp(dir,prefix)
 if err!=nil{return err}
 temporary=f.Name()
 n,err:=f.Write(raw)
 if err!=nil||n!=len(raw){return errors.Join(err,io.ErrShortWrite,f.Close())}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 return publishGenerationDirectory(temporary,path)
}

// WorkingGenerationCeiling reserves two complete streams (snapshot and
// encoded output) and eight MiB for the maximum four MiB claim intent,
// one MiB signed metadata, two one MiB handoff receipts and one MiB ACK.
// This is a per-active-claim bound, not a retention limit for receipts.
func WorkingGenerationCeiling(budget,configured uint64)(uint64,error){
 const metadata=uint64(8<<20)
 if budget<=metadata||configured<=128{return 0,errors.New("FI protected working transaction budget too small")}
 limit:=(budget-metadata)/2
 if limit>configured{limit=configured}
 if _,err:=generationPartitionBudget(limit);err!=nil{return 0,err}
 return limit,nil
}
