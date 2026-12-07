// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/securityevent"
 "golang.org/x/sys/windows"
)

const securityCleanupName="security-floor.json"
const securityCleanupStage=ficustody.BoundedSecurityFloorStageName

type securityWorkingCleanup struct{
 a *ficustody.StorageAccounting
 scope poolReclaimScope
 source,state string
 continuityRoot string
 anchor securitycapture.Anchor
 continuitySchedule securityContinuitySchedule
}
func newSecurityWorkingCleanup(a *ficustody.StorageAccounting,c StartupConfig,roots []ficustody.BoundedRootWitness)(*securityWorkingCleanup,error){
 if a==nil{return nil,ficustody.ErrAccountingAccess}
 for _,l:=range c.Placement.Lanes{
  if l.Producer.ID!=ficustody.SecurityProducer{continue}
  if l.WorkingRoot!=c.Placement.Anchor{return nil,ficustody.ErrAccountingAccess}
  s,err:=newPoolReclaimScope(c,roots,c.SourceID,l.Drive+"-"+string(ficustody.SecurityProducer))
  if err!=nil{return nil,err}
  anchor:=securitycapture.NewAnchor(c.SourceID,"",true)
  if _,err:=securitycapture.ReadWorkingAnchor(l.Producer.Capture,anchor);err!=nil{return nil,err}
  continuityRoot:=s.workingRootID()
  if c.independentCapacity(){continuityRoot,err=ficustody.SecurityContinuityRootID(s.working.Identity.FinalPath);if err!=nil{return nil,err}}
  return &securityWorkingCleanup{a:a,scope:s,source:l.Producer.Capture,state:filepath.Join(l.Producer.State,"security-processing.json"),continuityRoot:continuityRoot,anchor:anchor},nil
 }
 return nil,ficustody.ErrAccountingAccess
}
func(t *securityWorkingCleanup)rootID()string{return t.scope.workingRootID()}

func(t *securityWorkingCleanup)read(dir string)(*securitycapture.WorkingCleanup,[]byte,error){
 if _,err:=os.Lstat(filepath.Join(dir,securityCleanupStage));!errors.Is(err,os.ErrNotExist){return nil,nil,errors.Join(err,ficustody.ErrReclamationProof)}
 r,err:=securitycapture.ReadWorkingCleanup(t.source,t.anchor,filepath.Join(dir,securityCleanupName))
 if err!=nil||r==nil{return r,nil,err}
 raw,err:=r.Encoded()
 return r,raw,err
}

func(t *securityWorkingCleanup)publish(dir string,old []byte,r securitycapture.WorkingCleanup)error{
 raw,err:=r.Encoded()
 if err!=nil{return err}
 reservation,err:=t.a.ReserveRetirementMetadata(t.scope.metadataRootID(),strings.ToLower(t.scope.working.VolumeGUID),uint64(len(raw)))
 if err!=nil{return err}
 poison:=func(e error)error{return errors.Join(e,t.a.PoisonRoot(t.rootID()))}
 stage,path:=filepath.Join(dir,securityCleanupStage),filepath.Join(dir,securityCleanupName)
 f,err:=os.OpenFile(stage,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return poison(err)}
 n,e:=f.Write(raw)
 if err:=errors.Join(e,f.Sync(),f.Close());err!=nil{return poison(err)}
 if n!=len(raw){return poison(io.ErrShortWrite)}
 from,err:=windows.UTF16PtrFromString(stage);if err!=nil{return poison(err)}
 to,err:=windows.UTF16PtrFromString(path);if err!=nil{return poison(err)}
 flags:=uint32(windows.MOVEFILE_WRITE_THROUGH)
 if len(old)>0{flags|=windows.MOVEFILE_REPLACE_EXISTING}
 if err:=windows.MoveFileEx(from,to,flags);err!=nil{return poison(err)}
 got,actual,err:=t.read(dir)
 if err!=nil||got==nil||got.SHA256!=r.SHA256||!bytes.Equal(actual,raw){return poison(errors.Join(err,ficustody.ErrReclamationProof))}
 if err:=reservation.Finish(uint64(len(raw)));err!=nil{return poison(err)}
 if len(old)>0{if err:=t.a.CreditVerifiedReclamation(t.scope.metadataRootID(),uint64(len(old)));err!=nil{return poison(err)}}
 return nil
}
func(t *securityWorkingCleanup)remove(ctx context.Context,r securitycapture.WorkingCleanup)error{
 files,err:=r.Remaining(t.source)
 if err!=nil{return err}
 w,s:=t.scope.working,t.scope.writers
 for _,f:=range files{
  if err:=ctx.Err();err!=nil{return err}
  _,err:=t.a.ReclaimVerifiedObject(ctx,t.rootID(),f.Name,ficustody.VerifiedReclamation{
   Inspect:func(ctx context.Context,root,id string)(ficustody.ReclamationFootprint,error){
    if root!=t.rootID()||id!=f.Name{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
    return ficustody.MeasureBoundedSecurityWorkingFile(ctx,w,s,f.Name,f.SHA256,f.Bytes)
   },
   Reclaim:func(ctx context.Context,root,id string,before ficustody.ReclamationFootprint)error{
    if root!=t.rootID()||id!=f.Name{return ficustody.ErrAccountingAccess}
    return ficustody.DeleteBoundedSecurityWorkingFile(ctx,w,s,f.Name,f.SHA256,f.Bytes,before)
   },
  })
  if err!=nil{return err}
 }
 left,err:=r.Remaining(t.source)
 if err!=nil||len(left)!=0{return errors.Join(err,ficustody.ErrReclamationProof)}
 return nil
}
func(t *securityWorkingCleanup)step(ctx context.Context,recoveryOnly bool)error{
 guard,err:=ficustody.TryBoundedCleanupGuard(t.scope.working,t.scope.writers,true)
 if errors.Is(err,ficustody.ErrCleanupBusy)&&!recoveryOnly{return nil}
 if err!=nil{return err}
 err=t.stepGuarded(ctx,recoveryOnly)
 return errors.Join(err,guard.Close())
}

// Caller owns the exclusive native cleanup guard.
func(t *securityWorkingCleanup)stepGuarded(ctx context.Context,recoveryOnly bool)error{
 return ficustody.WithPinnedBoundedRetirementState(t.scope.working,t.scope.writers,func(dir string)error{
  // Validate the committed floor before discarding uncommitted staging.
  // Startup inventory has already charged the exact temporary bytes.
  if recoveryOnly{
   if _,err:=securitycapture.ReadWorkingCleanup(t.source,t.anchor,filepath.Join(dir,securityCleanupName));err!=nil{return err}
   n,err:=ficustody.DiscardBoundedSecurityFloorStage(ctx,t.scope.working,t.scope.writers,dir)
   if err!=nil{return err}
   if n!=0{if err:=t.a.CreditVerifiedReclamation(t.scope.metadataRootID(),n);err!=nil{return err}}
  }
  prior,old,err:=t.read(dir)
  if err!=nil{return err}
  if prior!=nil{
   if err:=t.remove(ctx,*prior);err!=nil{return err}
   if err:=t.reclaimRetiredReceipt(ctx,*prior);err!=nil{return err}
  }
  if recoveryOnly{return nil}
  // The exclusive cleanup guard also excludes all continuity writers.
  // Reconcile accumulated replacement shrink before admitting more metadata.
  if t.continuityRoot!=t.rootID(){
   if err:=t.reconcileContinuity(ctx);err!=nil{return err}
  }
  initial,err:=securitycapture.ReadWorkingAnchor(t.source,t.anchor)
  if err!=nil{return err}
  if err:=t.reclaimCompletedProcessing(ctx,initial);err!=nil{return err}
  // Drain a bounded number of already eligible groups per pass. The
  // cleanup guard must return to processing regularly; no backlog-sized
  // exclusive lock or five-second penalty per tiny receipt.
  deadline:=time.Now().Add(500*time.Millisecond)
  for groups:=0;groups<8;groups++{
  if groups>0&&!time.Now().Before(deadline){break}
  before:=initial
  if prior!=nil{before=prior.After()}
  receipt,ok,err:=securityevent.NextWorkingCleanupReceipt(t.state,initial,before)
  if err!=nil||!ok{return err}
  verify:=func(ctx context.Context,b,e securitycapture.Cursor,segs []securitycapture.Segment)(string,bool,error){
   return securityevent.VerifyWorkingCleanupSource(ctx,receipt,b,e,segs,func(ctx context.Context,m []spool.ReleasedBatch)(string,bool,error){
    if err:=t.scope.verifyRetentionRoots();err!=nil{return "",false,err}
    covered,err:=transportsender.VerifyPoolCheckpointCoverage(ctx,t.scope.route.Spool,t.scope.route.ClaimRoot,t.scope.pool.Spec.Path,t.scope.source,m)
    if err!=nil{return "",false,err}
    if err:=t.scope.verifyRetentionRoots();err!=nil{return "",false,err}
    return covered.ProofSHA256,covered.Complete,nil
   })
  }
  next,ok,err:=securitycapture.PrepareWorkingCleanup(ctx,t.source,t.anchor,prior,before,receipt.After,verify)
  if err!=nil||!ok{return err}
  // The exact receipt is already verified by the raw custody proof.
  // Commit its file identity before any deletion, then retire it only
  // after all raw files are proved absent. A restart uses this same floor.
  receiptRaw,err:=json.Marshal(receipt);if err!=nil{return err}
  next,err=next.BindRetentionReceiptFile(receiptRaw);if err!=nil{return err}
  _,releaseSHA,releaseBytes,err:=spool.CheckpointReleaseIdentity(receipt.Members);if err!=nil{return err}
  next,err=next.BindReleaseFile(releaseSHA,releaseBytes);if err!=nil{return err}
  if err:=t.publish(dir,old,next);err!=nil{return err}
  if err:=t.remove(ctx,next);err!=nil{return err}
  if err:=t.reclaimRetiredReceipt(ctx,next);err!=nil{return err}
  old,err=next.Encoded()
  if err!=nil{return err}
  prior=&next
  }
  return nil
 })
}
// This scheduler is used only under the existing exclusive cleanup
// guard. It never trusts a client-supplied byte count or credits a cached
// measurement. The next actual measurement still uses native proof.
func(t *securityWorkingCleanup)reconcileContinuity(ctx context.Context)error{
 usage,err:=t.a.Usage(t.continuityRoot)
 if err!=nil{return err}
 now:=time.Now()
 due,err:=t.continuitySchedule.due(now,usage)
 if err!=nil{return err}
 if !due{return nil}
 if err:=t.a.ReconcileQuiescentMetadata(t.continuityRoot,func()(uint64,error){
  return ficustody.MeasureSecurityContinuityBytes(ctx,t.scope.working,t.scope.writers,storageInventoryNodeLimit)
 });err!=nil{return err}
 t.continuitySchedule.last=time.Now()
 return nil
}

func(t *securityWorkingCleanup)run(ctx context.Context){
 // Completed transient metadata is a processing admission fence.
 // Back off only when no artifact exists. As soon as one is observed,
 // restore the prompt 250ms cadence, including guard contention/errors.
 timer:=time.NewTimer(securityCleanupActivePoll)
 defer timer.Stop()
 last,nextRaw:=time.Time{},time.Time{}
 var poll securityCleanupPoll
 for{
  select{case <-ctx.Done():return;case <-timer.C:}
  now:=time.Now()
  var err error
  if !now.Before(nextRaw){
   err=t.step(ctx,false)
   nextRaw=now.Add(5*time.Second)
  }
  found:=false
  if err==nil{
   found,err=t.tryProcessingCleanup(ctx)
  }
  if err!=nil&&ctx.Err()==nil&&time.Since(last)>=30*time.Second{
   fmt.Fprintf(os.Stderr,"FI Security working cleanup: %v\n",err)
   last=time.Now()
  }
  delay:=poll.next(found,err)
  if until:=time.Until(nextRaw);until<delay{delay=max(until,0)}
  timer.Reset(delay)
 }
}

// The processing owner holds the existing per-volume read guard while
// validating and consuming the current cleanup checkpoint. Raw capture
// continues independently and never acquires the guard.
func ReadSecurityWorkingCleanup(w ficustody.BoundedRootWitness,s ficustody.IndependentWriterSIDs,source string,anchor securitycapture.Anchor)(*securitycapture.WorkingCleanup,error){
 l,err:=ficustody.NewFourProducerWindowsLayout(w.Spec.Path)
 if err!=nil{return nil,err}
 p,err:=l.Producer(ficustody.SecurityProducer)
 if err!=nil||source!=p.Capture{return nil,errors.Join(err,ficustody.ErrAccountingAccess)}
 var r *securitycapture.WorkingCleanup
 err=ficustody.WithPinnedBoundedRetirementState(w,s,func(dir string)error{
  if _,err:=os.Lstat(filepath.Join(dir,securityCleanupStage));!errors.Is(err,os.ErrNotExist){return errors.Join(err,ficustody.ErrReclamationProof)}
  var err error
  r,err=securitycapture.ReadWorkingCleanup(source,anchor,filepath.Join(dir,securityCleanupName))
  if err!=nil||r==nil{return err}
  files,err:=r.Remaining(source)
  if err!=nil||len(files)!=0{return errors.Join(err,ficustody.ErrReclamationProof)}
  return nil
 })
 return r,err
}


// The same cleanup write guard that protects raw retirement prevents a
// producer from replacing these exact processing artifacts during proof
// verification and measured unlink. Pending is always retired first.
func(t *securityWorkingCleanup)reclaimCompletedProcessing(ctx context.Context,initial securitycapture.Cursor)error{
 files,err:=securityevent.CompletedProcessingArtifacts(t.state,initial)
 if err!=nil{return err}
 w,s:=t.scope.working,t.scope.writers
 for _,file:=range files{
  f:=file
  account:=t.rootID()
  if ficustody.IsSecurityContinuityName(f.Name){account=t.continuityRoot}
  _,err:=t.a.ReclaimVerifiedObject(ctx,account,f.Name,ficustody.VerifiedReclamation{
   Inspect:func(ctx context.Context,root,id string)(ficustody.ReclamationFootprint,error){
    if root!=account||id!=f.Name{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
    return ficustody.MeasureBoundedSecurityProcessingArtifact(ctx,w,s,f.Name,f.SHA256,f.Bytes)
   },
   Reclaim:func(ctx context.Context,root,id string,before ficustody.ReclamationFootprint)error{
    if root!=account||id!=f.Name{return ficustody.ErrAccountingAccess}
    return ficustody.DeleteBoundedSecurityProcessingArtifact(ctx,w,s,f.Name,f.SHA256,f.Bytes,before)
   },
  })
  if err!=nil{return err}
 }
 return nil
}


func(t *securityWorkingCleanup)tryProcessingCleanup(ctx context.Context)(bool,error){
 // Avoid opening native guards and rereading completed raw floors while
 // idle. A subsequent poll or the full cleanup will see new artifacts.
 found:=false
 for _,suffix:=range []string{".pending",".group",".stage"}{
  if _,err:=os.Lstat(t.state+suffix);err==nil{found=true;break}else if !errors.Is(err,os.ErrNotExist){return false,err}
 }
 if !found{return false,nil}
 guard,err:=ficustody.TryBoundedCleanupGuard(t.scope.working,t.scope.writers,true)
 if errors.Is(err,ficustody.ErrCleanupBusy){return true,nil}
 if err!=nil{return true,err}
 initial,err:=securitycapture.ReadWorkingAnchor(t.source,t.anchor)
 if err==nil{err=t.reclaimCompletedProcessing(ctx,initial)}
 return true,errors.Join(err,guard.Close())
}

func(t *securityWorkingCleanup)reclaimRetiredReceipt(ctx context.Context,r securitycapture.WorkingCleanup)error{
 if r.ReceiptFileSHA256==""{return nil}
 // Do not retire the source receipt until the floor's raw cleanup is
 // complete. The guard excludes new processor checkpoint mutations.
 left,err:=r.Remaining(t.source)
 if err!=nil||len(left)!=0{return errors.Join(err,ficustody.ErrReclamationProof)}
 if r.ReleaseFileSHA256!=""{
  if err:=t.reclaimRetiredRelease(ctx,r);err!=nil{return err}
 }
 seq:=r.After().Sequence
 name:=fmt.Sprintf("security-processing.json.retention-%020d.json",seq)
 w,s:=t.scope.working,t.scope.writers
 _,err=t.a.ReclaimVerifiedObject(ctx,t.continuityRoot,name,ficustody.VerifiedReclamation{
  Inspect:func(ctx context.Context,root,id string)(ficustody.ReclamationFootprint,error){
   if root!=t.continuityRoot||id!=name{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
   return ficustody.MeasureBoundedSecurityRetentionReceipt(ctx,w,s,seq,r.ReceiptFileSHA256,r.ReceiptFileBytes)
  },
  Reclaim:func(ctx context.Context,root,id string,before ficustody.ReclamationFootprint)error{
   if root!=t.continuityRoot||id!=name{return ficustody.ErrAccountingAccess}
   return ficustody.DeleteBoundedSecurityRetentionReceipt(ctx,w,s,seq,r.ReceiptFileSHA256,r.ReceiptFileBytes,before)
  },
 })
 return err
}

func(t *securityWorkingCleanup)reclaimRetiredRelease(ctx context.Context,r securitycapture.WorkingCleanup)error{
 // The caller holds the exclusive cleanup guard (producer recovery is
 // excluded). The publication boundary also excludes sender release reads.
 guard,err:=spool.AcquirePublishBoundaryContext(ctx,t.scope.route.Spool)
 if err!=nil{return err}
 sha,size:=r.ReleaseFileSHA256,r.ReleaseFileBytes
 name:="release-"+sha+".json"
 w,s:=t.scope.working,t.scope.writers
 _,err=t.a.ReclaimVerifiedObject(ctx,t.continuityRoot,name,ficustody.VerifiedReclamation{
  Inspect:func(ctx context.Context,root,id string)(ficustody.ReclamationFootprint,error){
   if root!=t.continuityRoot||id!=name{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
   return ficustody.MeasureBoundedSecurityReleaseReceipt(ctx,w,s,sha,size)
  },
  Reclaim:func(ctx context.Context,root,id string,before ficustody.ReclamationFootprint)error{
   if root!=t.continuityRoot||id!=name{return ficustody.ErrAccountingAccess}
   return ficustody.DeleteBoundedSecurityReleaseReceipt(ctx,w,s,sha,size,before)
  },
 })
 return errors.Join(err,guard.Close())
}
