// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "bytes"
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "time"
 "fmt"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "golang.org/x/sys/windows"
)

const usnRetirementStateName="usn-floor.json"
const usnRetirementStageName=".usn-floor-stage"
const usnRetirementMaxBytes=12<<20

// This policy is authority-owned. No client can supply a path, byte
// count, floor, deletion callback or chosen file. The installed native
// volume and source seed determine all eligible names.
type usnRetirementTransaction struct{
 mu sync.Mutex
 a *ficustody.StorageAccounting
 working ficustody.BoundedRootWitness
 writers ficustody.IndependentWriterSIDs
 scope,source,state string
 accountingID string
 verify usncapture.RetentionCustodyVerifier
 original usncapture.Cursor
 idleBoundary usncapture.Cursor
 idleUntil time.Time
 schedule config.RetirementSettings
 archiveConfig *StartupConfig
}
func newUSNRetirementTransaction(a *ficustody.StorageAccounting,c StartupConfig,roots []ficustody.BoundedRootWitness,drive string)(*usnRetirementTransaction,error){
 if a==nil||c.SourceScopes[drive]==""{return nil,ficustody.ErrAccountingAccess}
 usn,err:=c.Placement.Lane(drive,ficustody.USNProducer)
 if err!=nil{return nil,err}
 governed,sourceOnly,err:=usnRetirementObservationLane(c,drive)
 if err!=nil{return nil,err}
 scopes,err:=usnRetentionCoverageScopesForPolicy(c,roots,drive,sourceOnly)
 if err!=nil{return nil,err}
 working:=scopes[usncapture.RetentionSourceLane].working
 scope:=c.SourceScopes[drive]
 if usn.WorkingRoot!=working.Spec.Path{return nil,ficustody.ErrAccountingAccess}
 source:=filepath.Join(usn.Producer.Capture,scope)
 seed,err:=usncapture.ReadBoundedSourceSeed(source)
 if err!=nil{return nil,err}
 if seed.Source.ScopeID!=scope||!strings.EqualFold(seed.Source.VolumeIdentity.VolumeGUID,working.VolumeGUID)||(len(seed.MonitoredRoots)==1)!=sourceOnly{return nil,ficustody.ErrAccountingAccess}
 state:=""
 if !sourceOnly{state=filepath.Join(governed.Producer.State,"observations",scope);if err:=usncapture.VerifyBoundedObservationSeed(state,seed);err!=nil{return nil,err}}
 verify,err:=newUSNRetentionCoverageForPolicy(c,roots,drive,sourceOnly)
 if err!=nil{return nil,err}
 if _,err:=ficustody.InspectBoundedRetirementState(working,c.Writers);err!=nil{return nil,err}
 schedule:=c.Retirement
 if err:=schedule.Resolve();err!=nil{return nil,err}
 t:=&usnRetirementTransaction{schedule:schedule,a:a,working:working,writers:c.Writers,scope:scope,source:source,state:state,accountingID:scopes[usncapture.RetentionSourceLane].workingRootID(),verify:verify,original:seed.Source}
 if c.SharedSpillover&&!sourceOnly{t.archiveConfig=&c}
 return t,nil
}
func(t *usnRetirementTransaction)rootID()string{if t.accountingID!=""{return t.accountingID};return t.metadataRootID()}
func(t *usnRetirementTransaction)metadataRootID()string{return strings.ToLower(t.working.Identity.FinalPath)}
func(t *usnRetirementTransaction)readFloor(dir string)(*usncapture.BoundedRetirementRecord,[]byte,error){
 return t.readFloorWithHistory(dir,false)
}
func(t *usnRetirementTransaction)readFloorWithHistory(dir string,history bool)(*usncapture.BoundedRetirementRecord,[]byte,error){
 path:=filepath.Join(dir,usnRetirementStateName)
 // An interrupted stage remains charged and blocks new floor publication.
 // Never guess whether a stage was committed.
 if _,err:=os.Lstat(filepath.Join(dir,usnRetirementStageName));!errors.Is(err,os.ErrNotExist){return nil,nil,errors.Join(err,ficustody.ErrReclamationProof)}
 info,err:=os.Lstat(path)
 if errors.Is(err,os.ErrNotExist){return nil,nil,nil}
 if err!=nil{return nil,nil,err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>usnRetirementMaxBytes{return nil,nil,ficustody.ErrReclamationProof}
 var r usncapture.BoundedRetirementRecord
 if history{r,err=usncapture.ReadBoundedRetirementRecord(t.source,path)}else{r,err=usncapture.ReadBoundedWorkingCleanupRecord(t.source,path)}
 if err!=nil{return nil,nil,err}
 raw,err:=r.Encoded()
 if err!=nil||int64(len(raw))!=info.Size(){return nil,nil,errors.Join(err,ficustody.ErrReclamationProof)}
 return &r,raw,nil
}

// Commit one authority-owned record before removing any raw bytes.
// The full temporary file is reserved; the replaced old file receives
// credit only after exact durable readback. Any ambiguity poisons the
// physical volume instead of optimistically returning capacity.
func(t *usnRetirementTransaction)publishFloor(dir string,old []byte,r usncapture.BoundedRetirementRecord)error{
 raw,err:=r.Encoded()
 if err!=nil{return err}
 reservation,err:=t.a.ReserveRetirementMetadata(t.metadataRootID(),strings.ToLower(t.working.VolumeGUID),uint64(len(raw)))
 if err!=nil{return err}
 poison:=func(err error)error{return errors.Join(err,t.a.PoisonRoot(t.rootID()))}
 stage:=filepath.Join(dir,usnRetirementStageName)
 path:=filepath.Join(dir,usnRetirementStateName)
 f,err:=os.OpenFile(stage,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return poison(err)}
 n,writeErr:=f.Write(raw)
 syncErr:=f.Sync()
 closeErr:=f.Close()
 if err:=errors.Join(writeErr,syncErr,closeErr);err!=nil{return poison(err)}
 if n!=len(raw){return poison(io.ErrShortWrite)}
 from,err:=windows.UTF16PtrFromString(stage)
 if err!=nil{return poison(err)}
 to,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return poison(err)}
 flags:=uint32(windows.MOVEFILE_WRITE_THROUGH)
 if len(old)!=0{flags|=windows.MOVEFILE_REPLACE_EXISTING}
 if err:=windows.MoveFileEx(from,to,flags);err!=nil{return poison(err)}
 got,actual,err:=t.readFloor(dir)
 if err!=nil||got==nil||got.SHA256!=r.SHA256||!bytes.Equal(actual,raw){return poison(errors.Join(err,ficustody.ErrReclamationProof))}
 if err:=reservation.Finish(uint64(len(raw)));err!=nil{return poison(err)}
 if len(old)>0{
  if err:=t.a.CreditVerifiedReclamation(t.metadataRootID(),uint64(len(old)));err!=nil{return poison(err)}
 }
 return nil
}
func(t *usnRetirementTransaction)cleanup(ctx context.Context,r usncapture.BoundedRetirementRecord)(uint64,error){
 var reclaimed uint64
 remaining,err:=usncapture.RemainingBoundedRetirementFiles(t.source,r)
 if err!=nil{return 0,err}
 reclaimed,err=t.cleanupExactFiles(ctx,remaining)
 if err!=nil{return reclaimed,err}
 if remaining,err:=usncapture.RemainingBoundedRetirementFiles(t.source,r);err!=nil||len(remaining)!=0{return reclaimed,errors.Join(err,ficustody.ErrReclamationProof)}
 return reclaimed,nil
}
func(t *usnRetirementTransaction)cleanupExactFiles(ctx context.Context,remaining []usncapture.RetirementFile)(uint64,error){
 var reclaimed uint64
 for _,file:=range remaining{
  if err:=ctx.Err();err!=nil{return reclaimed,err}
  f:=file
  inspect:=func(ctx context.Context,root,id string)(ficustody.ReclamationFootprint,error){
   if root!=t.rootID()||id!=f.Name{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
   return ficustody.MeasureBoundedUSNRetirementFile(ctx,t.working,t.writers,t.scope,f.Name,f.SHA256,f.Bytes)
  }
  n,err:=t.a.ReclaimVerifiedObject(ctx,t.rootID(),f.Name,ficustody.VerifiedReclamation{
   Inspect:inspect,
   Reclaim:func(ctx context.Context,root,id string,expected ficustody.ReclamationFootprint)error{
    if root!=t.rootID()||id!=f.Name{return ficustody.ErrAccountingAccess}
    return ficustody.DeleteBoundedUSNRetirementFile(ctx,t.working,t.writers,t.scope,f.Name,f.SHA256,f.Bytes,expected)
   },
  })
  if err!=nil{return reclaimed,err}
  reclaimed+=n
 }
 return reclaimed,nil
}

// step is serialized per source. It repairs any previously committed
// cleanup before preparing a successor. Do not schedule this while
// runtime readers still require pre-floor history/raw files: the next
// integration must implement their coordinated floor adoption/restart.
func(t *usnRetirementTransaction)step(ctx context.Context)(reclaimed uint64,advanced bool,err error){
 if t==nil||ctx==nil{return 0,false,ficustody.ErrAccountingAccess}
 t.mu.Lock()
 defer t.mu.Unlock()
 // No cache of a custody or deletion proof. Skip only when the last
 // successful guarded pass exhausted the committed source and its
 // exact durable cursor has not moved. Periodically revalidate even
 // unchanged state. Sender/observation backpressure is NOT idle.
 if time.Now().Before(t.idleUntil){
  caught,readErr:=usncapture.RetirementSourceCaughtUp(t.source,t.idleBoundary)
  if readErr==nil&&caught{return 0,false,nil}
 }
 t.idleUntil=time.Time{}
 t.idleBoundary=usncapture.Cursor{}
 var idle usncapture.Cursor
 guard,err:=ficustody.TryBoundedCleanupGuard(t.working,t.writers,true)
 if errors.Is(err,ficustody.ErrCleanupBusy){return 0,false,nil}
 if err!=nil{return 0,false,err}
 defer func(){
  err=errors.Join(err,guard.Close())
  if err==nil&&idle!=(usncapture.Cursor{}){
   t.idleBoundary=idle
   t.idleUntil=time.Now().Add(t.schedule.IdlePollInterval)
  }
 }()
 err=ficustody.WithPinnedBoundedRetirementState(t.working,t.writers,func(dir string)error{
  if t.archiveConfig!=nil{
   reclaimed,advanced,err=t.stepRawArchiveGuarded(ctx,dir)
   if err==nil&&!advanced{
    prior,_,e:=readRawArchiveFloorState(dir,t.source,false)
    if e!=nil{return e}
    before:=t.original
    if prior!=nil{before=prior.After()}
    caught,e:=usncapture.RetirementSourceCaughtUp(t.source,before)
    if e!=nil{return e}
    if caught{idle=before}
   }
   return err
  }
  prior,old,err:=t.readFloor(dir)
  if err!=nil{return err}
  if prior!=nil{
   n,err:=t.cleanup(ctx,*prior)
   reclaimed+=n
   if err!=nil{return err}
  }
  next,ok,err:=usncapture.PrepareBoundedRetirement(ctx,t.source,t.state,prior,t.verify)
  if err!=nil{return err}
  if !ok{
   before:=t.original
   if prior!=nil{before=prior.After()}
   caught,err:=usncapture.RetirementSourceCaughtUp(t.source,before)
   if err!=nil{return err}
   if caught{idle=before}
   return nil
  }
  if err:=t.publishFloor(dir,old,next);err!=nil{return err}
  advanced=true
  n,err:=t.cleanup(ctx,next)
  reclaimed+=n
  return err
 })
 return
}

// Recover any committed partial cleanup while SCM still holds all writers
// stopped. The initial native inventory already charges surviving files.
// No new cleanup boundary is prepared until normal operation starts.
func(t *usnRetirementTransaction)recoverCommitted(ctx context.Context)error{
 guard,err:=ficustody.TryBoundedCleanupGuard(t.working,t.writers,true)
 if err!=nil{return err}
 err=t.recoverCommittedGuarded(ctx)
 return errors.Join(err,guard.Close())
}

// Caller owns the exclusive native cleanup guard.
func(t *usnRetirementTransaction)recoverCommittedGuarded(ctx context.Context)error{
 return ficustody.WithPinnedBoundedRetirementState(t.working,t.writers,func(dir string)error{
  if t.archiveConfig!=nil{return t.recoverRawArchiveGuarded(ctx,dir)}
  prior,_,err:=t.readFloorWithHistory(dir,true)
  if err!=nil||prior==nil{return err}
  _,err=t.cleanup(ctx,*prior)
  return err
 })
}

// Drain eligible groups without a fixed delay between groups. Each step
// releases its native cleanup guard before the next group. The byte and
// elapsed budgets are yield thresholds, not cancellation of a committed
// deletion; one indivisible group may exceed either threshold.
func(t *usnRetirementTransaction)run(ctx context.Context){
 lastWarning:=time.Time{}
 for ctx.Err()==nil{
  worked,err:=drainRetirementTurn(ctx,t.schedule,t.step,time.Now)
  if err!=nil&&ctx.Err()==nil&&time.Since(lastWarning)>=30*time.Second{
   fmt.Fprintf(os.Stderr,"FI USN working cleanup %s: %v\n",t.scope,err)
   lastWarning=time.Now()
  }
  if ctx.Err()!=nil{return}
  // A successful bounded turn yields before resuming. Blocked or idle
  // work waits on the configured cadence, avoiding a busy loop.
  delay:=t.schedule.IdlePollInterval
  if err==nil&&worked{delay=time.Millisecond}
  timer:=time.NewTimer(delay)
  select{case <-ctx.Done():timer.Stop();return;case <-timer.C:}
 }
}
