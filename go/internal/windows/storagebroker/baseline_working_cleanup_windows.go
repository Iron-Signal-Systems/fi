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
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/scopeidentity"
 "golang.org/x/sys/windows"
)

type baselineWorkingCleanup struct{
 a *ficustody.StorageAccounting
 scope poolReclaimScope
 root,scopeID,state string
 // Scheduling hints only. A hint never authorizes a floor or deletion.
 quiet map[string]baselineCleanupHint
}
func newBaselineWorkingCleanup(a *ficustody.StorageAccounting,c StartupConfig,roots []ficustody.BoundedRootWitness)([]*baselineWorkingCleanup,error){
 var out []*baselineWorkingCleanup
 for _,l:=range c.Placement.Lanes{
  if l.Producer.ID!=ficustody.ServerProducer&&l.Producer.ID!=ficustody.GovernedProducer{continue}
  s,err:=newPoolReclaimScope(c,roots,c.SourceID,l.Drive+"-"+string(l.Producer.ID))
  if err!=nil{return nil,err}
  add:=func(root,scope,family string){out=append(out,&baselineWorkingCleanup{a:a,scope:s,root:root,scopeID:scope,state:filepath.Join(l.Producer.State,family,scope)})}
  if l.Producer.ID==ficustody.ServerProducer{add(l.Drive+":\\",c.SourceScopes[l.Drive],"server-baselines");continue}
  for _,root:=range c.GovernedRoots{
   if len(root)>2&&strings.EqualFold(root[:1],l.Drive){add(root,scopeidentity.GovernedRootScopeID(root),"root-evaluations")}
  }
 }
 if len(out)==0{return nil,ficustody.ErrAccountingAccess}
 return out,nil
}
func(b *baselineWorkingCleanup)rootID()string{return b.scope.workingRootID()}

// The committed traversal checkpoint is the durable successor to task
// bytes; the manifest catalog and its evidence remain untouched. Sender
// recovery uses that catalog, not the already processed traversal paths.
func(b *baselineWorkingCleanup)progress(run string)(rooteval.Progress,error){
 var p rooteval.Progress
 raw,err:=ficustody.ReadBoundedBaselineProgress(b.scope.working,b.scope.writers,b.scope.lane.Producer.ID,b.scopeID,run)
 if err!=nil{return p,err}
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if err:=d.Decode(&p);err!=nil{return p,err}
 if err:=d.Decode(new(any));err!=io.EOF{return p,ficustody.ErrReclamationProof}
 if p.Version!=rooteval.Version||p.Root!=b.root||p.RunID!=run||p.StartedUTC==""||p.Head<0||p.Tail<=0||p.Head>p.Tail||p.ManifestTail<0||p.BatchCount<0{return p,ficustody.ErrReclamationProof}
 return p,nil
}

func(b *baselineWorkingCleanup)publishFloor(path string,old []byte,r rooteval.TaskRetirement)error{
 raw,err:=json.Marshal(r);if err!=nil{return err}
 res,err:=b.a.ReserveRetirementMetadata(b.scope.metadataRootID(),strings.ToLower(b.scope.working.VolumeGUID),uint64(len(raw)))
 if err!=nil{return err}
 poison:=func(e error)error{return errors.Join(e,b.a.PoisonRoot(b.rootID()))}
 stage:=path+".stage"
 f,err:=os.OpenFile(stage,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return poison(err)}
 n,e:=f.Write(raw)
 if err:=errors.Join(e,f.Sync(),f.Close());err!=nil{return poison(err)}
 if n!=len(raw){return poison(io.ErrShortWrite)}
 from,err:=windows.UTF16PtrFromString(stage);if err!=nil{return poison(err)}
 to,err:=windows.UTF16PtrFromString(path);if err!=nil{return poison(err)}
 flags:=uint32(windows.MOVEFILE_WRITE_THROUGH)
 if len(old)>0{flags|=windows.MOVEFILE_REPLACE_EXISTING}
 if err:=windows.MoveFileEx(from,to,flags);err!=nil{return poison(err)}
 got,err:=os.ReadFile(path)
 if err!=nil||!bytes.Equal(got,raw){return poison(errors.Join(err,ficustody.ErrReclamationProof))}
 if err:=res.Finish(uint64(len(raw)));err!=nil{return poison(err)}
 if len(old)>0{if err:=b.a.CreditVerifiedReclamation(b.scope.metadataRootID(),uint64(len(old)));err!=nil{return poison(err)}}
 return nil
}

func(b *baselineWorkingCleanup)remove(ctx context.Context,p rooteval.Progress,r rooteval.TaskRetirement)error{
 if err:=r.Validate(p);err!=nil{return err}
 name,size,err:=rooteval.TaskRetirementSegment(r.Floor);if err!=nil{return err}
 w,s,id:=b.scope.working,b.scope.writers,b.scope.lane.Producer.ID
 key:=p.RunID+"-"+name
 _,err=b.a.ReclaimVerifiedObject(ctx,b.rootID(),key,ficustody.VerifiedReclamation{
  Inspect:func(ctx context.Context,root,object string)(ficustody.ReclamationFootprint,error){
   if root!=b.rootID()||object!=key{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
   return ficustody.MeasureBoundedBaselineTaskSegment(ctx,w,s,id,b.scopeID,p.RunID,name,r.SegmentSHA256,size,p.Head,p.Tail)
  },
  Reclaim:func(ctx context.Context,root,object string,before ficustody.ReclamationFootprint)error{
   if root!=b.rootID()||object!=key{return ficustody.ErrAccountingAccess}
   return ficustody.DeleteBoundedBaselineTaskSegment(ctx,w,s,id,b.scopeID,p.RunID,name,r.SegmentSHA256,size,p.Head,p.Tail,before)
  },
 })
 return err
}

// Serialize floor advance with startup recovery on the same volume.
// Never skip an unremoved prior segment. Each turn retires at most eight
// 16 MiB segments per run, so no single traversal owns the broker forever.
func(b *baselineWorkingCleanup)cleanRun(ctx context.Context,run,dir string,recoveryOnly bool)(idle bool,retErr error){
 guard,err:=ficustody.TryBoundedCleanupGuard(b.scope.working,b.scope.writers,true)
 if errors.Is(err,ficustody.ErrCleanupBusy)&&!recoveryOnly{return false,nil}
 if err!=nil{return false,err}
 defer func(){retErr=errors.Join(retErr,guard.Close())}()
 return b.cleanRunGuarded(ctx,run,dir,recoveryOnly)
}

// Caller owns the exclusive native cleanup guard.
func(b *baselineWorkingCleanup)cleanRunGuarded(ctx context.Context,run,dir string,recoveryOnly bool)(idle bool,retErr error){
 p,err:=b.progress(run)
 if errors.Is(err,os.ErrNotExist){return false,nil}
 if err!=nil{return false,err}
 path,err:=rooteval.TaskRetirementPath(dir);if err!=nil{return false,err}
 err=ficustody.WithPinnedBoundedRetirementState(b.scope.working,b.scope.writers,func(state string)error{
  if !strings.EqualFold(filepath.Dir(path),state){return ficustody.ErrReclamationProof}
  // A stage never authorizes retirement. Only exclusive startup can
  // discard this authority-owned temporary file and credit its measured
  // startup-inventory charge. First validate the last committed record.
  var floor int64
  var old []byte
  prior,err:=rooteval.ReadTaskRetirement(dir,p)
  hasPrior:=err==nil
  if hasPrior{
   floor=prior.Floor
   old,err=json.Marshal(prior);if err!=nil{return err}
  }else if !errors.Is(err,os.ErrNotExist){return err}
  if recoveryOnly{
   if err:=b.discardFloorStage(ctx,state,filepath.Base(path)+".stage");err!=nil{return err}
  }else if _,err:=os.Lstat(path+".stage");!errors.Is(err,os.ErrNotExist){return errors.Join(err,ficustody.ErrReclamationProof)}
  if hasPrior{if err:=b.remove(ctx,p,prior);err!=nil{return err}}
  if recoveryOnly{return nil}
  for i:=0;i<8;i++{
   if err:=ctx.Err();err!=nil{return err}
   next,ok,err:=rooteval.NextTaskRetirement(p,floor)
   if err!=nil{return err}
   if !ok{idle=true;return nil}
   name,size,err:=rooteval.TaskRetirementSegment(next);if err!=nil{return err}
   sha,footprint,err:=ficustody.HashBoundedBaselineTaskSegment(ctx,b.scope.working,b.scope.writers,b.scope.lane.Producer.ID,b.scopeID,run,name,size,p.Head,p.Tail)
   // The final short segment may still have the producer's writable
   // handle until it closes the completed journal. Retry next turn.
   if errors.Is(err,windows.ERROR_SHARING_VIOLATION){return nil}
   if err!=nil||footprint.Identity==""||footprint.Bytes!=size{return errors.Join(err,ficustody.ErrReclamationProof)}
   r,err:=rooteval.NewTaskRetirement(p,next,sha);if err!=nil{return err}
   if err:=b.publishFloor(path,old,r);err!=nil{return err}
   if err:=b.remove(ctx,p,r);err!=nil{return err}
   old,err=json.Marshal(r);if err!=nil{return err}
   floor=next
  }
  return nil
 })
 return idle,err
}
func(b *baselineWorkingCleanup)step(ctx context.Context,recoveryOnly bool)error{
 return b.stepWithGuard(ctx,recoveryOnly,false)
}

// alreadyGuarded is reserved for the targeted native recovery owner.
func(b *baselineWorkingCleanup)stepWithGuard(ctx context.Context,recoveryOnly,alreadyGuarded bool)error{
 if alreadyGuarded&&!recoveryOnly{return ficustody.ErrAccountingAccess}
 entries,err:=os.ReadDir(filepath.Join(b.state,"runs"))
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 var errs []error
 // Bound the hint map to this pass's currently present run directories.
 // Do not persist it or reuse startup recovery results.
 var nextQuiet map[string]baselineCleanupHint
 if !recoveryOnly{nextQuiet=make(map[string]baselineCleanupHint)}
 for _,e:=range entries{
  if err:=ctx.Err();err!=nil{return err}
  if !e.IsDir()||!filepath.IsLocal(e.Name()){continue}
  dir:=filepath.Join(b.state,"runs",e.Name())
  var info os.FileInfo
  now:=time.Now()
  if !recoveryOnly{
   // A cheap metadata observation only suppresses redundant work. Any
   // uncertainty, changed checkpoint or periodic expiry triggers the
   // original independently pinned retirement proof.
   info,_=os.Lstat(filepath.Join(dir,"progress.json"))
   if hint,ok:=b.quiet[e.Name()];ok&&hint.matches(info,now){
    if len(nextQuiet)<maxBaselineCleanupHints{nextQuiet[e.Name()]=hint}
    continue
   }
  }
  clean:=b.cleanRun
  if alreadyGuarded{clean=b.cleanRunGuarded}
  idle,err:=clean(ctx,e.Name(),dir,recoveryOnly)
  if err!=nil&&!errors.Is(err,os.ErrNotExist){errs=append(errs,err)}
  // Only a successful, fully guarded pass that has no next eligible
  // segment may sleep. Busy guards, missing progress, errors, sharing
  // violations and exhausted work quotas retain the normal retry cadence.
  if !recoveryOnly&&idle&&err==nil&&len(nextQuiet)<maxBaselineCleanupHints{
   if hint,ok:=newBaselineCleanupHint(info,now);ok{nextQuiet[e.Name()]=hint}
  }
 }
 b.quiet=nextQuiet
 return errors.Join(errs...)
}
func(b *baselineWorkingCleanup)run(ctx context.Context){
 ticker:=time.NewTicker(5*time.Second);defer ticker.Stop()
 for{
  select{case <-ctx.Done():return;case <-ticker.C:}
  if err:=b.step(ctx,false);err!=nil&&ctx.Err()==nil{fmt.Fprintf(os.Stderr,"FI baseline working cleanup %s: %v\n",b.scopeID,err)}
 }
}

// Startup inventory includes any surviving stage, even a zero-byte file.
// Verify native identity and unlink the handle, then credit only measured
// bytes. No live worker is allowed to invoke this recovery operation.
func(b *baselineWorkingCleanup)discardFloorStage(ctx context.Context,state,name string)error{
 n,err:=ficustody.DiscardBoundedBaselineFloorStage(ctx,b.scope.working,b.scope.writers,state,name)
 if err!=nil{return err}
 if n!=0{return b.a.CreditVerifiedReclamation(b.scope.metadataRootID(),n)}
 return nil
}
