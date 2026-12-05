// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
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
 "github.com/Iron-Signal-Systems/fi/go/internal/serverbaseline"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
 "golang.org/x/sys/windows"
)

type baselineWorkingCleanup struct{
 a *ficustody.StorageAccounting
 scope poolReclaimScope
 root,scopeID,state string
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
func baselineReadJSON(path string,out any)error{
 i,err:=os.Lstat(path)
 if err!=nil{return err}
 if !i.Mode().IsRegular()||i.Size()<=0||i.Size()>1<<20{return ficustody.ErrReclamationProof}
 f,err:=os.Open(path);if err!=nil{return err}
 defer f.Close()
 got,err:=f.Stat();if err!=nil||!os.SameFile(i,got){return ficustody.ErrReclamationProof}
 d:=json.NewDecoder(io.LimitReader(f,1<<20));d.DisallowUnknownFields()
 if err:=d.Decode(out);err!=nil{return err}
 if err:=d.Decode(new(any));err!=io.EOF{return ficustody.ErrReclamationProof}
 return nil
}
type governedCleanupReceipt struct{
 Version string `json:"version"`
 RunID string `json:"run_id"`
 Root string `json:"root"`
 Scope string `json:"scope_id"`
 Started string `json:"started_utc"`
 Finished string `json:"finished_utc"`
 Outcome string `json:"outcome"`
 NotSnapshot bool `json:"not_point_in_time_snapshot"`
 Explicit bool `json:"explicit_reevaluation"`
 Files int64 `json:"file_observations"`
 Errors int64 `json:"collection_errors"`
 Incomplete int64 `json:"incomplete_observations"`
 HashErrors int64 `json:"hash_errors"`
 Batches int64 `json:"verified_batches"`
 CatalogPath string `json:"batch_catalog_path"`
 CatalogSHA string `json:"batch_catalog_sha256"`
 Tasks int64 `json:"tasks_processed"`
 Head int64 `json:"journal_task_head"`
 Tail int64 `json:"journal_task_tail"`
}
func(b *baselineWorkingCleanup)member(path,manifest,data string,count int)(spool.ReleasedBatch,error){
 var zero spool.ReleasedBatch
 if !filepath.IsAbs(path){return zero,ficustody.ErrReclamationProof}
 want,err:=os.Stat(b.scope.route.Spool);if err!=nil{return zero,err}
 got,err:=os.Stat(filepath.Dir(path));if err!=nil{return zero,err}
 if !want.IsDir()||!got.IsDir()||!os.SameFile(want,got){return zero,ficustody.ErrReclamationProof}
 return spool.ReleasedBatchReference(path,manifest,data,count)
}
var errBaselineCustodyPending=errors.New("baseline sender custody incomplete")

// Read the existing sealed receipt and catalog. Verify sender coverage
// in bounded groups; retain the exact receipt and catalog themselves.
func(b *baselineWorkingCleanup)verify(ctx context.Context,run,dir string,prior *rooteval.CompletedTaskCleanup)(rooteval.Progress,string,string,error){
 var zero rooteval.Progress
 if err:=b.scope.verifyRetentionRoots();err!=nil{return zero,"","",err}
 receiptPath:=filepath.Join(b.state,"run-"+run+".json")
 var started,catalog string
 var server *serverbaseline.Receipt
 var governed *governedCleanupReceipt
 var publication *serverbaseline.PublicationProof
 if b.scope.lane.Producer.ID==ficustody.ServerProducer{
  var r serverbaseline.Receipt
  if err:=baselineReadJSON(receiptPath,&r);err!=nil{return zero,"","",err}
  if r.Attempt.RunID!=run||r.Attempt.Source.CaptureScopeID!=b.scopeID||r.Attempt.Source.Root!=b.root||!strings.EqualFold(r.Attempt.Source.VolumeIdentity.VolumeGUID,b.scope.working.VolumeGUID){return zero,"","",ficustody.ErrReclamationProof}
  verified,digest,err:=serverbaseline.VerifySealedReceipt(b.scope.lane.Producer.State,r.Attempt)
  if err!=nil{return zero,"","",err}
  var p serverbaseline.PublicationProof
  if err:=baselineReadJSON(filepath.Join(b.state,"publication-"+run+".json"),&p);err!=nil{return zero,"","",err}
  if p.Version!=serverbaseline.PublicationProofVersion||p.RunID!=run||p.ReceiptSHA256!=digest||p.Status!="LocallyPublishedAwaitingSoR"{return zero,"","",ficustody.ErrReclamationProof}
  server=&verified
  publication=&p
  started,catalog=r.Attempt.StartedUTC,r.ManifestCatalogSHA256
 }else{
  var r governedCleanupReceipt
  if err:=baselineReadJSON(receiptPath,&r);err!=nil{return zero,"","",err}
  if r.Version!="fi-root-evaluation/1"||r.RunID!=run||r.Root!=b.root||r.Scope!=b.scopeID||!r.NotSnapshot||r.Finished==""||r.CatalogPath!=filepath.Join(dir,"manifests.jsonl"){return zero,"","",ficustody.ErrReclamationProof}
  governed=&r
  started,catalog=r.Started,r.CatalogSHA
 }
 hash:=sha256.New()
 var members []spool.ReleasedBatch
 count:=0
 flush:=func()error{
  if len(members)==0{return nil}
  // A protected committed cleanup marker already proves the entire
  // completed catalog's sender custody. Still validate current catalog
  // membership, counters and digest; never rescan sender history for it.
  if prior!=nil{
   count+=len(members)
   members=members[:0]
   return nil
  }
  proof,err:=transportsender.VerifyPoolCheckpointCoverage(ctx,b.scope.route.Spool,b.scope.route.ClaimRoot,b.scope.pool.Spec.Path,b.scope.source,members)
  if err!=nil{return err}
  if !proof.Complete{return errBaselineCustodyPending}
  if len(proof.ProofSHA256)!=64{return ficustody.ErrReclamationProof}
  fmt.Fprintln(hash,proof.ProofSHA256)
  count+=len(members)
  members=members[:0]
  return nil
 }
 p,actual,err:=rooteval.InspectCompleted(dir,b.root,run,started,func(v rooteval.Batch)error{
  if err:=ctx.Err();err!=nil{return err}
  m,err:=b.member(v.ManifestPath,v.ManifestSHA256,v.DataSHA256,v.RecordCount)
  if err!=nil{return err}
  members=append(members,m)
  if len(members)==spool.MaxCheckpointReleaseMembers{return flush()}
  return nil
 })
 if err!=nil{return zero,"","",err}
 if actual!=catalog{return zero,"","",ficustody.ErrReclamationProof}
 if server!=nil{
  if p.Head!=server.JournalTaskHead||p.Tail!=server.JournalTaskTail{return zero,"","",ficustody.ErrReclamationProof}
  m,err:=b.member(publication.ManifestPath,publication.ManifestSHA256,publication.DataSHA256,1)
  if err!=nil{return zero,"","",err}
  members=append(members,m)
 }else{
  r:=governed
  if p.Head!=r.Head||p.Tail!=r.Tail||p.Entries!=r.Tasks||p.FileObservations!=r.Files||p.CollectionErrors!=r.Errors||p.IncompleteObservations!=r.Incomplete||p.HashErrors!=r.HashErrors||p.BatchCount!=r.Batches||rooteval.TraversalOutcome(p)!=r.Outcome{return zero,"","",ficustody.ErrReclamationProof}
 }
 if err:=flush();err!=nil{return zero,"","",err}
 if count==0{return zero,"","",errBaselineCustodyPending}
 if err:=b.scope.verifyRetentionRoots();err!=nil{return zero,"","",err}
 if prior!=nil{
  if err:=prior.Validate(p,actual);err!=nil{return zero,"","",errors.Join(err,ficustody.ErrReclamationProof)}
  return p,actual,prior.CustodySHA256,nil
 }
 return p,actual,hex.EncodeToString(hash.Sum(nil)),nil
}

// Read an earlier cleanup proof only inside the authority-owned pinned
// retirement namespace. A missing marker is not a missing native root.
func(b *baselineWorkingCleanup)priorCleanup(dir string)(*rooteval.CompletedTaskCleanup,error){
 path,err:=rooteval.CompletedTaskCleanupPath(dir)
 if err!=nil{return nil,err}
 var prior *rooteval.CompletedTaskCleanup
 err=ficustody.WithPinnedBoundedRetirementState(b.scope.working,b.scope.writers,func(state string)error{
  if !strings.EqualFold(filepath.Dir(path),state){return ficustody.ErrReclamationProof}
  r,err:=rooteval.ReadCompletedTaskCleanup(dir)
  if errors.Is(err,os.ErrNotExist){return nil}
  if err!=nil{return err}
  prior=&r
  return nil
 })
 return prior,err
}
func(b *baselineWorkingCleanup)publish(dir string,r rooteval.CompletedTaskCleanup)error{
 path,err:=rooteval.CompletedTaskCleanupPath(dir)
 if err!=nil{return err}
 raw,err:=json.Marshal(r);if err!=nil{return err}
 return ficustody.WithPinnedBoundedRetirementState(b.scope.working,b.scope.writers,func(state string)error{
  if !strings.EqualFold(filepath.Dir(path),state){return ficustody.ErrReclamationProof}
  if existing,err:=rooteval.ReadCompletedTaskCleanup(dir);err==nil{
   if existing!=r{return ficustody.ErrReclamationProof}
   return nil
  }else if !errors.Is(err,os.ErrNotExist){return err}
  res,err:=b.a.ReserveRetirementMetadata(b.scope.metadataRootID(),strings.ToLower(b.scope.working.VolumeGUID),uint64(len(raw)))
  if err!=nil{return err}
  poison:=func(e error)error{return errors.Join(e,b.a.PoisonVolume(b.rootID()))}
  stage:=path+".stage"
  f,err:=os.OpenFile(stage,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
  if err!=nil{return poison(err)}
  n,e:=f.Write(raw)
  if err:=errors.Join(e,f.Sync(),f.Close());err!=nil{return poison(err)}
  if n!=len(raw){return poison(io.ErrShortWrite)}
  from,err:=windows.UTF16PtrFromString(stage);if err!=nil{return poison(err)}
  to,err:=windows.UTF16PtrFromString(path);if err!=nil{return poison(err)}
  if err:=windows.MoveFileEx(from,to,windows.MOVEFILE_WRITE_THROUGH);err!=nil{return poison(err)}
  got,err:=os.ReadFile(path)
  if err!=nil||!bytes.Equal(got,raw){return poison(errors.Join(err,ficustody.ErrReclamationProof))}
  if err:=res.Finish(uint64(len(raw)));err!=nil{return poison(err)}
  return nil
 })
}
func(b *baselineWorkingCleanup)cleanRun(ctx context.Context,run,dir string)error{
 // Only runs with a sealed receipt and existing temporary tasks qualify.
 if _,err:=os.Lstat(filepath.Join(b.state,"run-"+run+".json"));err!=nil{return err}
 prior,err:=b.priorCleanup(dir)
 if err!=nil{return err}
 p,catalog,proof,err:=b.verify(ctx,run,dir,prior)
 if err!=nil{return err}
 n:=p.Tail
 var taskSHA string
 if prior!=nil{
  // Native measurement below rechecks the exact committed task digest.
  taskSHA=prior.TaskSHA256
 }else{
  f,err:=os.Open(filepath.Join(dir,"tasks.jsonl"))
  if err!=nil{return err}
  hash:=sha256.New()
  got,e:=io.Copy(hash,io.LimitReader(f,p.Tail+1))
  if err:=errors.Join(e,f.Close());err!=nil{return err}
  if got!=p.Tail{return ficustody.ErrReclamationProof}
  taskSHA=hex.EncodeToString(hash.Sum(nil))
 }
 w,s,id:=b.scope.working,b.scope.writers,b.scope.lane.Producer.ID
 inspect:=func(ctx context.Context,root,key string)(ficustody.ReclamationFootprint,error){
  if root!=b.rootID()||key!=run{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
  return ficustody.MeasureBoundedBaselineTasks(ctx,w,s,id,b.scopeID,run,taskSHA,uint64(n))
 }
 // Pin and verify the real file before publishing the protected proof.
 // A still-open writable task file causes a normal retry, not deletion.
 footprint,err:=inspect(ctx,b.rootID(),run)
 if err!=nil||footprint.Identity==""{return errors.Join(err,ficustody.ErrReclamationProof)}
 r,err:=rooteval.NewCompletedTaskCleanup(p,catalog,taskSHA,proof)
 if err!=nil{return err}
 // Preserve the exact committed marker on recovery.
 if prior!=nil{r=*prior}
 if err:=b.publish(dir,r);err!=nil{return err}
 _,err=b.a.ReclaimVerifiedObject(ctx,b.rootID(),run,ficustody.VerifiedReclamation{
  Inspect:inspect,
  Reclaim:func(ctx context.Context,root,key string,before ficustody.ReclamationFootprint)error{
   if root!=b.rootID()||key!=run||before!=footprint{return ficustody.ErrReclamationProof}
   return ficustody.DeleteBoundedBaselineTasks(ctx,w,s,id,b.scopeID,run,taskSHA,uint64(n),before)
  },
 })
 return err
}
func(b *baselineWorkingCleanup)step(ctx context.Context)error{
 entries,err:=os.ReadDir(filepath.Join(b.state,"runs"))
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 for _,e:=range entries{
  if err:=ctx.Err();err!=nil{return err}
  if !e.IsDir()||!filepath.IsLocal(e.Name()){continue}
  dir:=filepath.Join(b.state,"runs",e.Name())
  if _,err:=os.Lstat(filepath.Join(dir,"tasks.jsonl"));errors.Is(err,os.ErrNotExist){continue}else if err!=nil{return err}
  if _,err:=os.Lstat(filepath.Join(b.state,"run-"+e.Name()+".json"));errors.Is(err,os.ErrNotExist){continue}else if err!=nil{return err}
  err:=b.cleanRun(ctx,e.Name(),dir)
  if err==nil||errors.Is(err,errBaselineCustodyPending)||errors.Is(err,os.ErrNotExist){continue}
  return err
 }
 return nil
}
func(b *baselineWorkingCleanup)run(ctx context.Context){
 ticker:=time.NewTicker(30*time.Second);defer ticker.Stop()
 for{
  select{case <-ctx.Done():return;case <-ticker.C:}
  if err:=b.step(ctx);err!=nil&&ctx.Err()==nil{fmt.Fprintf(os.Stderr,"FI baseline working cleanup %s: %v\n",b.scopeID,err)}
 }
}
