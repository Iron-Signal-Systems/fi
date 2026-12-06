// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "encoding/json"
 "fmt"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/serverbaseline"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
)

// A bounded evaluator is bound to a single native producer/volume lane.
// Its task journal and release catalog cannot escape that lane, even
// when a service admits multiple physical volumes in the same process.
type boundedBaselineLaneKey struct{}
type boundedBaselineLane struct{
 state,spool string
 volumeGUID string
 producer ficustody.ProducerID
 capacity capturecapacity.Authority
 publication config.PublicationSettings
 taskSpool *spool.AccountedLane
 acquireReadGuard func(context.Context)(io.Closer,error)
}
func withBoundedBaselineLane(ctx context.Context,l storagebroker.ProducerRuntimeLane,tuning ...config.PublicationSettings)(context.Context,error){
 if len(tuning)>1{return ctx,ficustody.ErrAccountingAccess}
 var publication config.PublicationSettings
 if len(tuning)==1{publication=tuning[0]}
 if ctx==nil||l.Capacity==nil||l.Spool==nil{return ctx,ficustody.ErrAccountingAccess}
 paths:=l.Witness.Lane.Producer
 if paths.ID!=ficustody.ServerProducer&&paths.ID!=ficustody.GovernedProducer&&paths.ID!=ficustody.GovernedObservationProducer{return ctx,ficustody.ErrAccountingAccess}
 if !filepath.IsAbs(paths.State)||!filepath.IsAbs(paths.Spool)||!baselineStateContains(l.Witness.Lane.WorkingRoot,paths.State)||!baselineStateContains(l.Witness.Lane.WorkingRoot,paths.Spool){return ctx,ficustody.ErrAccountingAccess}
 return context.WithValue(ctx,boundedBaselineLaneKey{},boundedBaselineLane{
  state:paths.State,spool:paths.Spool,volumeGUID:l.Witness.Root.VolumeGUID,producer:paths.ID,capacity:capturecapacity.Authority{Reserve:l.Capacity.Reserve,Poison:l.Capacity.Poison},publication:publication,taskSpool:l.Spool,acquireReadGuard:func(ctx context.Context)(io.Closer,error){return ficustody.AcquireBoundedCleanupReadGuard(ctx,l.Witness.Root,l.Writers)},
 }),nil
}
func baselineStateContains(root,path string)bool{
 if !filepath.IsAbs(root)||!filepath.IsAbs(path){return false}
 rel,err:=filepath.Rel(root,path)
 return err==nil&&rel!="."&&rel!=".."&&!filepath.IsAbs(rel)&&!strings.HasPrefix(rel,".."+string(filepath.Separator))
}
func baselineLaneFromContext(ctx context.Context)(boundedBaselineLane,bool){
 if ctx==nil{return boundedBaselineLane{},false}
 l,ok:=ctx.Value(boundedBaselineLaneKey{}).(boundedBaselineLane)
 return l,ok
}
func baselineJournalSpool(ctx context.Context,j *rooteval.Journal)(string,error){
 if j==nil{return "",ficustody.ErrAccountingAccess}
 if l,ok:=baselineLaneFromContext(ctx);ok{
  if !l.capacity.Valid()||!baselineStateContains(l.state,j.Dir())||!filepath.IsAbs(l.spool){return "",ficustody.ErrAccountingAccess}
  return l.spool,nil
 }
 return spool.DefaultDir()
}
func openBaselineRunJournal(ctx context.Context,dir,root,runID,started string)(*rooteval.Journal,error){
 if l,ok:=baselineLaneFromContext(ctx);ok{
  if !baselineStateContains(l.state,dir){return nil,ficustody.ErrAccountingAccess}
  // Keep authority floor publication/deletion out of recovery reads.
  if l.acquireReadGuard==nil{return nil,ficustody.ErrAccountingAccess}
  guard,err:=l.acquireReadGuard(ctx)
  if err!=nil{return nil,err}
  if guard==nil{return nil,ficustody.ErrAccountingAccess}
  j,err:=rooteval.OpenAccounted(dir,root,runID,started,l.capacity)
  if closeErr:=guard.Close();closeErr!=nil{if j!=nil{_ =j.Close()};return nil,errors.Join(err,closeErr)}
  return j,err
 }
 return rooteval.Open(dir,root,runID,started)
}
func baselineReleaseMember(dir string,b rooteval.Batch)(spool.ReleasedBatch,error){
 // Legacy and bounded writers return a native manifest path which may
 // use another spelling of the directory. Compare the actual directory
 // object; the manifest itself may already have been transferred.
 if !filepath.IsAbs(dir)||!filepath.IsAbs(b.ManifestPath){return spool.ReleasedBatch{},ficustody.ErrAccountingAccess}
 expected,err:=os.Stat(dir)
 if err!=nil{return spool.ReleasedBatch{},err}
 actual,err:=os.Stat(filepath.Dir(b.ManifestPath))
 if err!=nil{return spool.ReleasedBatch{},err}
 if !expected.IsDir()||!actual.IsDir()||!os.SameFile(expected,actual){return spool.ReleasedBatch{},errors.New("baseline catalog references another producer spool")}
 return spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.DataSHA256,b.RecordCount)
}

 // Every immutable baseline metadata write shares the admitted lane's
 // capacity authority. A legacy call retains the original format and path.
func writeBaselineMetadata(ctx context.Context,path string,value any)error{
 if l,ok:=baselineLaneFromContext(ctx);ok{
  if !l.capacity.Valid()||!baselineStateContains(l.state,path){return ficustody.ErrAccountingAccess}
  raw,err:=json.Marshal(value)
  if err!=nil{return err}
  return capturecapacity.WriteNewFile(path,append(raw,'\n'),l.capacity)
 }
 return durableRootEvalJSON(path,value)
}

func baselineStateSpool(ctx context.Context,stateRoot string)(string,error){
 if l,ok:=baselineLaneFromContext(ctx);ok{
  if !l.capacity.Valid()||!strings.EqualFold(filepath.Clean(stateRoot),filepath.Clean(l.state)){return "",ficustody.ErrAccountingAccess}
  return l.spool,nil
 }
 return spool.DefaultDir()
}

func openServerBaselineAttempt(ctx context.Context,stateRoot string,source serverbaseline.Source,explicit bool)(serverbaseline.Attempt,bool,error){
 if l,ok:=baselineLaneFromContext(ctx);ok{
  if _,err:=baselineStateSpool(ctx,stateRoot);err!=nil{return serverbaseline.Attempt{},false,err}
  if explicit{a,err:=serverbaseline.BeginReevaluationAccounted(stateRoot,source,l.capacity);return a,false,err}
  return serverbaseline.OpenInitialAccounted(stateRoot,source,l.capacity)
 }
 if explicit{a,err:=serverbaseline.BeginReevaluation(stateRoot,source);return a,false,err}
 return serverbaseline.OpenInitial(stateRoot,source)
}

func sealServerBaseline(ctx context.Context,stateRoot string,a serverbaseline.Attempt,j *rooteval.Journal)(serverbaseline.Receipt,error){
 if l,ok:=baselineLaneFromContext(ctx);ok{
  if _,err:=baselineStateSpool(ctx,stateRoot);err!=nil{return serverbaseline.Receipt{},err}
  if _,err:=baselineJournalSpool(ctx,j);err!=nil{return serverbaseline.Receipt{},err}
  return serverbaseline.SealAccounted(stateRoot,a,j,l.capacity)
 }
 return serverbaseline.Seal(stateRoot,a,j)
}

// Bounded execution must not create unbounded append-only files outside
// accounting. Until bounded operational diagnostics are implemented,
// emit telemetry to the process diagnostic stream as USN/Security do.
func reportBaselineEvent(ctx context.Context,stateDir string,event map[string]any)error{
 if l,ok:=baselineLaneFromContext(ctx);ok{
  if !baselineStateContains(l.state,stateDir){return ficustody.ErrAccountingAccess}
  raw,err:=json.Marshal(event)
  if err!=nil{return err}
  _,_=fmt.Fprintln(os.Stderr,string(raw))
  return nil
 }
 return appendRootEvaluationEvent(stateDir,event)
}

 // The caller already holds native role admission, exclusive runtime
 // ownership and configured spool routing. Only its local state path is
 // projected here. No configuration file is written.
func boundedBaselineConfig(ctx context.Context,base config.Config,id ficustody.ProducerID)(config.Config,error){
 l,ok:=baselineLaneFromContext(ctx)
 if !ok||!base.BoundedStorage.Configured()||!base.ProducerResources.Configured()||
  base.Storage.Layout!=config.IndependentStorageLayout||l.producer!=id||l.volumeGUID==""||!l.capacity.Valid()||!filepath.IsAbs(l.state)||!filepath.IsAbs(l.spool){
  return config.Config{},ficustody.ErrAccountingAccess
 }
 base.Storage.StateDir=l.state
 return base,nil
}

func verifyBaselineLaneVolume(ctx context.Context,id ficustody.ProducerID,guid string)error{
 if l,ok:=baselineLaneFromContext(ctx);ok{
  if l.producer!=id||guid==""||!strings.EqualFold(l.volumeGUID,guid){return ficustody.ErrAccountingAccess}
 }
 return nil
}
