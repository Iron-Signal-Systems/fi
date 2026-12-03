// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "errors"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
)

// A bounded evaluator is bound to a single native producer/volume lane.
// Its task journal and release catalog cannot escape that lane, even
// when a service admits multiple physical volumes in the same process.
type boundedBaselineLaneKey struct{}
type boundedBaselineLane struct{
 state,spool string
 capacity capturecapacity.Authority
}
func withBoundedBaselineLane(ctx context.Context,l storagebroker.ProducerRuntimeLane)(context.Context,error){
 if ctx==nil||l.Capacity==nil||l.Spool==nil{return ctx,ficustody.ErrAccountingAccess}
 paths:=l.Witness.Lane.Producer
 if paths.ID!=ficustody.ServerProducer&&paths.ID!=ficustody.GovernedProducer{return ctx,ficustody.ErrAccountingAccess}
 if !filepath.IsAbs(paths.State)||!filepath.IsAbs(paths.Spool)||!baselineStateContains(l.Witness.Lane.WorkingRoot,paths.State)||!baselineStateContains(l.Witness.Lane.WorkingRoot,paths.Spool){return ctx,ficustody.ErrAccountingAccess}
 return context.WithValue(ctx,boundedBaselineLaneKey{},boundedBaselineLane{
  state:paths.State,spool:paths.Spool,capacity:capturecapacity.Authority{Reserve:l.Capacity.Reserve,Poison:l.Capacity.Poison},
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
  return rooteval.OpenAccounted(dir,root,runID,started,l.capacity)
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
