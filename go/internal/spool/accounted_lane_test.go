// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func explicitLaneFixture(t *testing.T,a BatchCapacityAuthority)*AccountedLane{
 t.Helper()
 root:=t.TempDir()
 p:=Policy{Directory:filepath.Join(root,"spool"),ReleaseDirectory:filepath.Join(root,"release"),MaxBatchRecords:10,MaxRecordBytes:4096,TargetBatchBytes:4096}
 for _,dir:=range []string{p.Directory,p.ReleaseDirectory,filepath.Join(root,"state")}{if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}}
 work,err:=CollectorWorkDir(p.Directory);if err!=nil{t.Fatal(err)}
 if err:=os.Mkdir(work,0700);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(root,"state","spool-publish-boundary.lock"),nil,0600);err!=nil{t.Fatal(err)}
 l,err:=NewAccountedLane(p,a);if err!=nil{t.Fatal(err)}
 return l
}
func TestExplicitAccountedLanesKeepPublicationAndCapacitySeparate(t *testing.T){
 charges:=[2]uint64{}
 reservations:=[2]int{}
 var lanes [2]*AccountedLane
 for i:=range lanes{
  index:=i
  lanes[i]=explicitLaneFixture(t,BatchCapacityAuthority{
   Reserve:func(uint64)(func(uint64)error,error){reservations[index]++;return func(n uint64)error{charges[index]+=n;return nil},nil},
   Poison:func()error{t.Fatal("unexpected poison");return nil},
  })
 }
 identity:=CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)}
 for i,l:=range lanes{
  w,err:=l.NewWriter(identity);if err!=nil{t.Fatal(err)}
  if err:=w.Append("fixture","scope",map[string]int{"lane":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  b:=w.FinalizedBatches()[0]
  if !w.independent||!strings.EqualFold(filepath.Dir(b.DataPath),w.dir){t.Fatal("writer escaped lane")}
  m,err:=ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount);if err!=nil{t.Fatal(err)}
  if err:=l.PublishRelease([]ReleasedBatch{m});err!=nil{t.Fatal(err)}
  prior:=charges[i]
  if err:=l.PublishRelease([]ReleasedBatch{m});err!=nil{t.Fatal(err)}
  if reservations[i]!=2||charges[i]!=prior{t.Fatal("release repeat charged")}
  got,err:=ReadCheckpointReleases(l.policy.ReleaseDirectory);if err!=nil||len(got)!=1{t.Fatalf("release: %+v %v",got,err)}
  if i==0&&charges[1]!=0{t.Fatal("peer root charged")}
 }
}
func TestExplicitAccountedReleaseDenialDoesNotWrite(t *testing.T){
 denied:=errors.New("fixture capacity denied")
 l:=explicitLaneFixture(t,BatchCapacityAuthority{Reserve:func(uint64)(func(uint64)error,error){return nil,denied},Poison:func()error{t.Fatal("normal denial poisoned");return nil}})
 m:=ReleasedBatch{BatchID:"fixture",ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:1}
 if err:=l.PublishRelease([]ReleasedBatch{m});!errors.Is(err,denied){t.Fatalf("denial: %v",err)}
 entries,err:=os.ReadDir(l.policy.ReleaseDirectory);if err!=nil||len(entries)!=0{t.Fatal("denied release wrote data")}
}

func TestExplicitAccountedRecoveryDeniesBeforeCopy(t *testing.T){
 denied:=errors.New("fixture recovery capacity denied")
 allow:=false
 reserves,finishes:=0,0
 var growth uint64
 l:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(uint64)(func(uint64)error,error){reserves++;if !allow{return nil,denied};return func(n uint64)error{finishes++;growth=n;return nil},nil},
  Poison:func()error{t.Fatal("unexpected poison");return nil},
 })
 _,data,manifest:=writePreparedRecoveryTestPair(t,l.policy.Directory,"accounted-recovery")
 if n,err:=l.RecoverPrepared();n!=0||!errors.Is(err,denied){t.Fatalf("denied: %d %v",n,err)}
 if _,err:=os.Stat(data);err!=nil{t.Fatal("denial lost prepared data")}
 if _,err:=os.Stat(manifest);err!=nil{t.Fatal("denial lost prepared manifest")}
 entries,err:=os.ReadDir(l.policy.Directory);if err!=nil||len(entries)!=0{t.Fatal("denied recovery published artifacts")}
 allow=true
 if n,err:=l.RecoverPrepared();n!=1||err!=nil{t.Fatalf("recover: %d %v",n,err)}
 if reserves!=2||finishes!=1||growth!=0{t.Fatalf("recovery double-charged preexisting pair: %d %d %d",reserves,finishes,growth)}
 v,err:=VerifyManifest(filepath.Join(l.policy.Directory,filepath.Base(manifest)))
 if err!=nil||!v.Verified{t.Fatalf("recovered pair: %v",err)}
 if n,err:=l.RecoverPrepared();n!=0||err!=nil||reserves!=2{t.Fatalf("repeat: %d %v",n,err)}
}
