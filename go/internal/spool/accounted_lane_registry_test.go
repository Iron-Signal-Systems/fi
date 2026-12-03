// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
)

func TestAccountedLaneRegistryRejectsLegacyFallback(t *testing.T){
 const env="FI_TEST_ACCOUNTED_LANE_REGISTRY"
 if os.Getenv(env)!="1"{
  cmd:=exec.Command(os.Args[0],"-test.run=^TestAccountedLaneRegistryRejectsLegacyFallback$")
  cmd.Env=append(os.Environ(),env+"=1")
  raw,err:=cmd.CombinedOutput();if err!=nil{t.Fatalf("registry subprocess: %v\n%s",err,raw)}
  return
 }
 charges:=[2]int{}
 lanes:=make([]*AccountedLane,2)
 for i:=range lanes{
  index:=i
  lanes[i]=explicitLaneFixture(t,BatchCapacityAuthority{Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{charges[index]++;return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}})
 }
 outsider:=explicitLaneFixture(t,BatchCapacityAuthority{Reserve:func(uint64)(func(uint64)error,error){t.Fatal("unregistered reserve");return nil,nil},Poison:func()error{return nil}})
 if err:=ConfigureAccountedLanes(lanes);err!=nil{t.Fatal(err)}
 if err:=ConfigurePolicy(lanes[0].policy);err==nil{t.Fatal("legacy policy rebound")}
 if _,err:=DefaultDir();err==nil{t.Fatal("implicit default permitted")}
 if err:=ConfiguredCheckpointRelease(nil);err==nil{t.Fatal("legacy checkpoint release silently permitted")}
 if !CheckpointReleaseEnabled(){t.Fatal("bounded mode lost release requirement")}
 identity:=CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)}
 for i,l:=range lanes{
  w,err:=NewWriter(l.policy.Directory,10,identity);if err!=nil{t.Fatal(err)}
  if err:=w.Append("fixture","scope",map[string]int{"lane":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  if charges[i]!=1{t.Fatal("writer not routed to admitted authority")}
  b:=w.FinalizedBatches()[0]
  ref,err:=ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount);if err!=nil{t.Fatal(err)}
  if err:=CheckpointReleaseForSpool(l.policy.Directory,[]ReleasedBatch{ref});err!=nil{t.Fatal(err)}
  if charges[i]!=2{t.Fatal("release not charged to admitted lane")}
  got,err:=ReadCheckpointReleases(l.policy.ReleaseDirectory);if err!=nil||len(got)!=1{t.Fatalf("release route: %v %v",got,err)}
  if err:=CheckpointReleaseForSpool(l.policy.Directory,[]ReleasedBatch{ref});err!=nil||charges[i]!=2{t.Fatalf("release replay: %v",err)}
  if i==0{
   peer,err:=ReadCheckpointReleases(lanes[1].policy.ReleaseDirectory)
   if err!=nil||len(peer)!=0||charges[1]!=0{t.Fatal("release crossed producer lane")}
  }
 }
 if err:=CheckpointReleaseForSpool(outsider.policy.Directory,nil);err==nil{t.Fatal("foreign release admitted")}
 if _,err:=NewWriter(outsider.policy.Directory,10,identity);err==nil{t.Fatal("foreign writer admitted")}
 if _,err:=outsider.NewWriter(identity);err==nil{t.Fatal("foreign explicit lane admitted")}
 if _,err:=RecoverAbandonedPublications(outsider.policy.Directory);err==nil{t.Fatal("foreign recovery admitted")}
 other:=filepath.Join(t.TempDir(),"new-spool")
 if _,err:=NewWriter(other,10,identity);err==nil{t.Fatal("unconfigured writer admitted")}
 if _,err:=os.Stat(other);!os.IsNotExist(err){t.Fatal("foreign namespace mutated")}
}
