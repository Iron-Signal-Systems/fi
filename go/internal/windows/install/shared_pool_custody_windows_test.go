// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "context"
 "os"
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

func spilloverFreshFixture(t *testing.T)(ficustody.BoundedPlacement,IndependentFIIdentities,map[string]string){
 t.Helper()
 old,ids,guids:=boundedFreshFixture(t)
 drive:=old.Anchor[:1]
 p,err:=ficustody.PlanFiveProducerBoundedPlacement(old.Anchor,old.Working,old.SenderPool,[]string{drive},[]string{drive})
 if err!=nil{t.Fatal(err)}
 ids.GovernedObservation.SID="S-1-5-21-111111111-222222222-333333333-1006"
 return p,ids,guids
}

func TestSharedPoolFreshNativeTransactionAndRollback(t *testing.T){
 if !windows.GetCurrentProcessToken().IsElevated(){
  if os.Getenv("GITHUB_ACTIONS")=="true"{t.Fatal("native shared pool installer requires elevation")}
  t.Skip("native installer requires elevation")
 }
 p,ids,guids:=spilloverFreshFixture(t)
 witnesses,rollback,err:=provisionBoundedFreshCustodyTransaction(p,ids,"test-source",guids,nil,nil,true)
 if err!=nil{t.Fatal(err)}
 if rollback==nil{t.Fatal("missing rollback")}
 defer func(){if err:=rollback();err!=nil{t.Error(err)}}()
 plan,err:=ficustody.SharedPoolInstallPlan(p,ids.Writers())
 if err!=nil||len(witnesses)!=len(plan){t.Fatalf("incomplete witnesses %d %d %v",len(witnesses),len(plan),err)}
 roots,err:=ficustody.InspectBoundedRootInventory(p.Working,p.SenderPool,ids.Writers())
 if err!=nil{t.Fatal(err)}
 pool:=roots[len(roots)-1]
 inv,err:=ficustody.MeasureSharedPoolInventory(context.Background(),p,pool,ids.Writers(),1024)
 if err!=nil{t.Fatal(err)}
 if len(inv)!=len(p.Lanes)+1{t.Fatal("incomplete measured pool")}
 for _,r:=range inv{if r.UsedBytes!=0||r.SharedPoolID==""||r.LimitBytes!=p.SenderPool.MaxBytes{t.Fatal(r)}}
 policy:=ficustody.ProducerCapacityPolicy{RolloverBytes:500<<20,WorkingMultiplier:3}
 policies:=ficustody.ProducerCapacityPolicies{Collector:policy,Governed:policy,USN:policy,Security:policy,GovernedObservation:policy}
 all,err:=ficustody.MeasureSharedProducerInventory(context.Background(),p,roots,policies,ids.Writers(),1024)
 if err!=nil{t.Fatal(err)}
 poolCount:=0
 for _,r:=range all{if r.SharedPoolID!=""{poolCount++}}
 if poolCount!=len(inv){t.Fatal("partition inventory duplicated or omitted",poolCount)}
 if _,err:=ficustody.MeasureIndependentProducerInventory(context.Background(),p,roots,policies,1024);err==nil{t.Fatal("legacy accounting adopted shared pool")}
 if _,err:=ficustody.VerifySharedPoolInstalledPlacement(p,ids.Writers(),guids);err!=nil{t.Fatal(err)}
 anchor,paths,err:=ficustody.PlanTelemetryPublication(p)
 if err!=nil{t.Fatal(err)}
 var anchorWitness ficustody.BoundedRootWitness
 for _,w:=range roots{if w.Spec==anchor{anchorWitness=w}}
 got,objects,err:=ficustody.InspectTelemetryPublication(p,ids.Writers(),anchorWitness)
 if err!=nil||got!=paths||len(objects)!=8{t.Fatal("telemetry install readback",err)}
 if _,err:=ficustody.AdmitTelemetryPublication(p,ids.Writers(),anchorWitness);err==nil{t.Fatal("installer token admitted as telemetry sender")}
 for _,path:=range []string{paths.Spool,paths.Release,paths.Work,paths.ClaimRoot,paths.Sealed}{
  entries,err:=os.ReadDir(path)
  if err!=nil||len(entries)!=0{t.Fatal("telemetry activated during installation",path,err)}
 }
 // Exercise native readback of every installed partition without
 // pretending that the elevated fixture is a runtime gMSA.
 for _,lane:=range p.Lanes{
  w,err:=ficustody.InspectProducerSpillover(p,ids.Writers(),lane,guids[p.SenderPool.Drive])
  if err!=nil||w.Pool.Identity!=pool.Identity||w.Partition.FileIndex==0{t.Fatal(lane.Producer.ID,err)}
 }
 // Elevated installer identity is not an admitted runtime writer.
 if _,err:=ficustody.AdmitProducerSpillover(p,ids.Writers(),p.Lanes[0],guids[p.SenderPool.Drive]);err==nil{t.Fatal("installer token admitted as producer")}

}

func TestSharedPoolFreshPreflightPreservesExistingData(t *testing.T){
 p,ids,guids:=spilloverFreshFixture(t)
 if err:=os.Mkdir(p.SenderPool.Path,0700);err!=nil{t.Fatal(err)}
 sentinel:=filepath.Join(p.SenderPool.Path,"retained-evidence")
 if err:=os.WriteFile(sentinel,[]byte("preserve"),0600);err!=nil{t.Fatal(err)}
 if _,_,err:=provisionBoundedFreshCustodyTransaction(p,ids,"test-source",guids,nil,nil,true);err==nil{t.Fatal("existing pool adopted")}
 if _,err:=os.Stat(p.Anchor);!os.IsNotExist(err){t.Fatal("working root mutated")}
 raw,err:=os.ReadFile(sentinel)
 if err!=nil||string(raw)!="preserve"{t.Fatal("existing evidence changed",err)}
}

func TestSharedPoolRejectsMismatchedNativeSeedPlacement(t *testing.T){
 p,ids,guids:=spilloverFreshFixture(t)
 if _,_,err:=provisionBoundedFreshCustodyTransaction(p,ids,"test-source",guids,nil,&freshNativeSeedInstall{},true);err==nil{t.Fatal("unbound native seed admitted")}
 if _,err:=os.Stat(p.Anchor);!os.IsNotExist(err){t.Fatal("mutated before activation gate")}
}
