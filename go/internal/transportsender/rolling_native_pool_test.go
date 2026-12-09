// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestStageRollingNativePool(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claims:=filepath.Join(root,"claims")
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{claims,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 releaseClaimFixtures(t,source,w.FinalizedBatches())
 const sourceID="iss-fs-01.iss.local"
 c,found,err:=NextIndependentClaim(ctx,source,claims,sourceID,1<<20)
 if err!=nil||!found{t.Fatal("claim",err)}
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 a:=&IndependentWorkingAccounting{Reserve:func(n uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 if _,err:=PrepareRollingActiveClaimInventory(ctx,source,claims,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert},1<<20,1<<20,1<<20,a);err!=nil{t.Fatal(err)}
 lane:=IndependentPoolLane{ID:"fixture",Spool:source,ClaimRoot:claims}
 var reserved,used uint64
 p:=&IndependentPoolAccounting{Reserve:func(n uint64)(func(uint64)error,error){reserved+=n;return func(actual uint64)error{used+=actual;return nil},nil},Poison:a.Poison,CreditReclamation:func(uint64)error{t.Fatal("unexpected credit");return nil}}
 denied:=*p
 denied.Reserve=func(uint64)(func(uint64)error,error){return nil,ErrIndependentPoolCapacity}
 stage:=func(a *IndependentPoolAccounting)error{return StageRollingNativePool(ctx,lane,pool,sourceID,1<<20,1<<20,1<<20,1<<20,a)}
 if err:=stage(&denied);err!=ErrIndependentPoolCapacity{t.Fatal("capacity denial",err)}
 final:=filepath.Join(pool,nativeFramePoolPrefix+c.GenerationID)
 if _,err:=os.Stat(final);!os.IsNotExist(err){t.Fatal("denied stage published payload")}
 if err:=stage(p);err!=nil{t.Fatal(err)}
 actual,err:=senderPrivateFootprint(final)
 if err!=nil||actual!=used||used==0||used>reserved{t.Fatal("pool accounting",actual,used,reserved,err)}
 before:=reserved
 if err:=stage(p);err!=nil||reserved!=before{t.Fatal("retry reallocated",err)}
 frame:=filepath.Join(final,nativeFrameName(0))
 raw,err:=os.ReadFile(frame)
 if err!=nil||!strings.HasPrefix(string(raw),"FIBAT001"){t.Fatal("not a native wire frame",err)}
 raw[len(raw)/2]^=1
 if err:=os.WriteFile(frame,raw,0600);err!=nil{t.Fatal(err)}
 if err:=stage(p);err==nil{t.Fatal("corrupt staged frame accepted")}
 for _,m:=range c.Members{
  if _,err:=os.Stat(filepath.Join(source,"batch-"+m.BatchID+".jsonl"));err!=nil{t.Fatal("original lost",err)}
 }
}
