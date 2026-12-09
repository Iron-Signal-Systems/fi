// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import(
    "bytes"
    "context"
    "encoding/json"
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestRollingClosedPoolInventoryDurableRetry(t *testing.T){
    ctx:=context.Background()
    root:=t.TempDir()
    source:=filepath.Join(root,"producer","spool")
    claims:=filepath.Join(root,"sender","claims")
    pool:=filepath.Join(root,"pool")
    for _,p:=range []string{claims,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
    w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
    if err!=nil{t.Fatal(err)}
    if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
    if err:=w.Close();err!=nil{t.Fatal(err)}
    b:=w.FinalizedBatches()[0]
    releaseClaimFixtures(t,source,[]spool.FinalizedBatch{b})
    const sourceID="iss-fs-01.iss.local"
    c,found,err:=NextIndependentClaim(ctx,source,claims,sourceID,1<<20)
    if err!=nil||!found{t.Fatalf("claim: %t %v",found,err)}
    key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
    cfg:=GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20}
    if _,err:=SealIndependentClaim(ctx,source,claims,cfg);err!=nil{t.Fatal(err)}
    if _,err:=StageIndependentPoolGeneration(ctx,claims,pool,sourceID,1<<20);err!=nil{t.Fatal(err)}
    work,err:=CloseIndependentPoolClaim(ctx,source,claims,pool,sourceID)
    if err!=nil{t.Fatal(err)}
    dir,err:=poolWorkDir(work)
    if err!=nil{t.Fatal(err)}
    var reserved,settled uint64
    a:=&IndependentWorkingAccounting{Reserve:func(n uint64)(func(uint64)error,error){reserved+=n;return func(used uint64)error{settled+=used;return nil},nil},Poison:func()error{t.Fatal("unexpected capacity poison");return nil}}
    denied:=&IndependentWorkingAccounting{Reserve:func(uint64)(func(uint64)error,error){return nil,ErrIndependentPoolCapacity},Poison:a.Poison}
    if _,err:=PrepareRollingClosedPoolInventory(ctx,pool,sourceID,work,cfg,1<<20,1<<20,1<<20,denied);err==nil{t.Fatal("capacity denial ignored")}
    if _,err:=os.Stat(filepath.Join(dir,rollingClosedInventoryName));!os.IsNotExist(err){t.Fatal("receipt after capacity denial")}
    first,err:=PrepareRollingClosedPoolInventory(ctx,pool,sourceID,work,cfg,1<<20,1<<20,1<<20,a)
    if err!=nil{t.Fatal(err)}
    if reserved==0||reserved!=settled{t.Fatalf("unsettled receipt capacity %d/%d",settled,reserved)}
    before:=reserved
    // No signer or certificate on restart: only the exact persisted proof wins.
    retry,err:=PrepareRollingClosedPoolInventory(ctx,pool,sourceID,work,GenerationSealConfig{SourceID:sourceID},1<<20,1<<20,1<<20,a)
    if err!=nil{t.Fatal(err)}
    x,_:=json.Marshal(first);y,_:=json.Marshal(retry)
    if !bytes.Equal(x,y)||reserved!=before{t.Fatal("retry changed proof or reserved new space")}
    if err:=ReclaimClosedPoolGeneration(ctx,pool,sourceID,work);err==nil{t.Fatal("inventory authorized retirement")}
    receipt,err:=readRollingClosedInventory(dir)
    if err!=nil{t.Fatal(err)}
    receipt.Signed.Signature[0]^=1
    raw,err:=json.Marshal(receipt)
    if err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(filepath.Join(dir,rollingClosedInventoryName),raw,0600);err!=nil{t.Fatal(err)}
    if _,err:=PrepareRollingClosedPoolInventory(ctx,pool,sourceID,work,cfg,1<<20,1<<20,1<<20,a);err==nil{t.Fatal("corrupt signature silently replaced")}
    if _,err:=os.Stat(filepath.Join(pool,"generation-"+c.GenerationID));err!=nil{t.Fatal("sealed custody lost")}
}
