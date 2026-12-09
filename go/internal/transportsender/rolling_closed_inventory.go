// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
    "bytes"
    "context"
    "encoding/json"
    "errors"
    "io"
    "os"
    "path/filepath"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const rollingClosedInventoryName="rolling-inventory.json"
const rollingClosedInventoryPrefix=".rolling-inventory-open-"
const rollingClosedInventoryMax=4<<20
const rollingClosedInventoryVersion="fi-rolling-closed-inventory/1"

type rollingClosedInventory struct{
    Version string
    ClaimSHA256 string
    Transfer transportgeneration.TransferResult
    Signed transportgeneration.SignedBatchInventory
}

func validateRollingClosedInventory(c IndependentClaim,h independentPoolHandoff,r rollingClosedInventory,maxData,maxManifest,maxEnvelope uint64)error{
    digest,err:=independentClaimDigest(c)
    if err!=nil{return err}
    if r.Version!=rollingClosedInventoryVersion||r.ClaimSHA256!=digest||r.ClaimSHA256!=h.ClaimSHA256||r.Transfer!=h.Transfer{return errors.New("FI rolling inventory does not bind exact closed claim transfer")}
    if err:=validateRollingClaimMembership(c,r.Signed,maxData,maxManifest,maxEnvelope);err!=nil{return err}
    var total uint64
    for _,b:=range r.Signed.Inventory.Batches{total+=b.DataBytes+b.ManifestBytes}
    if total!=r.Transfer.Descriptor.SourceBytes{return errors.New("FI rolling inventory total differs from admitted source bytes")}
    return nil
}

func validateRollingClaimMembership(c IndependentClaim,signed transportgeneration.SignedBatchInventory,maxData,maxManifest,maxEnvelope uint64)error{
    if err:=c.validate();err!=nil{return err}
    if maxData==0||maxManifest==0||maxManifest>1<<20||maxEnvelope==0{return errors.New("FI rolling inventory bounds required")}
    if err:=transportgeneration.VerifyBatchInventorySignature(signed);err!=nil{return err}
    v:=signed.Inventory
    if v.SourceID!=c.SourceID||v.EnvelopeID!=c.GenerationID||len(v.Batches)!=len(c.Members){return errors.New("FI rolling inventory identity differs from claim")}
    var total uint64
    for i,b:=range v.Batches{
        m:=c.Members[i]
        if b.BatchID!=m.BatchID||b.DataBytes!=uint64(m.DataBytes)||b.DataSHA256!=m.DataSHA256||b.ManifestSHA256!=m.ManifestSHA256||b.DataBytes>maxData||b.ManifestBytes>maxManifest{return errors.New("FI rolling inventory member differs from exact claim or bound")}
        if b.DataBytes>maxEnvelope-total{return errors.New("FI rolling inventory exceeds envelope bound")}
        total+=b.DataBytes
        if b.ManifestBytes>maxEnvelope-total{return errors.New("FI rolling inventory exceeds envelope bound")}
        total+=b.ManifestBytes
    }
    return nil
}

func readRollingClosedInventory(dir string)(rollingClosedInventory,error){
    var r rollingClosedInventory
    f,err:=openIndependentSnapshotFile(filepath.Join(dir,rollingClosedInventoryName))
    if err!=nil{return r,err}
    raw,e:=io.ReadAll(io.LimitReader(f,rollingClosedInventoryMax+1))
    if err:=errors.Join(e,f.Close());err!=nil{return r,err}
    if len(raw)==0||len(raw)>rollingClosedInventoryMax{return r,errors.New("FI rolling inventory receipt outside bound")}
    if err:=json.Unmarshal(raw,&r);err!=nil{return r,err}
    canonical,err:=json.Marshal(r)
    if err!=nil{return r,err}
    if !bytes.Equal(raw,canonical){return r,errors.New("FI rolling inventory receipt not canonical")}
    return r,nil
}

// PrepareRollingClosedPoolInventory returns the exact durable signed inventory
// for a closed FIGT pool object. Caller holds exclusive admitted lane delivery
// ownership and supplies the working volume's allocation authority. No sender
// data is deleted, no ACK is fabricated and no network I/O occurs here.
// The first call verifies the original transfer and canonical membership.
// Subsequent calls read the existing signed receipt, never re-sign; delivery
// must independently bind its source bytes to this inventory before sending.
func PrepareRollingClosedPoolInventory(ctx context.Context,pool,sourceID string,w IndependentPoolWork,cfg GenerationSealConfig,maxData,maxManifest,maxEnvelope uint64,a *IndependentWorkingAccounting)(transportgeneration.SignedBatchInventory,error){
    var zero transportgeneration.SignedBatchInventory
    if ctx==nil||sourceID==""||cfg.SourceID!=sourceID{return zero,errors.New("FI rolling inventory requires exact source and context")}
    if err:=ctx.Err();err!=nil{return zero,err}
    if err:=a.validate();err!=nil{return zero,err}
    if err:=verifyIndependentPoolRoots(w.ClaimRoot,pool);err!=nil{return zero,err}
    dir,c,h,err:=verifyClosedPoolWork(w,sourceID)
    if err!=nil{return zero,err}
    // Never silently reinterpret or supersede an existing FIGT ACK.
    if _,err:=readIndependentDelivery(dir,c);err==nil{return zero,errors.New("FI rolling inventory cannot replace a FIGT acknowledgement")}else if !errors.Is(err,os.ErrNotExist){return zero,err}
    if prior,err:=readRollingClosedInventory(dir);err==nil{
        if err:=validateRollingClosedInventory(c,h,prior,maxData,maxManifest,maxEnvelope);err!=nil{return zero,err}
        return prior.Signed,nil
    }else if !errors.Is(err,os.ErrNotExist){return zero,err}
    // No previous incomplete publication may be silently replaced.
    names,err:=os.ReadDir(dir)
    if err!=nil{return zero,err}
    for _,e:=range names{if strings.HasPrefix(e.Name(),rollingClosedInventoryPrefix){return zero,errors.New("FI rolling inventory interrupted publication requires reconciliation")}}
    p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+c.GenerationID))
    if err!=nil{return zero,err}
    transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
    if err!=nil{return zero,err}
    if transfer!=h.Transfer{return zero,errors.New("FI rolling inventory pool payload differs from admitted transfer")}
    v,err:=rollingInventoryFromClaim(ctx,c,p,maxData,maxManifest,maxEnvelope)
    if err!=nil{return zero,err}
    signed,err:=transportgeneration.SignBatchInventory(v,cfg.BatchSigningCertificate,cfg.BatchSigner)
    if err!=nil{return zero,err}
    r:=rollingClosedInventory{Version:rollingClosedInventoryVersion,ClaimSHA256:h.ClaimSHA256,Transfer:transfer,Signed:signed}
    if err:=validateRollingClosedInventory(c,h,r,maxData,maxManifest,maxEnvelope);err!=nil{return zero,err}
    raw,err:=json.Marshal(r)
    if err!=nil{return zero,err}
    if err:=ctx.Err();err!=nil{return zero,err}
    if err:=persistBoundedAccountedSenderReceipt(dir,rollingClosedInventoryName,rollingClosedInventoryPrefix,raw,rollingClosedInventoryMax,a);err!=nil{return zero,err}
    prior,err:=readRollingClosedInventory(dir)
    if err!=nil{return zero,err}
    if err:=validateRollingClosedInventory(c,h,prior,maxData,maxManifest,maxEnvelope);err!=nil{return zero,err}
    exact,err:=json.Marshal(prior)
    if err!=nil||!bytes.Equal(raw,exact){return zero,errors.Join(err,errors.New("FI rolling inventory durable readback differs"))}
    return prior.Signed,nil
}
