// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "io"
    "os"
    "path/filepath"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const rollingDeliveryName = "rolling-acknowledgement.json"
const rollingDeliveryVersion = "fi-rolling-delivery/1"
const rollingDeliveryMax = 1 << 20

// Each digest occupies its exact inventory ordinal. Store no redundant entry
// metadata. Only a complete matched authenticated session may create this
// receipt; the independent FIGT receipt is never a substitute.
type rollingDelivery struct {
    Version string
    ClaimSHA256 string
    InventorySHA256 string
    ReceiptSHA256 []string
}

func rollingProofDigest(s transportgeneration.SignedBatchInventory) (string,error) {
    raw,err:=json.Marshal(s)
    if err!=nil{return "",err}
    sum:=sha256.Sum256(raw)
    return hex.EncodeToString(sum[:]),nil
}

func validateRollingDelivery(r rollingDelivery, inventory rollingClosedInventory) error {
    return validateRollingReceipt(r,inventory.ClaimSHA256,inventory.Signed)
}

func validateRollingReceipt(r rollingDelivery,claimSHA string,signed transportgeneration.SignedBatchInventory)error{
    digest,err:=rollingProofDigest(signed)
    if err!=nil{return err}
    if r.Version!=rollingDeliveryVersion||r.ClaimSHA256!=claimSHA||
        r.InventorySHA256!=digest||len(r.ReceiptSHA256)!=len(signed.Inventory.Batches){
        return errors.New("FI rolling delivery does not bind complete exact inventory")
    }
    session,err:=transportgeneration.NewRollingSenderSession(signed)
    if err!=nil{return err}
    for i,d:=range r.ReceiptSHA256{
        if _,err:=session.Reply(uint32(i),transportgeneration.RollingReplyRecorded,d);err!=nil{return err}
    }
    return nil
}

func readRollingDelivery(dir string, inventory rollingClosedInventory)(rollingDelivery,error){
    return readRollingReceipt(dir,inventory.ClaimSHA256,inventory.Signed)
}

func readRollingReceipt(dir,claimSHA string,signed transportgeneration.SignedBatchInventory)(rollingDelivery,error){
    var r rollingDelivery
    f,err:=openIndependentSnapshotFile(filepath.Join(dir,rollingDeliveryName))
    if err!=nil{return r,err}
    raw,e:=io.ReadAll(io.LimitReader(f,rollingDeliveryMax+1))
    if err:=errors.Join(e,f.Close());err!=nil{return r,err}
    if len(raw)==0||len(raw)>rollingDeliveryMax{return r,errors.New("FI rolling delivery receipt outside bound")}
    if err:=json.Unmarshal(raw,&r);err!=nil{return r,err}
    canonical,err:=json.Marshal(r)
    if err!=nil{return r,err}
    if !bytes.Equal(raw,canonical){return r,errors.New("FI rolling delivery receipt not canonical")}
    return r,validateRollingReceipt(r,claimSHA,signed)
}

// DeliverRollingClosedPoolSession runs the native rolling protocol against
// a caller-authenticated, deadline-bounded stream. The caller must own the
// lane and supply an exact immutable batch opener. This stage deliberately
// does not integrate runtime activation or retirement. A failed session
// leaves the original compressed object and signed inventory intact.
// A complete existing receipt can be recovered without network I/O.
func DeliverRollingClosedPoolSession(ctx context.Context,pool,sourceID string,w IndependentPoolWork,stream io.ReadWriter,open transportgeneration.RollingOpenBatch,maxData,maxManifest,maxEnvelope,maxWire uint64,a *IndependentWorkingAccounting)error{
    if ctx==nil{return errors.New("FI rolling delivery context required")}
    if err:=ctx.Err();err!=nil{return err}
    if err:=a.validate();err!=nil{return err}
    if err:=verifyIndependentPoolRoots(w.ClaimRoot,pool);err!=nil{return err}
    dir,c,h,err:=verifyClosedPoolWork(w,sourceID)
    if err!=nil{return err}
    if _,err:=readIndependentDelivery(dir,c);err==nil{return errors.New("FI rolling delivery cannot replace FIGT ACK")}else if !errors.Is(err,os.ErrNotExist){return err}
    inventory,err:=readRollingClosedInventory(dir)
    if err!=nil{return err}
    if err:=validateRollingClosedInventory(c,h,inventory,maxData,maxManifest,maxEnvelope);err!=nil{return err}
    return deliverRollingInventorySession(ctx,dir,h.ClaimSHA256,inventory.Signed,stream,open,maxWire,a)
}

func deliverRollingInventorySession(ctx context.Context,dir,claimSHA string,signed transportgeneration.SignedBatchInventory,stream io.ReadWriter,open transportgeneration.RollingOpenBatch,maxWire uint64,a *IndependentWorkingAccounting)error{
    return persistCompleteRollingSession(ctx,dir,claimSHA,signed,a,func(session *transportgeneration.RollingBatchSession,onACK func(transportgeneration.RollingBatchReply)error)error{
        if stream==nil||open==nil{return errors.New("FI rolling delivery requires authenticated transport and immutable batch opener")}
        return transportgeneration.SendRollingSession(stream,stream,session,maxWire,open,onACK)
    })
}

// Both original and retained-frame delivery use one exact durable ACK
// publication transaction. The session callback is private; no external
// caller can substitute an unverified ACK list for the protocol exchange.
func persistCompleteRollingSession(ctx context.Context,dir,claimSHA string,signed transportgeneration.SignedBatchInventory,a *IndependentWorkingAccounting,run func(*transportgeneration.RollingBatchSession,func(transportgeneration.RollingBatchReply)error)error)error{
    if _,err:=readRollingReceipt(dir,claimSHA,signed);err==nil{return nil}else if !errors.Is(err,os.ErrNotExist){return err}
    session,err:=transportgeneration.NewRollingSenderSession(signed)
    if err!=nil{return err}
    digest,err:=rollingProofDigest(signed)
    if err!=nil{return err}
    r:=rollingDelivery{Version:rollingDeliveryVersion,ClaimSHA256:claimSHA,InventorySHA256:digest,ReceiptSHA256:make([]string,0,session.Count())}
    // Capacity-accounted publication occurs only after all exact matches.
    // A failed reservation preserves custody; retry uses the same inventory.
    if err:=run(session,func(reply transportgeneration.RollingBatchReply)error{
        if err:=ctx.Err();err!=nil{return err}
        if int(reply.Ordinal)!=len(r.ReceiptSHA256){return errors.New("FI rolling delivery ACK order differs")}
        r.ReceiptSHA256=append(r.ReceiptSHA256,reply.ReceiptSHA256)
        return nil
    });err!=nil{return err}
    if err:=ctx.Err();err!=nil{return err}
    if err:=validateRollingReceipt(r,claimSHA,signed);err!=nil{return err}
    raw,err:=json.Marshal(r)
    if err!=nil{return err}
    if err:=persistBoundedAccountedSenderReceipt(dir,rollingDeliveryName,".rolling-acknowledgement-open-",raw,rollingDeliveryMax,a);err!=nil{return err}
    prior,err:=readRollingReceipt(dir,claimSHA,signed)
    if err!=nil{return err}
    exact,err:=json.Marshal(prior)
    if err!=nil||!bytes.Equal(raw,exact){return errors.Join(err,errors.New("FI rolling delivery durable readback differs"))}
    return nil
}

// readClosedPoolAcknowledgedTransfer is shared by custody coverage,
// scheduling and broker reclamation. Both receipt domains remain distinct;
// native proof is verified against the exact admitted claim and transfer.
// An inventory alone never authorizes deletion. No fabricated FIGT ACK.
func readClosedPoolAcknowledgedTransfer(dir string,c IndependentClaim,h independentPoolHandoff)(transportgeneration.TransferResult,error){
    var zero transportgeneration.TransferResult
    legacy,legacyErr:=readIndependentDelivery(dir,c)
    if legacyErr!=nil&&!errors.Is(legacyErr,os.ErrNotExist){return zero,legacyErr}
    inventory,inventoryErr:=readRollingClosedInventory(dir)
    if errors.Is(inventoryErr,os.ErrNotExist){
        if _,err:=os.Lstat(filepath.Join(dir,rollingDeliveryName));!errors.Is(err,os.ErrNotExist){
            return zero,errors.Join(err,errors.New("FI native ACK without exact signed inventory"))
        }
        if legacyErr!=nil{return zero,legacyErr}
        if legacy.Transfer!=h.Transfer{return zero,errors.New("FI FIGT ACK differs from admitted transfer")}
        return legacy.Transfer,nil
    }
    if inventoryErr!=nil{return zero,inventoryErr}
    if legacyErr==nil{return zero,errors.New("FI native inventory conflicts with FIGT ACK")}
    // Match the deployed ASA-1 candidate's reviewed artifact limits.
    if err:=validateRollingClosedInventory(c,h,inventory,512<<20,1<<20,75<<30);err!=nil{return zero,err}
    if _,err:=readRollingDelivery(dir,inventory);err!=nil{return zero,err}
    return h.Transfer,nil
}
