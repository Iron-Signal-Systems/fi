// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build freebsd

package transportreceiver

import (
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "sync"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationready"
    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// Stripes prevent a retry from publishing/reopening the same custody while
// reclamation is in progress. Independent transfers remain concurrent.
type generationLifecycle struct{ stripes [256]sync.Mutex }
func (g *generationLifecycle) lock(source,generation string)*sync.Mutex{
    h:=sha256.Sum256([]byte(source+"\x00"+generation))
    return &g.stripes[h[0]]
}

func runGenerationReclamation(ctx context.Context,c Config){
    tick:=time.NewTicker(time.Second)
    defer tick.Stop()
    for {
        if err:=reclaimGenerationPass(ctx,c);err!=nil{
            fmt.Fprintf(os.Stderr,"FI RECEIVER RECLAMATION RETRY: %v\n",err)
        }
        select{case <-ctx.Done():return;case <-tick.C:}
    }
}

func reclaimGenerationPass(ctx context.Context,c Config)error{
    pending,err:=generationready.ReadAcceptances(c.GenerationReadyRoot)
    if err!=nil{return err}
    var first error
    for _,a:=range pending{
        if ctx.Err()!=nil{return ctx.Err()}
        lock:=c.generationLifecycle.lock(a.SourceID,a.GenerationID)
        if !lock.TryLock(){continue}
        err:=reclaimAcceptedGeneration(c,a)
        lock.Unlock()
        if err!=nil&&first==nil{first=err}
    }
    return first
}

func reclaimRoot(path string)error{
    resolved,err:=filepath.EvalSymlinks(path)
    if err!=nil{return err}
    if !filepath.IsAbs(path)||filepath.Clean(path)!=path||resolved!=path{return errors.New("FI reclamation unsafe root")}
    st,err:=os.Lstat(path);if err!=nil{return err}
    if !st.IsDir()||st.Mode().Perm()&022!=0{return errors.New("FI reclamation unsafe directory permissions")}
    return nil
}

func reclaimSync(dir string)error{
    f,err:=os.Open(dir);if err!=nil{return err}
    return errors.Join(f.Sync(),f.Close())
}

func reclaimRead(path string,limit int64)([]byte,error){
    st,err:=os.Lstat(path);if err!=nil{return nil,err}
    if !st.Mode().IsRegular()||st.Mode().Perm()&022!=0||st.Size()<=0||st.Size()>limit{return nil,errors.New("FI reclamation unsafe object")}
    f,err:=os.Open(path);if err!=nil{return nil,err}
    defer f.Close()
    opened,err:=f.Stat();if err!=nil||!os.SameFile(st,opened){return nil,errors.New("FI reclamation changed object")}
    raw,err:=io.ReadAll(io.LimitReader(f,limit+1))
    if err!=nil||int64(len(raw))!=st.Size(){return nil,errors.Join(err,errors.New("FI reclamation changed object length"))}
    return raw,nil
}

func reclaimAbsent(path string)(bool,error){
    _,err:=os.Lstat(path)
    if errors.Is(err,os.ErrNotExist){return true,nil}
    return false,err
}

// Only an exact receipt hash from the accepted handoff and absence of its
// READY marker authorize deletion. Receipt is last; acceptance marker is
// removed only after every custody parent has been synced. Repeating a
// partially completed cleanup is safe across process interruption.
func reclaimAcceptedGeneration(c Config,a generationready.Acceptance)error{
    name,err:=a.Name();if err!=nil{return err}
    present,err:=generationready.ReceiptNamePresentForSource(c.GenerationReadyRoot,a.SourceID,name)
    if err!=nil||present{return err}
    recordedRoot:=c.GenerationRecordedRoot
    if c.GenerationSourceNamespaces{
        recordedRoot,err=generationrecorder.RecordedSourceDirectory(recordedRoot,a.SourceID)
        if err!=nil{return err}
    }
    for _,root:=range []string{recordedRoot,c.GenerationCustodyRoot,c.GenerationVerifiedCacheRoot}{
        if err:=reclaimRoot(root);err!=nil{return err}
    }
    receiptPath:=filepath.Join(recordedRoot,name)
    original:=filepath.Join(c.GenerationCustodyRoot,transportgeneration.DurableCustodyObjectName(a.SourceID,a.GenerationID))
    cache:=filepath.Join(c.GenerationVerifiedCacheRoot,"receipt-"+a.ReceiptSHA256)
    retiring:=filepath.Join(c.GenerationVerifiedCacheRoot,".fi-reclaim-"+a.ReceiptSHA256)

    raw,err:=reclaimRead(receiptPath,256<<10)
    if errors.Is(err,os.ErrNotExist){
        // Only a crash after the last custody removal can leave no receipt.
        for _,p:=range []string{original,cache,retiring}{
            absent,e:=reclaimAbsent(p)
            if e!=nil||!absent{return errors.Join(e,errors.New("FI reclamation receipt missing while custody remains"))}
        }
        // Retry the durability barriers before acknowledging completion.
        for _,root:=range []string{recordedRoot,c.GenerationCustodyRoot,c.GenerationVerifiedCacheRoot}{
            if err:=reclaimSync(root);err!=nil{return err}
        }
        return generationready.RemoveAcceptance(c.GenerationReadyRoot,a)
    }
    if err!=nil{return err}
    digest:=sha256.Sum256(raw)
    if hex.EncodeToString(digest[:])!=a.ReceiptSHA256{return errors.New("FI reclamation receipt SHA256 mismatch")}
    receipt,err:=generationrecorder.UnmarshalRecordedReceipt(raw)
    if err!=nil{return err}
    if receipt.Descriptor.SourceID!=a.SourceID||receipt.Descriptor.GenerationID!=a.GenerationID{return errors.New("FI reclamation original receipt identity mismatch")}

    if st,e:=os.Lstat(original);e==nil{
        if !st.Mode().IsRegular()||st.Mode().Perm()!=0400||uint64(st.Size())!=receipt.TransferBytes{return errors.New("FI reclamation unsafe original custody")}
    }else if !errors.Is(e,os.ErrNotExist){return e}

    // A retry after an interrupted reclaim can republish a fresh exact
    // cache while the prior private retiring directory remains. Finish
    // that prior removal before moving any newly published cache.
    if st,e:=os.Lstat(retiring);e==nil{
        if !st.IsDir()||st.Mode().Perm()&022!=0{return errors.New("FI reclamation unsafe retiring cache")}
        if e=os.RemoveAll(retiring);e!=nil{return e}
        if e=reclaimSync(c.GenerationVerifiedCacheRoot);e!=nil{return e}
    }else if !errors.Is(e,os.ErrNotExist){return e}

    // Validate the exact receiver cache marker before atomically removing
    // it from the published namespace. A private retiring directory is
    // resumable even if recursive removal was interrupted.
    if st,e:=os.Lstat(cache);e==nil{
        if !st.IsDir()||st.Mode().Perm()&022!=0{return errors.New("FI reclamation unsafe cache")}
        markerRaw,e:=reclaimRead(filepath.Join(cache,"verified.json"),4096)
        if e!=nil{return e}
        var marker struct{
            ReceiptSHA256 string `json:"receipt_sha256"`
            TransferSHA256 string `json:"transfer_sha256"`
            BatchCount uint64 `json:"batch_count"`
            RecordCount uint64 `json:"record_count"`
            DataBytes uint64 `json:"data_bytes"`
        }
        if e=json.Unmarshal(markerRaw,&marker);e!=nil{return e}
        if marker.ReceiptSHA256!=a.ReceiptSHA256||marker.TransferSHA256!=receipt.TransferSHA256||
            marker.BatchCount!=receipt.BatchCount||marker.RecordCount!=receipt.RecordCount||marker.DataBytes!=receipt.DataBytes{
            return errors.New("FI reclamation verified cache identity mismatch")
        }
        absent,e:=reclaimAbsent(retiring)
        if e!=nil||!absent{return errors.Join(e,errors.New("FI reclamation conflicting retiring cache"))}
        if e=os.Rename(cache,retiring);e!=nil{return e}
        if e=reclaimSync(c.GenerationVerifiedCacheRoot);e!=nil{return e}
    }else if !errors.Is(e,os.ErrNotExist){return e}

    if st,e:=os.Lstat(retiring);e==nil{
        if !st.IsDir()||st.Mode().Perm()&022!=0{return errors.New("FI reclamation unsafe retiring cache")}
        if e=os.RemoveAll(retiring);e!=nil{return e}
    }else if !errors.Is(e,os.ErrNotExist){return e}
    if err=reclaimSync(c.GenerationVerifiedCacheRoot);err!=nil{return err}

    if err=os.Remove(original);err!=nil&&!errors.Is(err,os.ErrNotExist){return err}
    if err=reclaimSync(c.GenerationCustodyRoot);err!=nil{return err}
    if err=os.Remove(receiptPath);err!=nil{return err}
    if err=reclaimSync(recordedRoot);err!=nil{return err}
    if err=generationready.RemoveAcceptance(c.GenerationReadyRoot,a);err!=nil{return err}
    fmt.Printf("FI RECEIVER CUSTODY RECLAIMED source=%s generation=%s receipt_sha256=%s canonical_accepted=true\n",a.SourceID,a.GenerationID,a.ReceiptSHA256)
    return nil
}
