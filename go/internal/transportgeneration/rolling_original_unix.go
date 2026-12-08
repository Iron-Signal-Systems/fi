// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package transportgeneration

import (
    "bytes"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
)

const rollingCustodyReceiptMax=32<<10
const rollingCustodyVersion="fi-rolling-original/1"

// This is authenticated ORIGINAL custody, not a collector semantic receipt,
// READY notification, transport ACK, or SoR Accepted proof. A later semantic
// gate must establish the exact collector record/manifest contract before ACK.
type RollingOriginalReceipt struct {
    Version string `json:"version"`
    SourceID string `json:"source_id"`
    Entry BatchInventoryEntry `json:"entry"`
    ProofSHA256 string `json:"proof_sha256"`
}

type RollingOriginalStore struct {
    root string
    shared bool
    inventory *VerifiedBatchInventory
    proofDigest string
}

func rollingSHA(p []byte)string{h:=sha256.Sum256(p);return hex.EncodeToString(h[:])}

func rollingBatchObjectName(source,id string)string{
    p:=appendLengthPrefixed([]byte("FI-ROLLING-CUSTODY-V1\x00"),source)
    p=appendLengthPrefixed(p,id)
    return "batch-"+rollingSHA(p)
}

// The root is a dedicated receiver-owned directory, private 0700 or
// restricted setgid 0750 for read-only SoR sharing. Its ancestors must
// be trusted and stable. Inventory proof is stored ONCE per exact signed
// envelope, not copied into every batch directory.
func NewRollingOriginalStore(root string,v *VerifiedBatchInventory)(*RollingOriginalStore,error){
    if v==nil||len(v.proof)==0||len(v.proof)>rollingInventoryProofMax{return nil,errors.New("rolling custody: authenticated inventory proof required")}
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return nil,errors.New("rolling custody: absolute clean root required")}
    resolved,err:=filepath.EvalSymlinks(root)
    if err!=nil{return nil,err}
    if resolved!=root{return nil,errors.New("rolling custody: symlink path forbidden")}
    st,err:=os.Lstat(root)
    if err!=nil{return nil,err}
    shared:=st.Mode().Perm()==0750&&st.Mode()&os.ModeSetgid!=0
    if !st.IsDir()||(!shared&&st.Mode().Perm()!=0700){return nil,errors.New("rolling custody: unsafe root permissions")}
    s:=&RollingOriginalStore{root:root,shared:shared,inventory:v,proofDigest:rollingSHA(v.proof)}
    if err=s.publishProof();err!=nil{return nil,err}
    return s,nil
}
func(s *RollingOriginalStore)fileMode()os.FileMode{
    if s.shared{return 0440}
    return 0400
}
func rollingSealFile(f *os.File,mode os.FileMode)error{
    if err:=f.Chmod(mode);err!=nil{_ = f.Close();return err}
    return errors.Join(f.Sync(),f.Close())
}
func rollingReadSmall(path string,max int64,mode os.FileMode)([]byte,error){
    st,err:=os.Lstat(path)
    if err!=nil{return nil,err}
    if !st.Mode().IsRegular()||st.Mode().Perm()!=mode||st.Size()<1||st.Size()>max{return nil,errors.New("rolling custody: unsafe or oversized metadata")}
    f,err:=os.Open(path)
    if err!=nil{return nil,err}
    defer f.Close()
    opened,err:=f.Stat()
    if err!=nil||!os.SameFile(st,opened){return nil,errors.New("rolling custody: metadata identity changed")}
    p,err:=io.ReadAll(io.LimitReader(f,max+1))
    if err!=nil{return nil,err}
    if int64(len(p))!=st.Size(){return nil,errors.New("rolling custody: metadata size changed")}
    return p,nil
}
func(s *RollingOriginalStore)publishProof()error{
    target:=filepath.Join(s.root,"proof-"+s.proofDigest+".json")
    if p,err:=rollingReadSmall(target,rollingInventoryProofMax,s.fileMode());err==nil{
        if !bytes.Equal(p,s.inventory.proof){return errors.New("rolling custody: proof collision")}
        return syncGenerationCustodyDirectory(s.root)
    }else if !errors.Is(err,os.ErrNotExist){return err}
    f,err:=os.CreateTemp(s.root,".proof-pending-")
    if err!=nil{return err}
    defer os.Remove(f.Name())
    if err=rollingWrite(f,s.inventory.proof);err!=nil{_ = f.Close();return err}
    if err=rollingSealFile(f,s.fileMode());err!=nil{return err}
    if err=os.Link(f.Name(),target);err!=nil{
        if !errors.Is(err,os.ErrExist){return err}
        p,readErr:=rollingReadSmall(target,rollingInventoryProofMax,s.fileMode())
        if readErr!=nil{return readErr}
        if !bytes.Equal(p,s.inventory.proof){return errors.New("rolling custody: proof collision")}
    }
    return syncGenerationCustodyDirectory(s.root)
}

// Receive reads exactly one frame, hashing while decompressing directly
// to the eventual original files. Rename is on the same filesystem.
// The caller must disconnect on error. No later frame is needed.
// Exact retries retain the original proof reference even across envelopes.
// No reclamation or ACK consumer is authorized by this library.
func(s *RollingOriginalStore)Receive(r io.Reader,maxWireData uint64,decoderConcurrency int)(RollingOriginalReceipt,error){
    return s.ReceiveArtifacts(r,maxWireData,decoderConcurrency,nil)
}

// ReceiveArtifacts runs an optional provisional streaming consumer within
// the original custody pass. The caller must not publish semantic success
// until this method has returned a durable original receipt.
func(s *RollingOriginalStore)ReceiveArtifacts(r io.Reader,maxWireData uint64,decoderConcurrency int,consume RollingArtifactConsumer)(RollingOriginalReceipt,error){
    var empty RollingOriginalReceipt
    if s==nil||s.inventory==nil{return empty,errors.New("rolling custody: store required")}
    pending,err:=os.MkdirTemp(s.root,".batch-pending-")
    if err!=nil{return empty,err}
    defer os.RemoveAll(pending)
    // Keep partial data private, then grant read-only shared access before
    // atomic publication. The receiver must own the root exclusively.
    if s.shared{
        if err=os.Chmod(pending,os.ModeSetgid|0700);err!=nil{return empty,err}
    }
    mf,err:=os.OpenFile(filepath.Join(pending,"manifest.json"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
    if err!=nil{return empty,err}
    df,err:=os.OpenFile(filepath.Join(pending,"data.jsonl"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
    if err!=nil{_ = mf.Close();return empty,err}
    entry,err:=s.inventory.ReadRollingBatchFrameArtifacts(r,mf,df,maxWireData,decoderConcurrency,consume)
    if err!=nil{_ = mf.Close();_ = df.Close();return empty,err}
    if err=errors.Join(rollingSealFile(mf,s.fileMode()),rollingSealFile(df,s.fileMode()));err!=nil{return empty,err}
    receipt:=RollingOriginalReceipt{Version:rollingCustodyVersion,SourceID:s.inventory.sourceID,Entry:entry,ProofSHA256:s.proofDigest}
    raw,err:=json.Marshal(receipt)
    if err!=nil{return empty,err}
    if len(raw)>rollingCustodyReceiptMax{return empty,errors.New("rolling custody: receipt exceeds bound")}
    rf,err:=os.OpenFile(filepath.Join(pending,"original.json"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
    if err!=nil{return empty,err}
    if err=rollingWrite(rf,raw);err!=nil{_ = rf.Close();return empty,err}
    if err=rollingSealFile(rf,s.fileMode());err!=nil{return empty,err}
    if s.shared{
        if err=os.Chmod(pending,os.ModeSetgid|0750);err!=nil{return empty,err}
    }
    if err=syncGenerationCustodyDirectory(pending);err!=nil{return empty,err}
    dest:=filepath.Join(s.root,rollingBatchObjectName(receipt.SourceID,entry.BatchID))
    // Unix rename cannot replace an existing nonempty batch directory.
    // The trusted receiver-only root must not contain empty final objects.
    if err=os.Rename(pending,dest);err!=nil{
        prior,readErr:=s.exactExisting(dest,receipt)
        if readErr!=nil{return empty,errors.Join(err,readErr)}
        receipt=prior
    }
    if err=syncGenerationCustodyDirectory(s.root);err!=nil{return empty,err}
    return receipt,nil
}
func(s *RollingOriginalStore)exactExisting(dir string,want RollingOriginalReceipt)(RollingOriginalReceipt,error){
    var prior RollingOriginalReceipt
    st,err:=os.Lstat(dir)
    if err!=nil{return prior,err}
    if !st.IsDir()||st.Mode()&os.ModeSymlink!=0{return prior,errors.New("rolling custody: unsafe existing batch")}
    raw,err:=rollingReadSmall(filepath.Join(dir,"original.json"),rollingCustodyReceiptMax,s.fileMode())
    if err!=nil{return prior,err}
    if err=json.Unmarshal(raw,&prior);err!=nil{return prior,err}
    if prior.Version!=want.Version||prior.SourceID!=want.SourceID||prior.Entry!=want.Entry{return prior,errors.New("rolling custody: stable batch identity conflict")}
    if err=validateSHA256("proof SHA-256",prior.ProofSHA256);err!=nil{return prior,err}
    proof,err:=rollingReadSmall(filepath.Join(s.root,"proof-"+prior.ProofSHA256+".json"),rollingInventoryProofMax,s.fileMode())
    if err!=nil{return prior,err}
    if rollingSHA(proof)!=prior.ProofSHA256{return prior,errors.New("rolling custody: prior proof digest mismatch")}
    var signed SignedBatchInventory
    if err=json.Unmarshal(proof,&signed);err!=nil{return prior,err}
    found:=false
    for _,entry:=range signed.Inventory.Batches{if entry==prior.Entry{found=true;break}}
    if !found||signed.Inventory.SourceID!=prior.SourceID{return prior,errors.New("rolling custody: prior proof does not bind batch")}
    // Existing original data are checked only on retries, not on normal
    // first publication. Reuse is never based on file size alone.
    for _,a:=range []struct{name string;size uint64;digest string}{
        {"manifest.json",prior.Entry.ManifestBytes,prior.Entry.ManifestSHA256},
        {"data.jsonl",prior.Entry.DataBytes,prior.Entry.DataSHA256},
    }{
        path:=filepath.Join(dir,a.name)
        st,err:=os.Lstat(path)
        if err!=nil{return prior,err}
        if !st.Mode().IsRegular()||st.Mode().Perm()!=s.fileMode()||uint64(st.Size())!=a.size{return prior,errors.New("rolling custody: unsafe existing artifact")}
        f,err:=os.Open(path)
        if err!=nil{return prior,err}
        opened,statErr:=f.Stat()
        if statErr!=nil||!os.SameFile(st,opened){_ = f.Close();return prior,errors.New("rolling custody: existing artifact changed")}
        err=errors.Join(copyInventoryArtifact(f,io.Discard,a.size,a.digest),f.Close())
        if err!=nil{return prior,fmt.Errorf("rolling custody: existing %s: %w",a.name,err)}
    }
    return prior,nil
}


// VerifyRetainedRollingOriginal is recovery-only. A freshly authenticated
// inventory must authorize the exact original identity and both hashes.
// Revalidate retained files, rather than accepting metadata alone. Never
// create a new proof, decompress or replace the original. The caller must
// exclude concurrent reclamation and establish semantic receipt authority.
func VerifyRetainedRollingOriginal(root string,v *VerifiedBatchInventory,want RollingOriginalReceipt)error{
    if v==nil||want.Version!=rollingCustodyVersion||v.sourceID!=want.SourceID{return errors.New("rolling recovery: original source mismatch")}
    entry,ok:=v.entries[want.Entry.BatchID]
    if !ok||entry!=want.Entry{return errors.New("rolling recovery: original not authorized by current inventory")}
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return errors.New("rolling recovery: absolute clean root required")}
    resolved,err:=filepath.EvalSymlinks(root)
    if err!=nil{return err}
    if resolved!=root{return errors.New("rolling recovery: symlink root forbidden")}
    st,err:=os.Lstat(root)
    if err!=nil{return err}
    shared:=st.Mode().Perm()==0750&&st.Mode()&os.ModeSetgid!=0
    if !st.IsDir()||(!shared&&st.Mode().Perm()!=0700){return errors.New("rolling recovery: unsafe custody root")}
    store:=&RollingOriginalStore{root:root,shared:shared,inventory:v}
    actual,err:=store.exactExisting(filepath.Join(root,rollingBatchObjectName(want.SourceID,want.Entry.BatchID)),want)
    if err!=nil{return err}
    if actual!=want{return errors.New("rolling recovery: original receipt differs from durable semantic receipt")}
    return syncGenerationCustodyDirectory(root)
}
