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

// RollingOriginalEvidence is the immutable signed metadata associated with
// the exact receiver-owned batch. Inventory is the original envelope, not
// a fabricated one-batch FIGT descriptor. Its signature remains subject to
// independent B authorization using the appropriate retained trust context.
type RollingOriginalEvidence struct {
    Receipt RollingOriginalReceipt
    Inventory SignedBatchInventory
    Manifest []byte
}

// ConsumeRollingOriginal reads metadata and streams the original data
// exactly once. The callback may prepare provisional work; the caller
// must not authorize acceptance on callback success alone. Successful
// return additionally requires complete consumption, exact bytes and
// original SHA-256. No decompression, extraction or new custody copy.
// The caller must hold lifecycle ownership excluding reclamation;
// roots must be receiver-owned and read-only in the consuming process.
func ConsumeRollingOriginal(root string,want RollingOriginalReceipt,maxManifest uint64,consume func(RollingOriginalEvidence,io.Reader)error)error{
    if consume==nil||want.Version!=rollingCustodyVersion||maxManifest==0||maxManifest>64<<20||want.Entry.ManifestBytes>maxManifest{return errors.New("rolling handoff: invalid consumer or manifest bound")}
    if _,err:=(BatchInventory{Version:BatchInventoryVersion,SourceID:want.SourceID,EnvelopeID:"handoff",Batches:[]BatchInventoryEntry{want.Entry}}).SignatureInput();err!=nil{return err}
    if err:=validateSHA256("original inventory proof",want.ProofSHA256);err!=nil{return err}
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return errors.New("rolling handoff: absolute clean custody root required")}
    actual,err:=filepath.EvalSymlinks(root)
    if err!=nil{return err}
    if actual!=root{return errors.New("rolling handoff: symlink custody root forbidden")}
    st,err:=os.Lstat(root)
    if err!=nil{return err}
    mode:=os.FileMode(0400)
    shared:=st.Mode().Perm()==0750&&st.Mode()&os.ModeSetgid!=0
    if !st.IsDir()||(!shared&&st.Mode().Perm()!=0700){return errors.New("rolling handoff: unsafe custody root")}
    if shared{mode=0440}
    dir:=filepath.Join(root,rollingBatchObjectName(want.SourceID,want.Entry.BatchID))
    st,err=os.Lstat(dir)
    if err!=nil{return err}
    if !st.IsDir()||(!shared&&st.Mode().Perm()!=0700)||(shared&&(st.Mode().Perm()!=0750||st.Mode()&os.ModeSetgid==0)){return errors.New("rolling handoff: unsafe original directory")}
    raw,err:=rollingReadSmall(filepath.Join(dir,"original.json"),rollingCustodyReceiptMax,mode)
    if err!=nil{return err}
    canonical,err:=json.Marshal(want)
    if err!=nil{return err}
    if !bytes.Equal(raw,canonical){return errors.New("rolling handoff: original receipt conflict")}
    proof,err:=rollingReadSmall(filepath.Join(root,"proof-"+want.ProofSHA256+".json"),rollingInventoryProofMax,mode)
    if err!=nil{return err}
    if rollingSHA(proof)!=want.ProofSHA256{return errors.New("rolling handoff: inventory proof digest mismatch")}
    var signed SignedBatchInventory
    if err=json.Unmarshal(proof,&signed);err!=nil{return err}
    canonical,err=json.Marshal(signed)
    if err!=nil{return err}
    if !bytes.Equal(proof,canonical)||signed.Inventory.SourceID!=want.SourceID{return errors.New("rolling handoff: noncanonical or mismatched inventory")}
    if _,err=signed.Inventory.SignatureInput();err!=nil{return err}
    found:=false
    for _,entry:=range signed.Inventory.Batches{if entry==want.Entry{found=true;break}}
    if !found{return errors.New("rolling handoff: batch absent from bound inventory")}
    manifest,err:=rollingReadSmall(filepath.Join(dir,"manifest.json"),int64(maxManifest),mode)
    if err!=nil{return err}
    if uint64(len(manifest))!=want.Entry.ManifestBytes||rollingSHA(manifest)!=want.Entry.ManifestSHA256{return errors.New("rolling handoff: manifest digest or size mismatch")}
    data:=filepath.Join(dir,"data.jsonl")
    st,err=os.Lstat(data)
    if err!=nil{return err}
    if !st.Mode().IsRegular()||st.Mode().Perm()!=mode||st.Size()<1||uint64(st.Size())!=want.Entry.DataBytes{return errors.New("rolling handoff: unsafe original data")}
    f,err:=os.Open(data)
    if err!=nil{return err}
    defer f.Close()
    opened,err:=f.Stat()
    if err!=nil{return err}
    if !os.SameFile(st,opened)||opened.Size()!=st.Size(){return errors.New("rolling handoff: original data identity changed")}
    h:=sha256.New()
    limited:=&io.LimitedReader{R:f,N:int64(want.Entry.DataBytes)}
    if err=consume(RollingOriginalEvidence{Receipt:want,Inventory:signed,Manifest:manifest},io.TeeReader(limited,h));err!=nil{return err}
    if limited.N!=0{return errors.New("rolling handoff: consumer returned before original data complete")}
    var extra [1]byte
    if n,e:=io.ReadFull(f,extra[:]);n!=0||!errors.Is(e,io.EOF){return errors.New("rolling handoff: original data EOF mismatch")}
    if hex.EncodeToString(h.Sum(nil))!=want.Entry.DataSHA256{return errors.New("rolling handoff: original data digest mismatch")}
    after,err:=f.Stat()
    if err!=nil{return err}
    if !os.SameFile(opened,after)||opened.Size()!=after.Size()||!opened.ModTime().Equal(after.ModTime()){return fmt.Errorf("rolling handoff: original data changed during consumption")}
    return nil
}
