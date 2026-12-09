//go:build !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportgeneration

import (
    "bytes"
    "encoding/json"
    "errors"
    "os"
    "path/filepath"
    "time"
)

// RollingInventoryAuthorization is the metadata-only independent trust
// result. It does not prove manifest/data bytes, relational facts, READY
// ownership, or acceptance. The caller must bind those separate proofs.
type RollingInventoryAuthorization struct {
    SourceID, BatchID, InventorySHA256, CertificateSHA256 string
    RootSHA256, IssuerSHA256, CRLSHA256 string
    CheckedAt time.Time
}

// AuthorizeRetainedRollingInventory reauthenticates the exact original
// envelope using independently supplied installed trust and limits.
// No data.jsonl/manifest.json opens, decompression, or payload rescans.
// Caller owns the batch lifecycle and uses receiver-owned read-only custody.
// Current-time authorization is intentional: no untrusted historical
// timestamp or receiver ACK can waive expiration or revocation.
func AuthorizeRetainedRollingInventory(root string,want RollingOriginalReceipt,config ReceiveConfig,maxData,maxManifest uint64)(RollingInventoryAuthorization,error){
    var zero RollingInventoryAuthorization
    if want.Version!=rollingCustodyVersion||want.SourceID!=config.Source.SourceID{
        return zero,errors.New("rolling B trust: original/source mismatch")
    }
    if err:=validateSHA256("original inventory proof",want.ProofSHA256);err!=nil{return zero,err}
    if _,err:=(BatchInventory{Version:BatchInventoryVersion,SourceID:want.SourceID,EnvelopeID:"B",Batches:[]BatchInventoryEntry{want.Entry}}).SignatureInput();err!=nil{return zero,err}
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return zero,errors.New("rolling B trust: clean absolute custody root required")}
    resolved,err:=filepath.EvalSymlinks(root);if err!=nil{return zero,err}
    if resolved!=root{return zero,errors.New("rolling B trust: symlink root forbidden")}
    st,err:=os.Lstat(root);if err!=nil{return zero,err}
    shared:=st.Mode().Perm()==0750&&st.Mode()&os.ModeSetgid!=0
    if !st.IsDir()||(!shared&&st.Mode().Perm()!=0700){return zero,errors.New("rolling B trust: unsafe root")}
    mode:=os.FileMode(0400);if shared{mode=0440}
    dir:=filepath.Join(root,rollingBatchObjectName(want.SourceID,want.Entry.BatchID))
    st,err=os.Lstat(dir);if err!=nil{return zero,err}
    if !st.IsDir()||(!shared&&st.Mode().Perm()!=0700)||(shared&&(st.Mode().Perm()!=0750||st.Mode()&os.ModeSetgid==0)){
        return zero,errors.New("rolling B trust: unsafe original directory")
    }
    actual,err:=rollingReadSmall(filepath.Join(dir,"original.json"),rollingCustodyReceiptMax,mode);if err!=nil{return zero,err}
    expected,err:=json.Marshal(want);if err!=nil{return zero,err}
    if !bytes.Equal(actual,expected){return zero,errors.New("rolling B trust: original receipt differs")}
    proof,err:=rollingReadSmall(filepath.Join(root,"proof-"+want.ProofSHA256+".json"),rollingInventoryProofMax,mode);if err!=nil{return zero,err}
    if rollingSHA(proof)!=want.ProofSHA256{return zero,errors.New("rolling B trust: inventory digest mismatch")}
    var signed SignedBatchInventory
    if err=json.Unmarshal(proof,&signed);err!=nil{return zero,err}
    verified,err:=VerifyBatchInventory(signed,config,maxData,maxManifest);if err!=nil{return zero,err}
    if !bytes.Equal(verified.proof,proof)||verified.sourceID!=want.SourceID{
        return zero,errors.New("rolling B trust: noncanonical or wrong source proof")
    }
    entry,ok:=verified.entries[want.Entry.BatchID]
    if !ok||entry!=want.Entry{return zero,errors.New("rolling B trust: original batch not authorized by signed inventory")}
    return RollingInventoryAuthorization{SourceID:want.SourceID,BatchID:entry.BatchID,InventorySHA256:want.ProofSHA256,
        CertificateSHA256:rollingSHA(signed.CertificateDER),RootSHA256:rollingSHA(config.Root.Raw),
        IssuerSHA256:rollingSHA(config.BatchIssuer.Raw),CRLSHA256:rollingSHA(config.BatchCRL.Raw),CheckedAt:config.CurrentTime.UTC()},nil
}
