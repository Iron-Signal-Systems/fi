// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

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

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const RollingRecordedVersion="fi-rolling-recorded/1"
const rollingRecordedMaxBytes=32<<10

// RollingRecordedReceipt binds the exact authenticated original to the
// collector semantic facts. It persists independently of original custody.
// This is NOT an A/B acceptance or reclamation proof. A future transport
// listener must also establish durable READY/Accepted ownership before ACK.
type RollingRecordedReceipt struct {
    Version string `json:"version"`
    Original transportgeneration.RollingOriginalReceipt `json:"original"`
    Records uint64 `json:"records"`
    DataBytes uint64 `json:"data_bytes"`
}

type RollingRecordedLedger struct{
    root string
    mode os.FileMode
}

func NewRollingRecordedLedger(root string)(*RollingRecordedLedger,error){
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return nil,errors.New("rolling recorded: absolute clean ledger root required")}
    resolved,err:=filepath.EvalSymlinks(root)
    if err!=nil{return nil,err}
    if resolved!=root{return nil,errors.New("rolling recorded: symlink ledger path forbidden")}
    st,err:=os.Lstat(root)
    if err!=nil{return nil,err}
    if !st.IsDir(){return nil,errors.New("rolling recorded: directory required")}
    mode:=os.FileMode(0400)
    switch{
    case st.Mode().Perm()==0700:
    case st.Mode().Perm()==0750&&st.Mode()&os.ModeSetgid!=0:mode=0440
    default:return nil,errors.New("rolling recorded: unsafe ledger root permissions")
    }
    return &RollingRecordedLedger{root:root,mode:mode},nil
}

func rollingRecordedName(source,batch string)string{
    // JSON array encoding is unambiguous even when identities contain
    // punctuation. This key does not depend on transport envelope identity.
    raw,_:=json.Marshal([2]string{source,batch})
    h:=sha256.Sum256(append([]byte("FI-ROLLING-RECORDED-V1\x00"),raw...))
    return "recorded-"+hex.EncodeToString(h[:])+".json"
}

func(r RollingRecordedReceipt)Validate()error{
    if r.Version!=RollingRecordedVersion||r.Original.Version!="fi-rolling-original/1"||
       r.Records==0||r.DataBytes!=r.Original.Entry.DataBytes||r.Records>r.DataBytes{
        return errors.New("rolling recorded: invalid semantic receipt facts")
    }
    if err:=validateRecorderSHA256("rolling original proof SHA-256",r.Original.ProofSHA256);err!=nil{return err}
    // Apply the existing signed inventory structural rules to the original
    // identity and entry; the durable original already established trust.
    _,err:=(transportgeneration.BatchInventory{
        Version:transportgeneration.BatchInventoryVersion,
        SourceID:r.Original.SourceID,EnvelopeID:"recorded",
        Batches:[]transportgeneration.BatchInventoryEntry{r.Original.Entry},
    }).SignatureInput()
    return err
}
func marshalRollingRecorded(r RollingRecordedReceipt)([]byte,error){
    if err:=r.Validate();err!=nil{return nil,err}
    p,err:=json.Marshal(r)
    if err!=nil{return nil,err}
    if len(p)+1>rollingRecordedMaxBytes{return nil,errors.New("rolling recorded: receipt exceeds bound")}
    return append(p,'\n'),nil
}

func(l *RollingRecordedLedger)read(source,batch string)(RollingRecordedReceipt,[]byte,error){
    var zero RollingRecordedReceipt
    if l==nil{return zero,nil,errors.New("rolling recorded: ledger required")}
    path:=filepath.Join(l.root,rollingRecordedName(source,batch))
    r,raw,err:=readRollingRecordedFile(path,l.mode)
    if err!=nil{return zero,nil,err}
    if r.Original.SourceID!=source||r.Original.Entry.BatchID!=batch{return zero,nil,errors.New("rolling recorded: receipt identity mismatch")}
    return r,raw,nil
}

// Shared bounded reader for the immutable ledger and its hard-linked READY view.
func readRollingRecordedFile(path string,mode os.FileMode)(RollingRecordedReceipt,[]byte,error){
    var zero RollingRecordedReceipt
    st,err:=os.Lstat(path)
    if err!=nil{return zero,nil,err}
    if !st.Mode().IsRegular()||st.Mode().Perm()!=mode||st.Size()<1||st.Size()>rollingRecordedMaxBytes{
        return zero,nil,errors.New("rolling recorded: unsafe receipt file")
    }
    f,err:=os.Open(path)
    if err!=nil{return zero,nil,err}
    defer f.Close()
    opened,err:=f.Stat()
    if err!=nil||!os.SameFile(st,opened){return zero,nil,errors.New("rolling recorded: receipt identity changed")}
    raw,err:=io.ReadAll(io.LimitReader(f,rollingRecordedMaxBytes+1))
    if err!=nil{return zero,nil,err}
    if int64(len(raw))!=st.Size(){return zero,nil,errors.New("rolling recorded: receipt size changed")}
    var r RollingRecordedReceipt
    if err=json.Unmarshal(raw,&r);err!=nil{return zero,nil,err}
    canonical,err:=marshalRollingRecorded(r)
    if err!=nil{return zero,nil,err}
    // Reject unknown, duplicate or noncanonical fields, as well as corrupt
    // metadata. The ledger is receiver-owned; no untrusted writer allowed.
    if !bytes.Equal(raw,canonical){
        return zero,nil,errors.New("rolling recorded: receipt identity or canonical bytes mismatch")
    }
    return r,raw,nil
}

// LookupExact is a read-only retry check after authentication of a NEW
// envelope. It does not open or recreate retired original data. Absence is
// distinct from conflict. The caller must authenticate the supplied entry
// and establish READY or durable B Accepted state before sending an ACK.
func(l *RollingRecordedLedger)LookupExact(source string,entry transportgeneration.BatchInventoryEntry)(RollingRecordedReceipt,bool,error){
    r,_,err:=l.read(source,entry.BatchID)
    if errors.Is(err,os.ErrNotExist){return RollingRecordedReceipt{},false,nil}
    if err!=nil{return RollingRecordedReceipt{},false,err}
    if r.Original.Entry!=entry{return RollingRecordedReceipt{},false,errors.New("rolling recorded: stable batch identity conflict")}
    return r,true,nil
}

// The only publishing entry point is package-private. Production callers
// obtain the exact semantic result from the combined authenticated receive.
func(l *RollingRecordedLedger)publish(result RollingSemanticResult)(RollingRecordedReceipt,error){
    var zero RollingRecordedReceipt
    if l==nil{return zero,errors.New("rolling recorded: ledger required")}
    r:=RollingRecordedReceipt{Version:RollingRecordedVersion,Original:result.Original,Records:result.Records,DataBytes:result.DataBytes}
    raw,err:=marshalRollingRecorded(r)
    if err!=nil{return zero,err}
    source,batch:=r.Original.SourceID,r.Original.Entry.BatchID
    target:=filepath.Join(l.root,rollingRecordedName(source,batch))
    existing:=func()(RollingRecordedReceipt,error){
        prior,p,err:=l.read(source,batch)
        if err!=nil{return zero,err}
        if !bytes.Equal(raw,p){return zero,errors.New("rolling recorded: immutable receipt conflict")}
        if err=syncReceiverVerifiedDirectory(l.root);err!=nil{return zero,err}
        return prior,nil
    }
    if _,err=os.Lstat(target);err==nil{return existing()}else if !errors.Is(err,os.ErrNotExist){return zero,err}
    f,err:=os.CreateTemp(l.root,".recorded-pending-")
    if err!=nil{return zero,err}
    defer os.Remove(f.Name())
    n,writeErr:=f.Write(raw)
    if writeErr==nil&&n!=len(raw){writeErr=io.ErrShortWrite}
    if writeErr==nil{writeErr=f.Chmod(l.mode)}
    if writeErr==nil{writeErr=f.Sync()}
    if err=errors.Join(writeErr,f.Close());err!=nil{return zero,err}
    // Hard-link publication never overwrites an existing receipt.
    if err=os.Link(f.Name(),target);err!=nil{
        if errors.Is(err,os.ErrExist){return existing()}
        return zero,err
    }
    if err=syncReceiverVerifiedDirectory(l.root);err!=nil{return zero,err}
    return r,nil
}

// ReceiveRollingRecordedDurably performs the single streaming receive and
// collector semantic gate, then publishes an immutable retry receipt. A
// semantic failure preserves original custody but cannot create a receipt.
// Use the ledger in a distinct receiver-owned root, never inside the original
// batch directory. No READY, ACK or reclaim operation occurs here.
func ReceiveRollingRecordedDurably(store *transportgeneration.RollingOriginalStore,ledger *RollingRecordedLedger,r io.Reader,config Config,maxWireData uint64,decoderConcurrency int)(transportgeneration.RollingOriginalReceipt,RollingRecordedReceipt,error){
    if ledger==nil{return transportgeneration.RollingOriginalReceipt{},RollingRecordedReceipt{},errors.New("rolling recorded: ledger required")}
    original,semantic,err:=ReceiveRollingOriginalSemantics(store,r,config,maxWireData,decoderConcurrency)
    if err!=nil{return original,RollingRecordedReceipt{},err}
    receipt,err:=ledger.publish(semantic)
    if err!=nil{return original,RollingRecordedReceipt{},fmt.Errorf("rolling original durable, semantic receipt publication uncertain: %w",err)}
    return original,receipt,nil
}
