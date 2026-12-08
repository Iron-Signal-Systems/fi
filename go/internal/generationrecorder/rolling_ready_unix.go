// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const rollingReadyDirectory="ready-v1"
const rollingReadyMaxInventory=65536

// A READY entry is a hard link to the immutable semantic ledger receipt.
// Neither original batch bytes nor receipt bytes are copied. A reads only
// the bounded active READY inventory, not all historical ledger receipts.
// Receiver owns this directory; SoR is a read-only consumer. Only a future
// durable B Accepted integration may remove an entry.
type RollingReadyQueue struct {
    ledger *RollingRecordedLedger
    dir string
}
type RollingReadyEntry struct{
    Receipt RollingRecordedReceipt
    ReceiptSHA256 string
}

// Create the queue before intake; the root and queue must be on the same
// trusted filesystem. An existing symlink or wrong permission fails closed.
func NewRollingReadyQueue(ledger *RollingRecordedLedger)(*RollingReadyQueue,error){
    if ledger==nil{return nil,errors.New("rolling READY: semantic ledger required")}
    dir:=filepath.Join(ledger.root,rollingReadyDirectory)
    mode:=os.FileMode(0700)
    if ledger.mode==0440{mode=os.ModeSetgid|0750}
    err:=os.Mkdir(dir,mode.Perm())
    if err==nil{
        if err=os.Chmod(dir,mode);err!=nil{return nil,err}
    }else if !errors.Is(err,os.ErrExist){return nil,err}
    q,err:=OpenRollingReadyQueue(ledger)
    if err!=nil{return nil,err}
    if err=syncReceiverVerifiedDirectory(dir);err!=nil{return nil,err}
    if err=syncReceiverVerifiedDirectory(ledger.root);err!=nil{return nil,err}
    return q,nil
}

// Open existing queue without creating or mutating it (including read-only
// SoR mounts). Root/queue ancestors must be stable and trusted.
func OpenRollingReadyQueue(ledger *RollingRecordedLedger)(*RollingReadyQueue,error){
    if ledger==nil{return nil,errors.New("rolling READY: semantic ledger required")}
    dir:=filepath.Join(ledger.root,rollingReadyDirectory)
    st,err:=os.Lstat(dir)
    if err!=nil{return nil,err}
    if !st.IsDir()||st.Mode()&os.ModeSymlink!=0{return nil,errors.New("rolling READY: unsafe directory")}
    if ledger.mode==0440{
        if st.Mode().Perm()!=0750||st.Mode()&os.ModeSetgid==0{return nil,errors.New("rolling READY: shared directory permissions invalid")}
    }else if st.Mode().Perm()!=0700{return nil,errors.New("rolling READY: private directory permissions invalid")}
    return &RollingReadyQueue{ledger:ledger,dir:dir},nil
}

func validRollingReadyName(name string)bool{
    const prefix="recorded-"
    const suffix=".json"
    if len(name)!=len(prefix)+64+len(suffix)||!strings.HasPrefix(name,prefix)||!strings.HasSuffix(name,suffix){return false}
    value:=name[len(prefix):len(prefix)+64]
    p,err:=hex.DecodeString(value)
    return err==nil&&len(p)==32&&hex.EncodeToString(p)==value
}

// Names returns only active receipt names, bounded before allocating an
// unbounded inventory. No historical receipts or original data are read.
// Directory order is not source chronology; scheduler must choose order.
func(q *RollingReadyQueue)Names(max int)([]string,error){
    if q==nil||max<1||max>rollingReadyMaxInventory{return nil,errors.New("rolling READY: invalid inventory bound")}
    d,err:=os.Open(q.dir)
    if err!=nil{return nil,err}
    defer d.Close()
    entries,err:=d.ReadDir(max+1)
    if err!=nil&&!errors.Is(err,io.EOF){return nil,err}
    if len(entries)>max{return nil,errors.New("rolling READY: active inventory exceeds bound")}
    names:=make([]string,0,len(entries))
    for _,entry:=range entries{
        if !validRollingReadyName(entry.Name())||!entry.Type().IsRegular(){return nil,errors.New("rolling READY: unexpected active object")}
        names=append(names,entry.Name())
    }
    return names,nil
}

// Read binds the active entry to the exact durable ledger object by inode,
// receipt name, canonical receipt and digest. It does not open batch data
// or prove B acceptance. Missing/retired markers are not work authority.
func(q *RollingReadyQueue)Read(name string)(RollingReadyEntry,error){
    var zero RollingReadyEntry
    if q==nil||!validRollingReadyName(name){return zero,errors.New("rolling READY: invalid entry name")}
    path:=filepath.Join(q.dir,name)
    before,err:=os.Lstat(path)
    if err!=nil{return zero,err}
    r,raw,err:=readRollingRecordedFile(path,q.ledger.mode)
    if err!=nil{return zero,err}
    if rollingRecordedName(r.Original.SourceID,r.Original.Entry.BatchID)!=name{return zero,errors.New("rolling READY: receipt name mismatch")}
    current,err:=os.Lstat(path)
    if err!=nil{return zero,err}
    original,err:=os.Lstat(filepath.Join(q.ledger.root,name))
    if err!=nil{return zero,err}
    if !current.Mode().IsRegular()||!original.Mode().IsRegular()||!os.SameFile(before,current)||!os.SameFile(current,original){
        return zero,errors.New("rolling READY: entry not exact ledger hard link")
    }
    h:=sha256.Sum256(raw)
    return RollingReadyEntry{Receipt:r,ReceiptSHA256:hex.EncodeToString(h[:])},nil
}

// publish is intentionally private: only fresh durable receive or a future
// reconciler under exact per-batch ownership can publish. No caller may
// resurrect a retired batch from historical receipt metadata alone.
func(q *RollingReadyQueue)publish(receipt RollingRecordedReceipt)(RollingReadyEntry,error){
    var zero RollingReadyEntry
    if q==nil{return zero,errors.New("rolling READY: queue required")}
    name:=rollingRecordedName(receipt.Original.SourceID,receipt.Original.Entry.BatchID)
    prior,_,err:=q.ledger.read(receipt.Original.SourceID,receipt.Original.Entry.BatchID)
    if err!=nil{return zero,err}
    if prior!=receipt{return zero,errors.New("rolling READY: exact ledger receipt required")}
    dest:=filepath.Join(q.dir,name)
    if err=os.Link(filepath.Join(q.ledger.root,name),dest);err!=nil&&!errors.Is(err,os.ErrExist){return zero,err}
    entry,err:=q.Read(name)
    if err!=nil{return zero,err}
    if entry.Receipt!=receipt{return zero,errors.New("rolling READY: immutable entry conflict")}
    if err=syncReceiverVerifiedDirectory(q.dir);err!=nil{return zero,err}
    return entry,nil
}

// ReceiveRollingReadyDurably is the fresh-batch receive path. Caller must
// already hold exclusive stable source/batch ownership against retry,
// acceptance and reclamation, and must not invoke it for an Accepted batch.
// The future listener must reconcile recorded-only crash states before
// deciding whether to receive payload. No ACK is emitted by this method.
func ReceiveRollingReadyDurably(store *transportgeneration.RollingOriginalStore,q *RollingReadyQueue,r io.Reader,config Config,maxWireData uint64,decoderConcurrency int)(RollingReadyEntry,error){
    if q==nil{return RollingReadyEntry{},errors.New("rolling READY: queue required")}
    _,receipt,err:=ReceiveRollingRecordedDurably(store,q.ledger,r,config,maxWireData,decoderConcurrency)
    if err!=nil{return RollingReadyEntry{},err}
    entry,err:=q.publish(receipt)
    if err!=nil{return RollingReadyEntry{},fmt.Errorf("rolling recorded durable, READY publication uncertain: %w",err)}
    return entry,nil
}
