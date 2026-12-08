// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "bytes"
    "errors"
    "fmt"
    "io"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// RollingSemanticResult is the exact collector pair validation result
// associated with durable authenticated original custody. It is NOT a
// persisted semantic receipt or permission to ACK/retire the sender.
type RollingSemanticResult struct{
    Original transportgeneration.RollingOriginalReceipt
    Records uint64
    DataBytes uint64
}

// Reuse the existing collector validator, not a weaker second schema.
// The transport sends manifest first; retain only that bounded metadata
// until its paired data inspection completes.
type rollingSemanticGate struct{
    config Config
    manifest []byte
    entry transportgeneration.BatchInventoryEntry
    seenManifest,seenData bool
    state *validator
    failed error
}
func(g *rollingSemanticGate)consume(entry transportgeneration.BatchInventoryEntry,isManifest bool,r io.Reader)error{
    if g.failed==nil{g.failed=g.inspect(entry,isManifest,r)}
    // Preserve cryptographically valid original custody on semantic failure,
    // as the existing generation receiver does. No semantic result follows.
    // The transport still verifies all exact bytes and propagates IO errors.
    if g.failed!=nil{_,err:=io.Copy(io.Discard,r);return err}
    return nil
}
func(g *rollingSemanticGate)inspect(entry transportgeneration.BatchInventoryEntry,isManifest bool,r io.Reader)error{
    if isManifest{
        if g.seenManifest||g.seenData{return errors.New("rolling semantic: duplicate manifest")}
        g.seenManifest=true
        g.entry=entry
        if entry.ManifestBytes>g.config.MaxManifestBytes{return errors.New("rolling semantic: manifest exceeds configured limit")}
        p,err:=readManifestBytes(r,g.config.MaxManifestBytes)
        if err!=nil{return err}
        g.manifest=p
        return nil
    }
    if !g.seenManifest||g.seenData||entry!=g.entry{return errors.New("rolling semantic: data/manifest identity mismatch")}
    g.seenData=true
    g.state=&validator{config:g.config}
    prefix:="batch-"+entry.BatchID
    if err:=g.state.consumeArtifact(prefix+".jsonl",r);err!=nil{return err}
    err:=g.state.consumeArtifact(prefix+".manifest.json",bytes.NewReader(g.manifest))
    g.manifest=nil
    return err
}
func(g *rollingSemanticGate)result(original transportgeneration.RollingOriginalReceipt)(RollingSemanticResult,error){
    if g.failed!=nil{return RollingSemanticResult{},g.failed}
    if !g.seenManifest||!g.seenData||g.entry!=original.Entry||g.state==nil||g.state.pending!=nil||g.state.batchCount!=1||g.state.dataBytes!=original.Entry.DataBytes||g.state.recordCount==0{
        return RollingSemanticResult{},errors.New("rolling semantic: incomplete exact original batch")
    }
    return RollingSemanticResult{Original:original,Records:g.state.recordCount,DataBytes:g.state.dataBytes},nil
}

// ReceiveRollingOriginalSemantics performs one decompression and one
// streaming collector inspection. No permanent extra data copy. Semantic
// failure returns the durable original separately for recovery/diagnostics,
// but never a successful semantic result. No READY or ACK is emitted.
func ReceiveRollingOriginalSemantics(store *transportgeneration.RollingOriginalStore,r io.Reader,config Config,maxWireData uint64,decoderConcurrency int)(transportgeneration.RollingOriginalReceipt,RollingSemanticResult,error){
    if err:=validateConfig(config);err!=nil{return transportgeneration.RollingOriginalReceipt{},RollingSemanticResult{},err}
    gate:=&rollingSemanticGate{config:config}
    original,err:=store.ReceiveArtifacts(r,maxWireData,decoderConcurrency,gate.consume)
    if err!=nil{return original,RollingSemanticResult{},err}
    result,err:=gate.result(original)
    if err!=nil{return original,RollingSemanticResult{},fmt.Errorf("rolling original retained without semantic acceptance: %w",err)}
    return original,result,nil
}
