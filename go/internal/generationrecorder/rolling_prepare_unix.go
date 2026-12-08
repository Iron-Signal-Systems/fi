// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "bytes"
    "errors"
    "io"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// RollingPreparedInput identifies one independently admitted batch, without
// a generation or transport-envelope completion barrier. The data stream
// is valid only for the duration of the callback. A and B may derive their
// separate preparation/evidence from that one stream in the future.
type RollingPreparedInput struct{
    Ready RollingReadyEntry
    Manifest spool.Manifest
    SignedInventory transportgeneration.SignedBatchInventory
}

// ConsumeOriginal admits exactly one active READY entry and binds its
// manifest to the recorded semantic facts. Original bytes are read only
// once while preparation consumes them; no pre-scan or second decode.
// This does not establish B verification, commit or authorize retirement.
// Caller must ensure any partial work remains unaccepted on error.
func(q *RollingReadyQueue)ConsumeOriginal(name,custodyRoot string,config Config,consume func(RollingPreparedInput,io.Reader)error)error{
    if consume==nil{return errors.New("rolling handoff: preparation consumer required")}
    if err:=validateConfig(config);err!=nil{return err}
    ready,err:=q.Read(name)
    if err!=nil{return err}
    return transportgeneration.ConsumeRollingOriginal(custodyRoot,ready.Receipt.Original,config.MaxManifestBytes,func(e transportgeneration.RollingOriginalEvidence,r io.Reader)error{
        m,err:=spool.DecodeManifest(bytes.NewReader(e.Manifest))
        if err!=nil{return err}
        entry:=e.Receipt.Entry
        if m.BatchID!=entry.BatchID||m.DataFile!="batch-"+entry.BatchID+".jsonl"||m.DataBytes<=0||uint64(m.DataBytes)!=entry.DataBytes||m.DataSHA256!=entry.DataSHA256||m.RecordCount<=0||uint64(m.RecordCount)!=ready.Receipt.Records{return errors.New("rolling handoff: manifest differs from recorded original facts")}
        return consume(RollingPreparedInput{Ready:ready,Manifest:m,SignedInventory:e.Inventory},r)
    })
}
