// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package generationrecorder

import (
	"fmt"
	"io"
    "time"

	"github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// RecordCustodyDurably reopens one exact durable FIGT custody object, revalidates
// its transport identity and current signing trust while streaming canonical
// artifacts through the collector semantic gate, then publishes the immutable
// recorder receipt.
//
// This function deliberately does not write a generation protocol
// acknowledgement and does not retire sender-side state.
func RecordCustodyDurably(
	custody transportgeneration.CustodyResult,
	custodyConfig transportgeneration.CustodyConfig,
	recorderConfig DurableConfig,
) (
	DurableResult,
	error,
) {
	if err := validateDurableConfig(recorderConfig); err != nil {
		return DurableResult{}, err
	}

	state, err := newValidator(
		custody.Transfer.Descriptor,
		recorderConfig.Semantic,
	)
	if err != nil {
		return DurableResult{}, err
	}
	cache, err := newReceiverVerifiedBatchWriter(recorderConfig.VerifiedBatchRoot)
	if err != nil {
		return DurableResult{}, err
	}
	if cache != nil { defer cache.Discard() }
	consumer := state.consumeArtifact
	if cache != nil {
		consumer = func(name string, reader io.Reader) error {
			return cache.Consume(name, reader, state.consumeArtifact)
		}
	}
	transfer, err := transportgeneration.ReadDurableCustodyArtifacts(
		custody,
		custodyConfig,
		consumer,
	)
	if err != nil {
		return DurableResult{}, fmt.Errorf(
			"read FI generation durable custody for recorder: %w",
			err,
		)
	}

	semantic, err := state.result(
		transfer.Descriptor,
		transfer.Descriptor.SourceBytes,
	)
	if err != nil {
		return DurableResult{}, err
	}

	recorded, err := publishRecordedSemanticResult(
		transfer,
		semantic,
		recorderConfig,
	)
	if err != nil { return DurableResult{}, err }
	if cache != nil {
		if err := cache.Publish(recorded); err != nil {
			return DurableResult{}, fmt.Errorf("publish receiver-authenticated batch cache: %w", err)
		}
	}
	return recorded, nil

}

// ReceiveRecordTiming separates the combined authenticated ingress pass from
// recorder publication. Ingress includes network, decoding, semantic checks,
// provisional cache writes and durable original-custody synchronization.
type ReceiveRecordTiming struct {
    Ingress time.Duration
    Semantic time.Duration
    ArtifactRead time.Duration
    CacheWrite time.Duration
    CacheSync time.Duration
    Receipt time.Duration
    CachePublish time.Duration
}

// timedCanonicalRead measures ordered artifact input, including waiting for
// asynchronous decoder output and canonical hashing. It excludes the cache
// and semantic consumer's own work.
type timedCanonicalRead struct{
    reader io.Reader
    elapsed *time.Duration
}
func(r timedCanonicalRead)Read(p []byte)(int,error){
    started:=time.Now()
    n,err:=r.reader.Read(p)
    *r.elapsed+=time.Since(started)
    return n,err
}

// ReceiveAndRecordDurably avoids reopening and decoding the complete transfer
// on normal live intake. Offline recovery keeps RecordCustodyDurably and its
// independent reread. The live handler consumes only the exact authenticated
// stream tee'd into original custody; it cannot publish a receipt or cache
// marker until complete transport validation AND durable custody succeed.
func ReceiveAndRecordDurably(reader io.Reader, offer transportgeneration.Offer,
    custodyConfig transportgeneration.CustodyConfig, recorderConfig DurableConfig,
) (custody transportgeneration.CustodyResult, recorded DurableResult, timing ReceiveRecordTiming, err error) {
    started:=time.Now()
    semanticErr:=validateDurableConfig(recorderConfig)
    var state *validator
    var cache *receiverVerifiedBatchWriter
    if semanticErr==nil {state,semanticErr=newValidator(offer.Descriptor,recorderConfig.Semantic)}
    if semanticErr==nil {cache,semanticErr=newReceiverVerifiedBatchWriter(recorderConfig.VerifiedBatchRoot)}
    if cache!=nil {defer cache.Discard()}
    // Retain the previous failure boundary: a cryptographically valid
    // transport with invalid collector semantics remains durable original
    // custody, but never obtains a recorder receipt or ACK. After a semantic
    // error drain the artifact and all subsequent artifacts so the original
    // transport's exact framing and hashes are still fully verified.
    consume:=func(name string,artifact io.Reader)error{
        if semanticErr==nil {
            begin:=time.Now()
            measured:=timedCanonicalRead{reader:artifact,elapsed:&timing.ArtifactRead}
            if cache!=nil {semanticErr=cache.Consume(name,measured,state.consumeArtifact)} else {
                semanticErr=state.consumeArtifact(name,measured)
            }
            timing.Semantic+=time.Since(begin)
        }
        if semanticErr!=nil {_,drainErr:=io.Copy(io.Discard,artifact);return drainErr}
        return nil
    }
    custody,err=transportgeneration.ReceiveToDurableCustodyArtifacts(reader,offer,custodyConfig,consume)
    timing.Ingress=time.Since(started)
    if cache!=nil {timing.CacheWrite=cache.writeElapsed;timing.CacheSync=cache.syncElapsed}
    if err!=nil{return}
    if semanticErr!=nil {err=fmt.Errorf("record FI generation semantic gate: %w",semanticErr);return}
    semantic,err:=state.result(custody.Transfer.Descriptor,custody.Transfer.Descriptor.SourceBytes)
    if err!=nil{return custody,recorded,timing,err}
    started=time.Now()
    recorded,err=publishRecordedSemanticResult(custody.Transfer,semantic,recorderConfig)
    timing.Receipt=time.Since(started)
    if err!=nil{return}
    if cache!=nil {
        started=time.Now()
        err=cache.Publish(recorded)
        timing.CachePublish=time.Since(started)
        if err!=nil {err=fmt.Errorf("publish receiver-authenticated batch cache: %w",err);return}
    }
    return
}
