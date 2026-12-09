// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
    "context"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "io"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportencoding"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// Build metadata only from an exact, immutable admitted claim and its sealed
// object. No extraction to disk, retirement, signature, or network operation.
// The caller must already own the claim and validate the exact pool transfer.
// One decoded pass verifies canonical hash, byte counts and every member.
// Preserve claim order, not lexical canonical artifact order.
func rollingInventoryFromClaim(ctx context.Context,c IndependentClaim,p transportgeneration.PublishedGeneration,maxData,maxManifest,maxEnvelope uint64)(transportgeneration.BatchInventory,error){
    var zero transportgeneration.BatchInventory
    if ctx==nil||maxData==0||maxManifest==0||maxEnvelope==0||maxManifest>1<<20{return zero,errors.New("FI rolling claim requires bounded context and limits")}
    if err:=ctx.Err();err!=nil{return zero,err}
    if err:=c.validate();err!=nil{return zero,err}
    d:=p.Signed.Descriptor
    if err:=p.Signed.Validate();err!=nil{return zero,err}
    if d.SourceID!=c.SourceID||d.GenerationID!=c.GenerationID||d.ArtifactCount!=uint64(2*len(c.Members))||d.SourceBytes>maxEnvelope{return zero,errors.New("FI rolling claim descriptor identity or envelope bound differs")}
    type expectedArtifact struct{index int;manifest bool}
    expected:=make(map[string]expectedArtifact,2*len(c.Members))
    entries:=make([]transportgeneration.BatchInventoryEntry,len(c.Members))
    for i,m:=range c.Members{
        if uint64(m.DataBytes)>maxData{return zero,errors.New("FI rolling claim batch exceeds configured data bound")}
        entries[i]=transportgeneration.BatchInventoryEntry{BatchID:m.BatchID,DataBytes:uint64(m.DataBytes),DataSHA256:m.DataSHA256,ManifestSHA256:m.ManifestSHA256}
        expected["batch-"+m.BatchID+".jsonl"]=expectedArtifact{i,false}
        expected["batch-"+m.BatchID+".manifest.json"]=expectedArtifact{i,true}
    }
    f,err:=openIndependentSnapshotFile(p.PayloadPath)
    if err!=nil{return zero,err}
    defer f.Close()
    decoder,err:=transportencoding.NewZstdDecoder(f)
    if err!=nil{return zero,err}
    defer decoder.Close()
    canonicalHash:=sha256.New()
    limited:=&io.LimitedReader{R:decoder,N:int64(d.CanonicalBytes)+1}
    stream:=io.TeeReader(limited,canonicalHash)
    count,err:=transportgeneration.ReadCanonicalArtifacts(stream,d,func(name string,r io.Reader)error{
        if err:=ctx.Err();err!=nil{return err}
        want,ok:=expected[name]
        if !ok{return fmt.Errorf("FI rolling unexpected artifact %q",name)}
        entry:=&entries[want.index]
        bound,digest:=entry.DataBytes,entry.DataSHA256
        if want.manifest{bound,digest=maxManifest,entry.ManifestSHA256}
        h:=sha256.New()
        n,err:=io.Copy(h,io.LimitReader(r,int64(bound)+1))
        if err!=nil{return err}
        if n<=0||uint64(n)>bound||!want.manifest&&uint64(n)!=bound||hex.EncodeToString(h.Sum(nil))!=digest{return fmt.Errorf("FI rolling artifact %q differs from admitted claim",name)}
        // The canonical parser also requires that the handler consumed EOF.
        // A bounded copy at exact length reads through the terminal framing.
        if want.manifest{entry.ManifestBytes=uint64(n)}
        delete(expected,name)
        return ctx.Err()
    })
    if err!=nil{return zero,err}
    var tail [1]byte
    n,end:=stream.Read(tail[:])
    if n!=0||end!=io.EOF||limited.N!=1||count!=d.SourceBytes||len(expected)!=0||hex.EncodeToString(canonicalHash.Sum(nil))!=d.CanonicalSHA256{return zero,errors.New("FI rolling claim canonical stream differs from signed descriptor")}
    v:=transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:c.SourceID,EnvelopeID:c.GenerationID,Batches:entries}
    if _,err:=v.SignatureInput();err!=nil{return zero,err}
    return v,nil
}
