// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportgeneration

import (
    "bufio"
    "encoding/binary"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "io"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportencoding"
)

const (
    rollingBatchFrameMagic = "FIBAT001"
    rollingBatchChunkMax = 64 << 10
)

// A rolling frame uses the previously authenticated inventory for identity,
// exact manifest length and original data length/hash. Only data is zstd
// encoded. Chunk framing permits compression directly to the connection
// without first creating a compressed artifact or knowing its encoded size.
// A zero chunk is written only after successful compression and source
// verification. Each frame is independently bounded and consumable.
func WriteRollingBatchFrame(w io.Writer,b BatchInventoryEntry,manifest,data io.Reader,maxWireData uint64)error{
    if w==nil||manifest==nil||data==nil||maxWireData<4{return errors.New("rolling batch frame: invalid writer or bound")}
    // Reuse the exact signed inventory structural rules.
    if _,err:=(BatchInventory{Version:BatchInventoryVersion,SourceID:"frame",EnvelopeID:"frame",Batches:[]BatchInventoryEntry{b}}).SignatureInput();err!=nil{return err}
    header:=append([]byte(rollingBatchFrameMagic),byte(len(b.BatchID)))
    header=append(header,b.BatchID...)
    if err:=rollingWrite(w,header);err!=nil{return err}
    if err:=copyInventoryArtifact(manifest,w,b.ManifestBytes,b.ManifestSHA256);err!=nil{return fmt.Errorf("rolling manifest: %w",err)}
    chunks:=&rollingChunkWriter{w:w,remaining:maxWireData}
    encoder,err:=transportencoding.NewZstdEncoder(chunks)
    if err!=nil{return err}
    // If the original changed, do not complete the wire frame. The caller
    // must close the failed connection; it cannot send another frame.
    copyErr:=copyInventoryArtifact(data,encoder,b.DataBytes,b.DataSHA256)
    closeErr:=encoder.Close()
    if err=errors.Join(copyErr,closeErr);err!=nil{return err}
    return chunks.finish()
}

// ReadRollingBatchFrame consumes one frame into private provisional output.
// No later frame, envelope EOF or second decompression is required to verify
// the exact original bytes. It does NOT grant custody or ACK authority.
// Caller must discard provisional output and close the stream on any error.
func(v *VerifiedBatchInventory)ReadRollingBatchFrame(r io.Reader,manifestOut,dataOut io.Writer,maxWireData uint64,decoderConcurrency int)(BatchInventoryEntry,error){
    return v.ReadRollingBatchFrameArtifacts(r,manifestOut,dataOut,maxWireData,decoderConcurrency,nil)
}

// RollingArtifactConsumer consumes the same provisional stream as the
// original writer, never a second disk read. Manifest arrives before data.
// A callback must read through EOF; no side effect may authorize custody.
type RollingArtifactConsumer func(entry BatchInventoryEntry,manifest bool,r io.Reader)error

func(v *VerifiedBatchInventory)ReadRollingBatchFrameArtifacts(r io.Reader,manifestOut,dataOut io.Writer,maxWireData uint64,decoderConcurrency int,consume RollingArtifactConsumer)(BatchInventoryEntry,error){
    if v==nil||r==nil||manifestOut==nil||dataOut==nil||maxWireData<4{return BatchInventoryEntry{},errors.New("rolling batch frame: invalid reader or bound")}
    var header [9]byte
    if _,err:=io.ReadFull(r,header[:]);err!=nil{return BatchInventoryEntry{},err}
    if string(header[:8])!=rollingBatchFrameMagic||header[8]==0{return BatchInventoryEntry{},errors.New("rolling batch frame: invalid header")}
    id:=make([]byte,int(header[8]))
    if _,err:=io.ReadFull(r,id);err!=nil{return BatchInventoryEntry{},err}
    b,ok:=v.entries[string(id)]
    if !ok{return BatchInventoryEntry{},errors.New("rolling batch frame: identity absent from authenticated inventory")}
    if err:=rollingConsumeArtifact(io.LimitReader(r,int64(b.ManifestBytes)),manifestOut,b.ManifestBytes,b.ManifestSHA256,b,true,consume);err!=nil{return BatchInventoryEntry{},fmt.Errorf("rolling manifest: %w",err)}
    chunks:=&rollingChunkReader{r:r,remaining:maxWireData}
    decoder,err:=transportencoding.NewZstdDecoderWithConcurrency(chunks,decoderConcurrency)
    if err!=nil{return BatchInventoryEntry{},err}
    err=rollingConsumeArtifact(decoder,dataOut,b.DataBytes,b.DataSHA256,b,false,consume)
    decoder.Close()
    if err!=nil{return BatchInventoryEntry{},fmt.Errorf("rolling data: %w",err)}
    if !chunks.ended{return BatchInventoryEntry{},errors.New("rolling batch frame: missing terminal chunk")}
    return b,nil
}

func rollingWrite(w io.Writer,p []byte)error{
    n,err:=w.Write(p)
    if err==nil&&n!=len(p){return io.ErrShortWrite}
    return err
}

type rollingChunkWriter struct{
    w io.Writer
    remaining uint64 // includes framing headers and terminal marker
}
func(w *rollingChunkWriter)Write(p []byte)(int,error){
    written:=0
    for len(p)>0{
        n:=len(p)
        if n>rollingBatchChunkMax{n=rollingBatchChunkMax}
        // Leave space for the final zero marker.
        if uint64(n)+8>w.remaining{return written,errors.New("rolling batch encoded wire limit exceeded")}
        var header [4]byte
        binary.BigEndian.PutUint32(header[:],uint32(n))
        if err:=rollingWrite(w.w,header[:]);err!=nil{return written,err}
        if err:=rollingWrite(w.w,p[:n]);err!=nil{return written,err}
        w.remaining-=uint64(n)+4
        written+=n
        p=p[n:]
    }
    return written,nil
}
func(w *rollingChunkWriter)finish()error{
    if w.remaining<4{return errors.New("rolling batch terminal exceeds wire limit")}
    var header [4]byte
    return rollingWrite(w.w,header[:])
}

type rollingChunkReader struct{
    r io.Reader
    remaining uint64
    chunk uint32
    ended bool
}
func(r *rollingChunkReader)Read(p []byte)(int,error){
    if len(p)==0{return 0,nil}
    if r.ended{return 0,io.EOF}
    if r.chunk==0{
        if r.remaining<4{return 0,errors.New("rolling batch chunk header exceeds wire limit")}
        var header [4]byte
        if _,err:=io.ReadFull(r.r,header[:]);err!=nil{return 0,fmt.Errorf("rolling batch chunk header: %w",io.ErrUnexpectedEOF)}
        r.remaining-=4
        r.chunk=binary.BigEndian.Uint32(header[:])
        if r.chunk==0{r.ended=true;return 0,io.EOF}
        if r.chunk>rollingBatchChunkMax||uint64(r.chunk)+4>r.remaining{return 0,errors.New("rolling batch chunk outside wire bounds")}
    }
    if uint64(len(p))>uint64(r.chunk){p=p[:int(r.chunk)]}
    n,err:=io.ReadFull(r.r,p)
    r.chunk-=uint32(n)
    r.remaining-=uint64(n)
    if err!=nil{return n,io.ErrUnexpectedEOF}
    return n,nil
}

// Limit the consumer to the authenticated artifact length. Hash and write
// the same bytes as they are read by the semantic consumer. Explicit EOF
// after the signed count rejects decompression beyond the signed bound.
func rollingConsumeArtifact(r io.Reader,w io.Writer,size uint64,expected string,b BatchInventoryEntry,manifest bool,consume RollingArtifactConsumer)error{
    if consume==nil{return copyInventoryArtifact(r,w,size,expected)}
    h:=sha256.New()
    limited:=&io.LimitedReader{R:r,N:int64(size)}
    stream:=io.TeeReader(limited,io.MultiWriter(w,h))
    if err:=consume(b,manifest,stream);err!=nil{return err}
    if limited.N!=0{return errors.New("rolling batch consumer did not read exact artifact bytes")}
    var extra [1]byte
    if n,err:=io.ReadFull(r,extra[:]);n!=0||!errors.Is(err,io.EOF){return errors.New("rolling batch artifact trailing data or failed EOF")}
    if hex.EncodeToString(h.Sum(nil))!=expected{return errors.New("rolling batch artifact hash mismatch")}
    return nil
}

// CheckRollingFrameIdentity peeks the bounded header before any custody
// publication. The same buffered reader MUST be passed to the frame reader.
// A valid but out-of-order inventory member is not the negotiated batch.
func CheckRollingFrameIdentity(r *bufio.Reader,b BatchInventoryEntry)error{
    if r==nil||len(b.BatchID)<1||len(b.BatchID)>255{return errors.New("rolling batch frame: expected identity required")}
    header,err:=r.Peek(9)
    if err!=nil{return err}
    if string(header[:8])!=rollingBatchFrameMagic||int(header[8])!=len(b.BatchID){return errors.New("rolling batch frame: unexpected negotiated identity")}
    header,err=r.Peek(9+len(b.BatchID))
    if err!=nil{return err}
    if string(header[9:])!=b.BatchID{return errors.New("rolling batch frame: unexpected negotiated identity")}
    return nil
}
