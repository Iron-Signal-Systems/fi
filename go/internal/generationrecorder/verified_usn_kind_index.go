// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package generationrecorder

import "bytes"

const (
    ReceiverUSNKindIndexName="usn-kind-index.json"
    ReceiverUSNKindIndexVersion="fi-receiver-usn-kind-index/1"
    ReceiverUSNKindIndexMaxBatches=65535
    ReceiverUSNKindRaw uint8=1<<0
    ReceiverUSNKindSelective uint8=1<<1
    ReceiverUSNKindUnknown uint8=1<<2
    receiverUSNKindKnown uint8=1<<3
)
type ReceiverUSNBatchKinds struct{
    Records uint64 `json:"records"`
    Bytes uint64 `json:"bytes"`
    Flags uint8 `json:"flags"`
}
func(e ReceiverUSNBatchKinds)Valid()bool{
    return e.Records>0&&e.Bytes>0&&e.Flags!=0&&
        e.Flags & ^uint8(ReceiverUSNKindRaw|ReceiverUSNKindSelective|ReceiverUSNKindUnknown|receiverUSNKindKnown)==0
}
type ReceiverUSNKindIndex struct{
    Version string `json:"version"`
    ReceiptSHA256 string `json:"receipt_sha256"`
    TransferSHA256 string `json:"transfer_sha256"`
    Batches []ReceiverUSNBatchKinds `json:"batches"`
}

// Observe only a fixed-size canonical header prefix as the receiver's
// existing authenticated data stream is written. Never allocate a complete
// record or inspect payload content. Unknown headers force the original
// admission scan, including future kinds not yet in this allowlist.
type receiverUSNKindScanner struct{
    entry ReceiverUSNBatchKinds
    prefix [128]byte
    n int
    lineBytes uint64
}
var receiverUSNHeaderPrefix=[]byte("{\"version\":\"fi-spool-record/0.1\",\"record_kind\":\"")
var receiverUSNHeaderSuffix=[]byte("\",\"scope_id\":")
func receiverUSNKindFlag(header []byte)uint8{
    if !bytes.HasPrefix(header,receiverUSNHeaderPrefix){return ReceiverUSNKindUnknown}
    tail:=header[len(receiverUSNHeaderPrefix):]
    end:=bytes.IndexByte(tail,'"')
    if end<=0||end>64||!bytes.HasPrefix(tail[end:],receiverUSNHeaderSuffix){return ReceiverUSNKindUnknown}
    switch string(tail[:end]){
    case "USNVolumeHeader","USNVolumeChange":return ReceiverUSNKindRaw
    case "USNSelectiveObservation":return ReceiverUSNKindSelective
    case "WindowsSecurityEvent","WindowsSecurityContinuityGap","FileObservation",
        "WindowsSecurityCoverage","USNReadBoundary","USNObjectObservation",
        "USNScopedCapture","USNCustodyExclusion","USNContinuityGap",
        "NTFSCollectionError","ServerBaselineObservation","ServerBaselineCollectionError",
        "ServerBaselineReceipt","SupportingSourceCollectionError","CollectorIdentity",
        "DirectoryPrincipalSnapshot","LocalPrincipalSnapshot","SMBShareSnapshot":
        return receiverUSNKindKnown
    default:return ReceiverUSNKindUnknown
    }
}
func(s *receiverUSNKindScanner)Write(p []byte)(int,error){
    total:=len(p)
    s.entry.Bytes+=uint64(total)
    for len(p)>0{
        end:=bytes.IndexByte(p,'\n')
        part:=p
        if end>=0{part=p[:end+1]}
        s.lineBytes+=uint64(len(part))
        s.n+=copy(s.prefix[s.n:],part)
        if end<0{break}
        s.entry.Records++
        s.entry.Flags|=receiverUSNKindFlag(s.prefix[:s.n])
        if s.lineBytes>64<<20{s.entry.Flags|=ReceiverUSNKindUnknown}
        s.n=0;s.lineBytes=0
        p=p[end+1:]
    }
    return total,nil
}
func(s *receiverUSNKindScanner)finish()ReceiverUSNBatchKinds{
    if s.lineBytes!=0||s.entry.Records==0{s.entry.Flags|=ReceiverUSNKindUnknown}
    return s.entry
}
