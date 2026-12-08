// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportgeneration

import (
    "bytes"
    "crypto/sha256"
    "encoding/binary"
    "encoding/hex"
    "encoding/json"
    "errors"
    "io"
)

const (
    RollingInventoryMagic="FIBI0001"
    RollingBatchReplyMagic="FIBR0001"
    RollingBatchReplyVersion="fi-rolling-batch-reply/1"
    RollingReplySend="send"
    RollingReplyRecorded="recorded"
    RollingReplyAlreadyRecorded="already_recorded"
)

// Immutable envelope/session identity. One signed inventory is transmitted
// at session start. A batch reply identifies its exact ordinal and entry,
// not merely a generation ID or a count. No TLS authority is created here.
type RollingBatchSession struct{
    source,envelope,proofSHA256 string
    ordered []BatchInventoryEntry
    proof []byte
}

func newRollingSession(source,envelope string,entries []BatchInventoryEntry,proof []byte)*RollingBatchSession{
    h:=sha256.Sum256(proof)
    return &RollingBatchSession{source:source,envelope:envelope,proofSHA256:hex.EncodeToString(h[:]),ordered:append([]BatchInventoryEntry(nil),entries...),proof:append([]byte(nil),proof...)}
}

// NewRollingSenderSession freezes the sender's own signed inventory. It is
// NOT receiver authentication. Receiver MUST call VerifyBatchInventory.
func NewRollingSenderSession(s SignedBatchInventory)(*RollingBatchSession,error){
    if _,err:=s.Inventory.SignatureInput();err!=nil{return nil,err}
    if len(s.Signature)==0||len(s.Signature)>maxGenerationSignatureBytes||len(s.CertificateDER)==0||len(s.CertificateDER)>maxGenerationCertificateDERBytes{return nil,errors.New("rolling inventory: invalid signature metadata")}
    raw,err:=json.Marshal(s)
    if err!=nil{return nil,err}
    if len(raw)>rollingInventoryProofMax{return nil,errors.New("rolling inventory: metadata exceeds bound")}
    return newRollingSession(s.Inventory.SourceID,s.Inventory.EnvelopeID,s.Inventory.Batches,raw),nil
}

// Session derives the receiver's session from the already authenticated
// inventory. It does not repeat certificate or signature verification.
func(v *VerifiedBatchInventory)Session()(*RollingBatchSession,error){
    if v==nil||len(v.proof)==0||len(v.ordered)==0{return nil,errors.New("rolling inventory: authenticated inventory required")}
    return newRollingSession(v.sourceID,v.envelopeID,v.ordered,v.proof),nil
}
func(s *RollingBatchSession)Count()int{
    if s==nil{return 0}
    return len(s.ordered)
}
func(s *RollingBatchSession)Entry(ordinal uint32)(BatchInventoryEntry,error){
    if s==nil||uint64(ordinal)>=uint64(len(s.ordered)){return BatchInventoryEntry{},errors.New("rolling session: batch ordinal outside inventory")}
    return s.ordered[ordinal],nil
}
func(s *RollingBatchSession)SourceID()string{
    if s==nil{return ""}
    return s.source
}

// WriteInventory sends the frozen signed inventory once. Existing legacy
// FIGT controls cannot be confused with these new versioned wire messages.
func(s *RollingBatchSession)WriteInventory(w io.Writer)error{
    if s==nil||w==nil||len(s.proof)==0||len(s.proof)>rollingInventoryProofMax{return errors.New("rolling inventory: invalid writer or proof")}
    var header [12]byte
    copy(header[:8],RollingInventoryMagic)
    binary.BigEndian.PutUint32(header[8:],uint32(len(s.proof)))
    if err:=writeAllProtocol(w,header[:]);err!=nil{return err}
    return writeAllProtocol(w,s.proof)
}

// ReadRollingInventory bounds metadata before allocation. Strict canonical
// JSON ensures the exact wire bytes and authenticated proof digest agree.
// The returned signed inventory is UNVERIFIED until VerifyBatchInventory.
func ReadRollingInventory(r io.Reader)(SignedBatchInventory,error){
    var zero SignedBatchInventory
    if r==nil{return zero,errors.New("rolling inventory: reader required")}
    var header [12]byte
    if _,err:=io.ReadFull(r,header[:]);err!=nil{return zero,err}
    n:=binary.BigEndian.Uint32(header[8:])
    if string(header[:8])!=RollingInventoryMagic||n==0||n>rollingInventoryProofMax{return zero,errors.New("rolling inventory: invalid header or length")}
    raw:=make([]byte,int(n))
    if _,err:=io.ReadFull(r,raw);err!=nil{return zero,err}
    var signed SignedBatchInventory
    if err:=json.Unmarshal(raw,&signed);err!=nil{return zero,err}
    canonical,err:=json.Marshal(signed)
    if err!=nil{return zero,err}
    if !bytes.Equal(raw,canonical){return zero,errors.New("rolling inventory: noncanonical metadata")}
    if _,err=signed.Inventory.SignatureInput();err!=nil{return zero,err}
    if len(signed.Signature)==0||len(signed.Signature)>maxGenerationSignatureBytes||len(signed.CertificateDER)==0||len(signed.CertificateDER)>maxGenerationCertificateDERBytes{return zero,errors.New("rolling inventory: invalid signature metadata")}
    return signed,nil
}

type RollingBatchReply struct{
    Version string `json:"version"`
    SourceID string `json:"source_id"`
    EnvelopeID string `json:"envelope_id"`
    InventorySHA256 string `json:"inventory_sha256"`
    Ordinal uint32 `json:"ordinal"`
    Entry BatchInventoryEntry `json:"entry"`
    Outcome string `json:"outcome"`
    ReceiptSHA256 string `json:"receipt_sha256,omitempty"`
}

func(r RollingBatchReply)Validate()error{
    if r.Version!=RollingBatchReplyVersion||r.Ordinal>=MaxBatchInventoryEntries{return errors.New("rolling reply: invalid version or ordinal")}
    if _,err:=(BatchInventory{Version:BatchInventoryVersion,SourceID:r.SourceID,EnvelopeID:r.EnvelopeID,Batches:[]BatchInventoryEntry{r.Entry}}).SignatureInput();err!=nil{return err}
    if err:=validateSHA256("inventory SHA-256",r.InventorySHA256);err!=nil{return err}
    switch r.Outcome{
    case RollingReplySend:
        if r.ReceiptSHA256!=""{return errors.New("rolling reply: send decision cannot contain receipt")}
    case RollingReplyRecorded,RollingReplyAlreadyRecorded:
        if err:=validateSHA256("recorded receipt SHA-256",r.ReceiptSHA256);err!=nil{return err}
    default:return errors.New("rolling reply: invalid outcome")
    }
    return nil
}

// Reply constructs wire metadata only. A recorded/already_recorded reply
// is permissible ONLY after the caller proves durable READY or exact B
// Accepted state while owning the stable batch. This constructor cannot
// establish that authority; production integration must do so.
func(s *RollingBatchSession)Reply(ordinal uint32,outcome,receiptSHA256 string)(RollingBatchReply,error){
    b,err:=s.Entry(ordinal)
    if err!=nil{return RollingBatchReply{},err}
    r:=RollingBatchReply{Version:RollingBatchReplyVersion,SourceID:s.source,EnvelopeID:s.envelope,InventorySHA256:s.proofSHA256,Ordinal:ordinal,Entry:b,Outcome:outcome,ReceiptSHA256:receiptSHA256}
    if err=r.Validate();err!=nil{return RollingBatchReply{},err}
    return r,nil
}
func(s *RollingBatchSession)match(ordinal uint32,r RollingBatchReply)error{
    if err:=r.Validate();err!=nil{return err}
    b,err:=s.Entry(ordinal)
    if err!=nil{return err}
    if r.SourceID!=s.source||r.EnvelopeID!=s.envelope||r.InventorySHA256!=s.proofSHA256||r.Ordinal!=ordinal||r.Entry!=b{return errors.New("rolling reply: exact session or batch mismatch")}
    return nil
}

// MatchDecision accepts send or already_recorded before payload. The caller
// must be on the authenticated receiver TLS connection for this session.
func(s *RollingBatchSession)MatchDecision(ordinal uint32,r RollingBatchReply)error{
    if err:=s.match(ordinal,r);err!=nil{return err}
    if r.Outcome!=RollingReplySend&&r.Outcome!=RollingReplyAlreadyRecorded{return errors.New("rolling reply: invalid pre-payload decision")}
    return nil
}

// MatchACK is the post-payload retirement check. A send decision or a stale
// ACK from any other batch/envelope cannot authorize sender retirement.
func(s *RollingBatchSession)MatchACK(ordinal uint32,r RollingBatchReply)error{
    if err:=s.match(ordinal,r);err!=nil{return err}
    if r.Outcome!=RollingReplyRecorded{return errors.New("rolling reply: expected post-payload recorded ACK")}
    return nil
}

func WriteRollingBatchReply(w io.Writer,r RollingBatchReply)error{
    if err:=r.Validate();err!=nil{return err}
    return writeProtocolJSON(w,RollingBatchReplyMagic,r)
}
func ReadRollingBatchReply(r io.Reader)(RollingBatchReply,error){
    var reply RollingBatchReply
    if err:=readProtocolJSON(r,RollingBatchReplyMagic,&reply);err!=nil{return RollingBatchReply{},err}
    if err:=reply.Validate();err!=nil{return RollingBatchReply{},err}
    return reply,nil
}
