// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportgeneration

import (
    "crypto"
    "crypto/rand"
    "crypto/rsa"
    "crypto/sha256"
    "crypto/x509"
    "encoding/binary"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/transporttrust"
)

const (
    BatchInventoryVersion = "fi-batch-inventory/1"
    MaxBatchInventoryEntries = 8192
    rollingInventoryProofMax = 16 << 20
)

// BatchInventoryEntry binds both original artifacts, not merely a hash
// supplied inside an unauthenticated manifest. Index is implicit in the
// signed ordered inventory. Batch IDs remain stable across transport retries.
type BatchInventoryEntry struct {
    BatchID string `json:"batch_id"`
    DataBytes uint64 `json:"data_bytes"`
    DataSHA256 string `json:"data_sha256"`
    ManifestBytes uint64 `json:"manifest_bytes"`
    ManifestSHA256 string `json:"manifest_sha256"`
}

type BatchInventory struct {
    Version string `json:"version"`
    SourceID string `json:"source_id"`
    EnvelopeID string `json:"envelope_id"`
    Batches []BatchInventoryEntry `json:"batches"`
}

type SignedBatchInventory struct {
    Inventory BatchInventory `json:"inventory"`
    Signature []byte `json:"signature"`
    CertificateDER []byte `json:"certificate_der"`
}

// SignatureInput is a distinct, deterministic length-prefixed signature
// domain. Existing FIGT signatures cannot authorize early batch release.
func (v BatchInventory) SignatureInput() ([]byte,error) {
    if v.Version!=BatchInventoryVersion {return nil,errors.New("invalid batch inventory version")}
    if err:=validateTextIdentity("source ID",v.SourceID);err!=nil{return nil,err}
    if err:=validateTextIdentity("envelope ID",v.EnvelopeID);err!=nil{return nil,err}
    if strings.ContainsAny(v.EnvelopeID,"/\\") {return nil,errors.New("invalid envelope ID")}
    if len(v.Batches)==0||len(v.Batches)>MaxBatchInventoryEntries{return nil,errors.New("batch inventory count outside bounds")}
    value:=[]byte("FI-BATCH-INVENTORY-SIGNATURE-V1\x00")
    value=appendLengthPrefixed(value,v.Version)
    value=appendLengthPrefixed(value,v.SourceID)
    value=appendLengthPrefixed(value,v.EnvelopeID)
    value=binary.BigEndian.AppendUint64(value,uint64(len(v.Batches)))
    seen:=make(map[string]bool,len(v.Batches))
    var total uint64
    for _,b:=range v.Batches{
        if err:=validateTextIdentity("batch ID",b.BatchID);err!=nil{return nil,err}
        if len(b.BatchID)>255||strings.ContainsAny(b.BatchID,"/\\")||b.BatchID=="."||b.BatchID==".."||seen[b.BatchID]{
            return nil,errors.New("invalid or duplicate batch ID")
        }
        seen[b.BatchID]=true
        for _,n:=range []uint64{b.DataBytes,b.ManifestBytes}{
            if n==0||n>maxGenerationStreamingBytes-total{return nil,errors.New("batch inventory bytes outside bounds")}
            total+=n
        }
        if err:=validateSHA256("batch data SHA-256",b.DataSHA256);err!=nil{return nil,err}
        if err:=validateSHA256("batch manifest SHA-256",b.ManifestSHA256);err!=nil{return nil,err}
        data,_:=hex.DecodeString(b.DataSHA256)
        manifest,_:=hex.DecodeString(b.ManifestSHA256)
        value=appendLengthPrefixed(value,b.BatchID)
        value=binary.BigEndian.AppendUint64(value,b.DataBytes)
        value=append(value,data...)
        value=binary.BigEndian.AppendUint64(value,b.ManifestBytes)
        value=append(value,manifest...)
    }
    return value,nil
}

func SignBatchInventory(v BatchInventory,certificate *x509.Certificate,signer crypto.Signer)(SignedBatchInventory,error){
    input,err:=v.SignatureInput()
    if err!=nil{return SignedBatchInventory{},err}
    if certificate==nil||len(certificate.Raw)==0||len(certificate.Raw)>maxGenerationCertificateDERBytes||signer==nil{return SignedBatchInventory{},errors.New("batch inventory signing identity required")}
    parsed,err:=x509.ParseCertificate(certificate.Raw)
    if err!=nil{return SignedBatchInventory{},err}
    if err=validateGenerationCertificateRole(Descriptor{SourceID:v.SourceID},parsed);err!=nil{return SignedBatchInventory{},err}
    pub:=parsed.PublicKey.(*rsa.PublicKey)
    digest:=sha256.Sum256(input)
    options:=&rsa.PSSOptions{SaltLength:rsa.PSSSaltLengthEqualsHash,Hash:crypto.SHA256}
    sig,err:=signer.Sign(rand.Reader,digest[:],options)
    if err!=nil{return SignedBatchInventory{},err}
    if err=rsa.VerifyPSS(pub,crypto.SHA256,digest[:],sig,options);err!=nil{return SignedBatchInventory{},err}
    v.Batches=append([]BatchInventoryEntry(nil),v.Batches...)
    return SignedBatchInventory{Inventory:v,Signature:append([]byte(nil),sig...),CertificateDER:append([]byte(nil),parsed.Raw...)},nil
}

// VerifyBatchInventorySignature checks the durable sender's own exact
// signature and certificate role without granting receiver trust authority.
// Receiver authorization still requires VerifyBatchInventory and its PKI.
func VerifyBatchInventorySignature(s SignedBatchInventory)error{
    input,err:=s.Inventory.SignatureInput()
    if err!=nil{return err}
    if len(s.CertificateDER)==0||len(s.CertificateDER)>maxGenerationCertificateDERBytes||len(s.Signature)==0||len(s.Signature)>maxGenerationSignatureBytes{return errors.New("batch inventory signature metadata outside bounds")}
    cert,err:=x509.ParseCertificate(s.CertificateDER)
    if err!=nil{return err}
    if err:=validateGenerationCertificateRole(Descriptor{SourceID:s.Inventory.SourceID},cert);err!=nil{return err}
    digest:=sha256.Sum256(input)
    return rsa.VerifyPSS(cert.PublicKey.(*rsa.PublicKey),crypto.SHA256,digest[:],s.Signature,&rsa.PSSOptions{SaltLength:rsa.PSSSaltLengthEqualsHash,Hash:crypto.SHA256})
}

// VerifiedBatchInventory is a receiver-side, in-memory authorization result.
// Its private entries are immutable to callers. It is not a custody receipt.
type VerifiedBatchInventory struct {
    sourceID string
    envelopeID string
    entries map[string]BatchInventoryEntry
    proof []byte // exact authenticated inventory representation, immutable
    ordered []BatchInventoryEntry
}

func VerifyBatchInventory(s SignedBatchInventory,config ReceiveConfig,maxDataBytes,maxManifestBytes uint64)(*VerifiedBatchInventory,error){
    if err:=validateReceiveConfig(config);err!=nil{return nil,err}
    if maxDataBytes==0||maxManifestBytes==0{return nil,errors.New("batch inventory artifact limits required")}
    v:=s.Inventory
    input,err:=v.SignatureInput()
    if err!=nil{return nil,err}
    if v.SourceID!=config.Source.SourceID{return nil,errors.New("batch inventory source mismatch")}
    if len(s.CertificateDER)==0||len(s.CertificateDER)>maxGenerationCertificateDERBytes||len(s.Signature)==0||len(s.Signature)>maxGenerationSignatureBytes{return nil,errors.New("batch inventory signature metadata outside bounds")}
    cert,err:=x509.ParseCertificate(s.CertificateDER)
    if err!=nil{return nil,err}
    if err=validateGenerationCertificateRole(Descriptor{SourceID:v.SourceID},cert);err!=nil{return nil,err}
    outcome,err:=transporttrust.VerifyBatchSigningCertificate(cert,config.Root,config.BatchIssuer,config.BatchCRL,config.Source,config.CurrentTime)
    if err!=nil{return nil,err}
    if outcome!=transporttrust.AuthorizationAuthorized{return nil,errors.New("batch inventory signer not authorized")}
    digest:=sha256.Sum256(input)
    if err=rsa.VerifyPSS(cert.PublicKey.(*rsa.PublicKey),crypto.SHA256,digest[:],s.Signature,&rsa.PSSOptions{SaltLength:rsa.PSSSaltLengthEqualsHash,Hash:crypto.SHA256});err!=nil{return nil,fmt.Errorf("batch inventory signature: %w",err)}
    entries:=make(map[string]BatchInventoryEntry,len(v.Batches))
    var total uint64
    for _,b:=range v.Batches{
        if b.DataBytes>maxDataBytes||b.ManifestBytes>maxManifestBytes{return nil,errors.New("batch artifact exceeds configured limit")}
        total+=b.DataBytes+b.ManifestBytes // SignatureInput already checked total overflow.
        if total>config.MaxCanonicalBytes{return nil,errors.New("batch inventory exceeds configured canonical byte limit")}
        entries[b.BatchID]=b
    }
    proof,err:=json.Marshal(s)
    if err!=nil{return nil,err}
    if len(proof)>rollingInventoryProofMax{return nil,errors.New("batch inventory proof exceeds bound")}
    return &VerifiedBatchInventory{sourceID:v.SourceID,envelopeID:v.EnvelopeID,entries:entries,proof:proof,ordered:append([]BatchInventoryEntry(nil),v.Batches...)},nil
}

// VerifyBatchArtifacts copies each exact artifact once to private provisional
// storage while checking the authenticated hashes. Readers MUST be bounded
// artifact readers (EOF at the artifact boundary). Outputs are NOT authorized
// for publication until both checks succeed and the caller establishes durable
// custody and validates collector semantics. A failed copy must be discarded.
func (v *VerifiedBatchInventory) VerifyBatchArtifacts(batchID string,data,manifest io.Reader,dataOut,manifestOut io.Writer)(BatchInventoryEntry,error){
    if v==nil{return BatchInventoryEntry{},errors.New("verified inventory required")}
    b,ok:=v.entries[batchID]
    if !ok{return BatchInventoryEntry{},errors.New("batch not in authenticated inventory")}
    if err:=copyInventoryArtifact(data,dataOut,b.DataBytes,b.DataSHA256);err!=nil{return BatchInventoryEntry{},fmt.Errorf("batch data: %w",err)}
    if err:=copyInventoryArtifact(manifest,manifestOut,b.ManifestBytes,b.ManifestSHA256);err!=nil{return BatchInventoryEntry{},fmt.Errorf("batch manifest: %w",err)}
    return b,nil
}
func copyInventoryArtifact(reader io.Reader,writer io.Writer,size uint64,expected string)error{
    if reader==nil||writer==nil{return errors.New("artifact reader and provisional writer required")}
    hash:=sha256.New()
    n,err:=io.CopyN(io.MultiWriter(writer,hash),reader,int64(size))
    if err!=nil{return err}
    if uint64(n)!=size{return errors.New("artifact size mismatch")}
    var extra [1]byte
    if n,err:=io.ReadFull(reader,extra[:]);n!=0||!errors.Is(err,io.EOF){return errors.New("artifact has trailing data or failed EOF check")}
    if hex.EncodeToString(hash.Sum(nil))!=expected{return errors.New("artifact hash mismatch")}
    return nil
}
