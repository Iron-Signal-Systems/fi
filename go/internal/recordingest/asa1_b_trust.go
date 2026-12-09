//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "path/filepath"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// The B worker will own this config separately from A's SQL writer.
// No authority is derived from receiver configuration embedded in a receipt.
type asa1BTrustConfig struct{
    CustodyRoot string
    MaxCanonicalBytes,MaxEncodedBytes,MaxDataBytes,MaxManifestBytes uint64
}
func verifyASA1OriginalTrust(c asa1BTrustConfig,e asa1SourceEvidence,resolve generationTrustResolver,now time.Time)(transportgeneration.RollingInventoryAuthorization,error){
    var zero transportgeneration.RollingInventoryAuthorization
    if resolve==nil||now.IsZero()||c.CustodyRoot==""||c.MaxCanonicalBytes==0||c.MaxEncodedBytes==0||c.MaxDataBytes==0||c.MaxManifestBytes==0{
        return zero,errors.New("ASA-1 B trust: independent resolver and explicit limits required")
    }
    r:=e.Ready.Receipt
    if err:=r.Validate();err!=nil{return zero,err}
    raw,err:=json.Marshal(r);if err!=nil{return zero,err}
    digest:=sha256.Sum256(append(raw,'\n'))
    if hex.EncodeToString(digest[:])!=e.Ready.ReceiptSHA256||
        e.Records<1||e.Bytes<1||uint64(e.Records)!=r.Records||uint64(e.Bytes)!=r.DataBytes||
        e.Commitment==([32]byte{})||e.Manifest.BatchID!=r.Original.Entry.BatchID||
        e.Manifest.DataSHA256!=r.Original.Entry.DataSHA256||e.Manifest.DataBytes!=e.Bytes||int64(e.Manifest.RecordCount)!=e.Records{
        return zero,errors.New("ASA-1 B trust: incomplete original-bound A evidence")
    }
    source:=r.Original.SourceID
    // A source identity must never escape the installed source registry.
    if source==""||source=="."||source==".."||filepath.Base(source)!=source||strings.ContainsAny(source,"/\\"){
        return zero,errors.New("ASA-1 B trust: unsafe source registry identity")
    }
    trust,err:=resolve(source);if err!=nil{return zero,err}
    if trust.Source.SourceID!=source||trust.Root==nil||trust.BatchIssuer==nil||trust.BatchCRL==nil{
        return zero,errors.New("ASA-1 B trust: incomplete or mismatched independently installed trust")
    }
    return transportgeneration.AuthorizeRetainedRollingInventory(c.CustodyRoot,r.Original,transportgeneration.ReceiveConfig{
        Root:trust.Root,BatchIssuer:trust.BatchIssuer,BatchCRL:trust.BatchCRL,Source:trust.Source,
        CurrentTime:now,MaxCanonicalBytes:c.MaxCanonicalBytes,MaxEncodedBytes:c.MaxEncodedBytes},c.MaxDataBytes,c.MaxManifestBytes)
}

// A trust pass and a separate read-only SQL pass are both required.
// This result is not an acceptance marker and cannot retire custody.
// The scheduler must call this once after complete A and hold the
// lifecycle owner through subsequent durable acceptance publication.
type asa1BVerified struct{
    completion asa1ACompletion
    trust transportgeneration.RollingInventoryAuthorization
}
func verifyASA1IndependentB(ctx context.Context,dsn string,c asa1BTrustConfig,a asa1ACompletion)(asa1BVerified,error){
    if dsn==""{return asa1BVerified{},errors.New("ASA-1 B: SQL DSN required")}
    return verifyASA1BWithReadback(ctx,c,a,func(ctx context.Context,id int64,e asa1SourceEvidence)error{
        return verifyASA1SourceOnLocalSQL(ctx,dsn,id,e)
    })
}
func verifyASA1BWithReadback(ctx context.Context,c asa1BTrustConfig,a asa1ACompletion,readback func(context.Context,int64,asa1SourceEvidence)error)(asa1BVerified,error){
    var zero asa1BVerified
    if ctx==nil||readback==nil||a.SQLBatchID<1||a.Records!=a.SourceEvidence.Records||a.Bytes!=a.SourceEvidence.Bytes||a.Ready!=a.SourceEvidence.Ready{
        return zero,errors.New("ASA-1 B: incomplete A completion")
    }
    if err:=ctx.Err();err!=nil{return zero,err}
    t,err:=verifyASA1OriginalTrust(c,a.SourceEvidence,loadInstalledGenerationTrust,time.Now().UTC())
    if err!=nil{return zero,err}
    if err=readback(ctx,a.SQLBatchID,a.SourceEvidence);err!=nil{return zero,err}
    return asa1BVerified{completion:a,trust:t},nil
}
