// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "errors"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
)

// TelemetryPublication is intentionally not an IndependentPoolLane.
// A separate approved receiver routing contract must be established
// before the scheduler is permitted to seal and deliver its membership.
type TelemetryPublication struct{
 paths ficustody.TelemetryPublicationPaths
 lane *spool.AccountedLane
 sealAccounting *transportsender.IndependentWorkingAccounting
 sourceID string
 metadataRoot string
}
func(s *SenderRuntime) OpenTelemetryPublication(c StartupConfig,limits spool.ReplayLimits)(*TelemetryPublication,error){
 if s==nil||!c.SharedSpillover||!s.sharedSpillover||s.session==nil||s.StateCapacity==nil||s.StateCapacity.client!=s.session.client||s.StateCapacity.root!=strings.ToLower(s.State.Identity.FinalPath){return nil,ficustody.ErrAccountingAccess}
 paths,err:=ficustody.AdmitTelemetryPublication(c.Placement,c.Writers,s.State)
 if err!=nil{return nil,err}
 cap:=s.StateCapacity
 lane,err:=spool.NewAccountedLane(spool.Policy{Directory:paths.Spool,ReleaseDirectory:paths.Release,MaxBatchRecords:limits.MaxBatchRecords,MaxRecordBytes:limits.MaxRecordBytes,TargetBatchBytes:limits.TargetBatchBytes},spool.BatchCapacityAuthority{Reserve:cap.Reserve,Poison:cap.Poison})
 if err!=nil{return nil,err}
 return &TelemetryPublication{paths:paths,lane:lane,sourceID:c.SourceID,metadataRoot:cap.root,sealAccounting:&transportsender.IndependentWorkingAccounting{DirectPool:true,Reserve:cap.Reserve,Poison:cap.Poison}},nil
}
func(p *TelemetryPublication) Publish(ctx context.Context,g spool.ReplayGroup)([]spool.ReleasedBatch,error){
 if p==nil||p.lane==nil||len(g.Records)==0{return nil,ficustody.ErrAccountingAccess}
 for _,r:=range g.Records{
  if r.Kind!=telemetrybackend.WindowsTelemetryRecordKind||!strings.HasPrefix(r.ScopeID,"telemetry-"){return nil,ficustody.ErrAccountingAccess}
 }
 return p.lane.PublishReplay(ctx,g)
}
func(p *TelemetryPublication) Release(m []spool.ReleasedBatch)error{
 if p==nil||p.lane==nil||len(m)==0{return ficustody.ErrAccountingAccess}
 return p.lane.PublishRelease(m)
}
var _ telemetrybackend.WindowsPublisherPublication=(*TelemetryPublication)(nil)


// PrepareSignedGeneration does not send, retire or reclaim any payload.
func(p *TelemetryPublication) PrepareSignedGeneration(ctx context.Context,cfg transportsender.GenerationSealConfig)(transportsender.TransportGeneration,bool,error){
 if p==nil||p.sealAccounting==nil||cfg.SourceID!=p.sourceID{return transportsender.TransportGeneration{},false,ficustody.ErrAccountingAccess}
 return transportsender.StageTelemetryGeneration(ctx,transportsender.TelemetrySealRoute{Spool:p.paths.Spool,ClaimRoot:p.paths.ClaimRoot,Sealed:p.paths.Sealed},cfg,p.sealAccounting)
}


// DeliverSignedGeneration requires the caller's separately approved
// telemetry-peer opener. It cannot select the standard evidence endpoint.
func(p *TelemetryPublication) DeliverSignedGeneration(ctx context.Context,open transportsender.OpenTelemetryPeer)(transportsender.GenerationTransportTransactionResult,error){
 if p==nil||p.sealAccounting==nil{return transportsender.GenerationTransportTransactionResult{},ficustody.ErrAccountingAccess}
 return transportsender.DeliverTelemetryGeneration(ctx,transportsender.TelemetrySealRoute{Spool:p.paths.Spool,ClaimRoot:p.paths.ClaimRoot,Sealed:p.paths.Sealed},p.sourceID,p.sealAccounting,open)
}
func(p *TelemetryPublication) RetireAcknowledged(ctx context.Context)(string,error){
 if p==nil||p.sealAccounting==nil{return "",ficustody.ErrAccountingAccess}
 return transportsender.RetireAcknowledgedTelemetry(ctx,transportsender.TelemetrySealRoute{Spool:p.paths.Spool,ClaimRoot:p.paths.ClaimRoot,Sealed:p.paths.Sealed},p.sourceID)
}


// ReclaimAcknowledged delegates deletion and credit to the existing
// authenticated working reclamation wire operation. No byte count or
// filesystem path comes from the sender.
func(p *TelemetryPublication) ReclaimAcknowledged(ctx context.Context,id string)error{
 if p==nil||ctx==nil||p.metadataRoot==""{return ficustody.ErrAccountingAccess}
 if err:=ctx.Err();err!=nil{return err}
 client,err:=Connect(context.WithoutCancel(ctx),AuthorityServiceName)
 if err!=nil{return err}
 err=client.ReclaimWorking(p.metadataRoot,telemetryReclaimLane,id)
 return errors.Join(err,client.Close())
}
