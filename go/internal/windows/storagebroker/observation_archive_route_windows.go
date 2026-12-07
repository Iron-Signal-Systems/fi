// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "errors"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// ObservationArchiveCandidate is producer evidence for subsequent
// independent authority validation. It is NOT a retirement receipt,
// trusted archive index entry, cursor transition or deletion capability.
type ObservationArchiveCandidate struct{
 Key string
 Archive usncapture.ObservationArchiveWitness
 Evidence RoutedEvidence
}

// ArchiveCommittedObservationGroup copies an exact committed source group
// and original directory history into the shared pool. Only the existing
// USN owner can call this for its admitted source lane. Hold the shared
// native cleanup guard while reading and copying the original evidence.
// No observation checkpoint or receiver ACK is required for the COPY;
// both independent consumer and sender custody contracts must be settled
// before any original bytes may be reclaimed.
func(l ProducerRuntimeLane) ArchiveCommittedObservationGroup(ctx context.Context,before usncapture.Cursor)(out ObservationArchiveCandidate,ok bool,retErr error){
 if ctx==nil||l.CustodyRoutes==nil||l.Witness.Lane.Producer.ID!=ficustody.USNProducer||
  !strings.EqualFold(before.VolumeIdentity.VolumeGUID,l.Witness.Root.VolumeGUID)||
  before.ScopeID==""||!filepath.IsLocal(before.ScopeID)||filepath.Base(before.ScopeID)!=before.ScopeID{return out,false,ficustody.ErrAccountingAccess}
 key,err:=usncapture.ObservationArchiveKey(before)
 if err!=nil{return out,false,err}
 source:=filepath.Join(l.Witness.Lane.Producer.Capture,before.ScopeID)
 guard,err:=ficustody.AcquireBoundedCleanupReadGuard(ctx,l.Witness.Root,l.Writers)
 if err!=nil{return out,false,err}
 defer func(){if err:=guard.Close();err!=nil{out=ObservationArchiveCandidate{};ok=false;retErr=errors.Join(retErr,err)}}()
 seed,err:=usncapture.ReadBoundedSourceSeed(source)
 if err!=nil{return out,false,err}
 if seed.Source.ScopeID!=before.ScopeID||seed.Source.JournalID!=before.JournalID||seed.Source.VolumeIdentity!=before.VolumeIdentity{return out,false,ficustody.ErrReclamationProof}
 raw,w,available,err:=usncapture.PrepareObservationArchive(ctx,source,before)
 if err!=nil||!available{return out,false,err}
 // Validate the compressed object against the original source receipt
 // before committing any additional pool bytes.
 if _,err:=usncapture.DecodeObservationArchive(ctx,raw,w,before);err!=nil{return out,false,err}
 evidence,err:=l.CustodyRoutes.writeImmutableEvidence(ctx,key,raw,true)
 if err!=nil{return out,false,err}
 if evidence.Destination!=ficustody.SpilloverDestination||evidence.SHA256!=w.SHA256||evidence.Bytes!=w.Bytes{return out,false,ficustody.ErrReclamationProof}
 return ObservationArchiveCandidate{Key:key,Archive:w,Evidence:evidence},true,nil
}
