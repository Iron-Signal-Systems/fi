// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "os"
 "path/filepath"
 "time"
 "errors"
 "fmt"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
)

func independentSenderAuthority(cfg senderConfig)(ficustody.IndependentLayout,ficustody.IndependentWriterSIDs,error){
 var l ficustody.IndependentLayout
 var s ficustody.IndependentWriterSIDs
 installed,_,err:=config.LoadDefault()
 if err!=nil{return l,s,err}
 if !cfg.IndependentCustody||installed.Storage.Layout!=config.IndependentStorageLayout||
  installed.Source.ID!=cfg.SourceID||!strings.EqualFold(installed.Storage.CustodyRoot,cfg.CustodyRoot)||
  !strings.EqualFold(installed.Storage.SpoolDir,cfg.SpoolDir)||
  !strings.EqualFold(installed.Storage.StageDir,cfg.StageDir)||
  !strings.EqualFold(installed.Storage.USNCaptureDir,cfg.USNCaptureDir){
  return l,s,errors.New("FI independent sender authority differs from installed configuration")
 }
 l,s,err=senderWriterInventory(installed,cfg.BoundedCustody)
 if err!=nil{return l,s,err}
 return l,s,ficustody.VerifyIndependentWriterIdentity(s,"",true)
}

 // Five producers use the bounded shared-pool scheduler exclusively.
 // Do not admit a fifth identity into the legacy single-volume supervisor.
func senderWriterInventory(installed config.Config,bounded bool)(ficustody.IndependentLayout,ficustody.IndependentWriterSIDs,error){
 var l ficustody.IndependentLayout
 var s ficustody.IndependentWriterSIDs
 var err error
 w:=installed.Storage.IndependentWriters
 five:=installed.ProducerResources.FiveProducerConfigured()
 if five!=installed.BoundedStorage.FiveProducerConfigured()||five!=(w.GovernedObservation!=""){return l,s,ficustody.ErrAccountingAccess}
 if five{
  if !bounded||!installed.BoundedStorage.Configured()||installed.Storage.Layout!=config.IndependentStorageLayout{return l,s,ficustody.ErrAccountingAccess}
  if err=w.ValidateFiveProducers();err!=nil{return l,s,err}
  l,err=ficustody.NewFiveProducerWindowsLayout(installed.Storage.CustodyRoot)
 }else{
  if err=w.ValidateForProducers(installed.ProducerResources.Configured());err!=nil{return l,s,err}
  l,err=installed.IndependentProducerLayout()
 }
 if err!=nil{return l,s,err}
 s=ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender,Security:w.Security,GovernedObservation:w.GovernedObservation}
 return l,s,nil
}

func acquireAdmittedSenderOwnership(cfg senderConfig)(*runtimeowner.Ownership,error){
 if !cfg.IndependentCustody{return runtimeowner.AcquireSender()}
 l,s,err:=independentSenderAuthority(cfg)
 if err!=nil{return nil,err}
 for _,role:=range []ficustody.IndependentParentRole{ficustody.ACLAnchorParent,ficustody.ACLSenderParent,ficustody.ACLSenderState}{
  if _,err:=ficustody.InspectIndependentParent(l,s,"",role);err!=nil{return nil,err}
 }
 return runtimeowner.AcquireSender()
}

// Independent mode is selected only by the protected installed config.
// One missing source seed, unavailable queue or corrupt publication
// fails its lane, never the shared sender's other two producer lanes.
func runIndependentSenderRuntimeOwned(ctx context.Context,cfg senderConfig)error{
 l,s,err:=independentSenderAuthority(cfg)
 if err!=nil{return err}
 queues,err:=independentProducerQueues(cfg,l)
 if err!=nil{return err}
 return superviseIndependentProducerQueues(ctx,queues,func(ctx context.Context,lane senderConfig)error{
  var id ficustody.ProducerID
  for _,p:=range queues{
   if p.cfg.SpoolDir==lane.SpoolDir&&p.cfg.StageDir==lane.StageDir{id=p.id;break}
  }
  anchor,err:=ficustody.AdmitIndependentRuntimeLane(l,s,ficustody.IndependentRuntimeRole{Producer:id,Sender:true})
  if err!=nil{return err}
  if id==ficustody.USNProducer{
   n:=strings.Index(anchor.FinalPath,"}\\")
   if n<0{return errors.New("FI sender native anchor has no volume GUID")}
   raw,err:=json.Marshal(anchor)
   if err!=nil{return err}
   digest:=sha256.Sum256(raw)
   paths,err:=l.Producer(id)
   if err!=nil{return err}
   // A fresh USN producer may not have finished original-source admission.
   // Wait only for the absent proof, in this lane alone. Invalid evidence
   // fails closed; the other two producer lanes are never held.
   version:=usncapture.IndependentNativeSeedVersion
   if l.FourProducers(){version=usncapture.FourProducerNativeSeedVersion}
   for {
    err:=usncapture.VerifyIndependentSenderReady(
     filepath.Join(paths.Release,usncapture.IndependentSenderProofName),
     paths.Capture,anchor.FinalPath[:n+2],hex.EncodeToString(digest[:]),version)
    if err==nil{break}
    if !errors.Is(err,os.ErrNotExist){return fmt.Errorf("FI USN lane native attestation: %w",err)}
    delay:=cfg.PollInterval
    if delay<=0{delay=time.Second}
    timer:=time.NewTimer(delay)
    select{case <-ctx.Done():timer.Stop();return ctx.Err();case <-timer.C:}
   }
  }
  return runIndependentSenderLane(ctx,lane)
 },func(id ficustody.ProducerID,err error)error{
  return persistSenderRuntimeError(fmt.Errorf("independent producer %s: %w",id,err))
 })
}
