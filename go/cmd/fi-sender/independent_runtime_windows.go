// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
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
 l,err=ficustody.NewIndependentWindowsLayout(installed.Storage.CustodyRoot)
 if err!=nil{return l,s,err}
 w:=installed.Storage.IndependentWriters
 s=ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender}
 return l,s,ficustody.VerifyIndependentWriterIdentity(s,"",true)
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
   // Preserve the independent original-native-seed verification gate
   // on USN alone. The new seed/read-only attestation contract must be
   // completed before this lane can pass on a fresh independent install.
   n:=strings.Index(anchor.FinalPath,"}\\")
   if n<0{return errors.New("FI sender native anchor has no volume GUID")}
   if err:=usncapture.VerifyFirstReleaseNativeSenderReady(cfg.USNCaptureDir,anchor.FinalPath[:n+2]);err!=nil{
    return fmt.Errorf("FI USN lane native attestation: %w",err)
   }
  }
  return runIndependentSenderLane(ctx,lane)
 },func(id ficustody.ProducerID,err error)error{
  return persistSenderRuntimeError(fmt.Errorf("independent producer %s: %w",id,err))
 })
}
