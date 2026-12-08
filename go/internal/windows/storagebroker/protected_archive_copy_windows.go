// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "bytes"
 "context"
 "errors"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

// copyProtectedUSNArchive is authority-only and must run under the
// exclusive working cleanup guard with the independently verified
// producer archive still pinned. It preserves the source candidate,
// charges both copies during handoff, and returns only exact readback.
// No receipt, source deletion, credit or cursor transition occurs here.
func copyProtectedUSNArchive(ctx context.Context,a *ficustody.StorageAccounting,c StartupConfig,lane ficustody.BoundedProducerLane,key string,intent,payload []byte)(ficustody.IndependentObjectWitness,error){
 var out ficustody.IndependentObjectWitness
 if ctx==nil||a==nil||!c.SharedSpillover||lane.Producer.ID!=ficustody.USNProducer||!archiveReceiptHash(key)||
  len(intent)==0||len(intent)>4096||len(payload)==0||len(payload)>maxRoutedEvidenceBytes{return out,ficustody.ErrAccountingAccess}
 if err:=verifyAuthorityProcessState(windows.SERVICE_RUNNING);err!=nil{return out,err}
 guid:=c.SourceGUIDs[c.Placement.SenderPool.Drive]
 admitted,err:=ficustody.InspectProducerSpillover(c.Placement,c.Writers,lane,guid)
 if err!=nil{return out,err}
 rootID:=strings.ToLower(admitted.Partition.FinalPath)
 volumeID:=strings.ToLower(admitted.Pool.VolumeGUID)
 poison:=func(e error)error{return errors.Join(e,a.PoisonRoot(rootID))}
 err=ficustody.WithPinnedProtectedUSNArchiveDirectory(c.Placement,c.Writers,lane,guid,func(path string,_ ficustody.IndependentObjectWitness)error{
  if err:=ctx.Err();err!=nil{return err}
  // The authority is the sole writer of this protected directory.
  // The existing cleanup guard serializes transactions for this lane.
  names:=[]string{filepath.Join(path,".fi-route-"+key+".json"),filepath.Join(path,".fi-route-"+key+".payload")}
  objects:=[][]byte{intent,payload}
  exists:=make([]bool,2)
  for i,name:=range names{
   if err:=routedAbsent(name+".open");err!=nil{return poison(err)}
   got,err:=routedReadExact(name,objects[i])
   if err!=nil{return poison(err)}
   exists[i]=got
  }
  if exists[1]&&!exists[0]{return poison(ficustody.ErrReclamationProof)}
  // Reserve only new bytes: an exact completed retry never doubles
  // the accounting charge. Intent-only restart resumes the payload.
  var charge uint64
  for i,ok:=range exists{if !ok{charge+=uint64(len(objects[i]))}}
  if charge==0{return nil}
  res,err:=a.Reserve(rootID,volumeID,charge)
  if err!=nil{return err}
  for i,name:=range names{
   if !exists[i]{if err:=routedWriteNew(name,objects[i]);err!=nil{return poison(err)}}
  }
  if err:=res.Finish(charge);err!=nil{return poison(err)}
  return nil
 })
 if err!=nil{return out,err}
 err=ficustody.WithPinnedProtectedUSNArchive(ctx,c.Placement,c.Writers,lane,guid,key,func(gotIntent,gotPayload []byte,native ficustody.IndependentObjectWitness)error{
  if !bytes.Equal(gotIntent,intent)||!bytes.Equal(gotPayload,payload){return ficustody.ErrReclamationProof}
  out=native
  return nil
 })
 if err!=nil{return ficustody.IndependentObjectWitness{},poison(err)}
 return out,nil
}

