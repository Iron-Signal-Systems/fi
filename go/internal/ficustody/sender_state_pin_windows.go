// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "errors"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

// WithPinnedSenderTelemetryState admits the real sender token and pins
// each native ancestor of its installed metadata directory throughout
// one read or replacement. This does not grant producer or pool access.
func WithPinnedSenderTelemetryState(p BoundedPlacement,s IndependentWriterSIDs,w BoundedRootWitness,fn func(string)error)error{
 if fn==nil{return ErrAccountingAccess}
 admitted,err:=AdmitBoundedSenderState(p,s,w.VolumeGUID)
 if err!=nil||admitted!=w{return errors.Join(err,ErrReclamationProof)}
 return withPinnedSenderTelemetryDirectory(s,w,func(path string,_ IndependentObjectWitness)error{return fn(path)})
}

// Recovery is invoked by the storage authority only after checking SCM
// identity and writer quiescence. Recheck the admitted native root.
func WithPinnedSenderTelemetryRecoveryState(s IndependentWriterSIDs,w BoundedRootWitness,fn func(string,IndependentObjectWitness)error)error{
 if fn==nil||w.Spec.Role!=BoundedWorkingRoot{return ErrAccountingAccess}
 root,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil||!sameBoundedIdentity(root.Identity,w.Identity){return errors.Join(err,ErrReclamationProof)}
 return withPinnedSenderTelemetryDirectory(s,w,fn)
}
func withPinnedSenderTelemetryDirectory(s IndependentWriterSIDs,w BoundedRootWitness,fn func(string,IndependentObjectWitness)error)error{
 l,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if s.GovernedObservation!=""{l,err=NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return err}
 parent,err:=InspectIndependentParent(l,s,"",ACLSenderParent);if err!=nil{return err}
 state,err:=InspectIndependentParent(l,s,"",ACLSenderState);if err!=nil{return err}
 paths:=[]string{w.Spec.Path,filepath.Dir(l.SenderState()),l.SenderState()}
 witnesses:=[]IndependentObjectWitness{w.Identity,parent,state}
 var handles []windows.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 for i,path:=range paths{
  h,got,err:=openIndependentObject(path,true,false);if err!=nil{return err}
  handles=append(handles,h)
  want:=witnesses[i]
  if !nativePathMatch(got,w.Identity,want.FinalPath)||got.FileIndex!=want.FileIndex{return ErrReclamationProof}
  if i>0&&!strings.EqualFold(got.FinalPath,strings.TrimRight(witnesses[i-1].FinalPath,"\\")+"\\"+filepath.Base(path)){return ErrReclamationProof}
 }
 for _,v:=range []struct{role IndependentParentRole;want IndependentObjectWitness}{{ACLSenderParent,parent},{ACLSenderState,state}}{
  got,err:=InspectIndependentParent(l,s,"",v.role)
  if err!=nil||got!=v.want{return errors.Join(err,ErrReclamationProof)}
 }
 return fn(l.SenderState(),state)
}
