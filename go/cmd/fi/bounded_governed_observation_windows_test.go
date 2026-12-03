// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "errors"
 "syscall"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/objbroker"
)

func TestGroupedGovernedPreparationPreservesOriginalIdentity(t *testing.T){
 store,_,roots,paths,object,_:=testIndependentObservationPlan(t)
 group,recovering,err:=store.NextPublicationGroup()
 if err!=nil||recovering||len(group)!=1{t.Fatal("fixture group",err)}
 policy:=usncapture.ObservationPolicy{Version:usncapture.ObservationPolicyVersion,MaxObjectsPerSegment:32}
 accepted:=0
 history:=func(seg usncapture.Segment)error{
  accepted++
  if seg.SHA256!=group[0].SHA256{t.Fatal("source interval changed")}
  return nil
 }
 missing:=&ntfs.Error{Stage:ntfs.StageOpen,Op:"OpenFileById",Err:syscall.ERROR_FILE_NOT_FOUND}
 prepared,err:=prepareGroupedGovernedObservations(context.Background(),group,roots,paths,policy,2,nil,history,func(_ context.Context,scope,path string,id records.NTFSObjectIdentity)(spooledFileObservation,error){
  if id!=object||path!=paths[scope]{t.Error("wrong original File-ID route")}
  return spooledFileObservation{},missing
 })
 if err!=nil||accepted!=1||len(prepared)!=1||len(prepared[0].Outcomes)!=1||prepared[0].Outcomes[0].ScopeID!=roots[0].ScopeID{t.Fatal("group outcome missing",err)}
 if _,err:=usncapture.VerifyIndependentObservationGroup(context.Background(),prepared,nil);err==nil{t.Fatal("unpublished outcome accepted as proof")}
 if got,err:=prepareGroupedGovernedObservations(context.Background(),group,roots,paths,policy,2,nil,history,func(context.Context,string,string,records.NTFSObjectIdentity)(spooledFileObservation,error){
  return spooledFileObservation{},objbroker.ErrGovernedObservationHandoff
 });got!=nil||!errors.Is(err,objbroker.ErrGovernedObservationHandoff){t.Fatal("handoff outage accepted as evidence",err)}
 noWork,err:=prepareGroupedGovernedObservations(context.Background(),group,nil,map[string]string{},policy,1,nil,history,func(context.Context,string,string,records.NTFSObjectIdentity)(spooledFileObservation,error){
  t.Error("no-work interval observed object")
  return spooledFileObservation{},nil
 })
 if err!=nil{t.Fatal(err)}
 if _,err:=usncapture.VerifyIndependentObservationGroup(context.Background(),noWork,nil);err!=nil{t.Fatal("verified no-work interval failed",err)}
 if store.ProcessingCursor().NextUSN!="100"{t.Fatal("observation preparation advanced source")}
}
