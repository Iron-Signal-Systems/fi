// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

func TestTargetedWriterSequencePreservesUnrelatedAndStoppedServices(t *testing.T){
 for _,senderRunning:=range []bool{true,false}{
  states:=map[string]windows.SERVICE_STATUS_PROCESS{"FIGovernedRootCollector":{CurrentState:windows.SERVICE_RUNNING,ProcessId:7},"FISender":{CurrentState:windows.SERVICE_STOPPED}}
  if senderRunning{states["FISender"]=windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_RUNNING,ProcessId:8}}
  var calls []string
  ops:=targetedSCMOps{
   status:func(role string)(windows.SERVICE_STATUS_PROCESS,error){s,ok:=states[role];if !ok{t.Fatalf("unrelated service touched: %s",role)};return s,nil},
   verifyAuthority:func()error{return nil},
   stop:func(role string)error{calls=append(calls,"stop "+role);states[role]=windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_STOPPED};return nil},
   start:func(role string)error{calls=append(calls,"start "+role);states[role]=windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_RUNNING,ProcessId:10};return nil},
  }
  err:=runTargetedWriterSequence(context.Background(),"FIGovernedRootCollector",ops,func(verify func()error)error{calls=append(calls,"measure");return verify()})
  want:=[]string{"stop FIGovernedRootCollector","measure","start FIGovernedRootCollector"}
  if senderRunning{want=append([]string{"stop FISender"},want...);want=append(want,"start FISender")}
  if err!=nil||!reflect.DeepEqual(calls,want){t.Fatalf("sequence: %v %v",calls,err)}
 }
}
func TestTargetedWriterSequenceNeverResumesAfterFailedProof(t *testing.T){
 for _,mode:=range []string{"measurement","lingering-process","authority"}{
  t.Run(mode,func(t *testing.T){
   states:=map[string]windows.SERVICE_STATUS_PROCESS{"FIUSNEngine":{CurrentState:windows.SERVICE_RUNNING,ProcessId:7},"FISender":{CurrentState:windows.SERVICE_RUNNING,ProcessId:8}}
   failure:=errors.New("fixture failure")
   authorityOK:=true
   ops:=targetedSCMOps{
    status:func(role string)(windows.SERVICE_STATUS_PROCESS,error){return states[role],nil},
    verifyAuthority:func()error{if !authorityOK{return failure};return nil},
    stop:func(role string)error{states[role]=windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_STOPPED};return nil},
    start:func(role string)error{t.Fatal("resumed after failure",role);return nil},
   }
   err:=runTargetedWriterSequence(context.Background(),"FIUSNEngine",ops,func(verify func()error)error{
    switch mode{
    case "measurement":return failure
    case "lingering-process":states["FIUSNEngine"]=windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_STOPPED,ProcessId:7}
    case "authority":authorityOK=false
    }
    return verify()
   })
   if err==nil{t.Fatal("failed proof accepted")}
  })
 }
 if err:=runTargetedWriterSequence(context.Background(),AuthorityServiceName,targetedSCMOps{},nil);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("authority selected for targeted stop",err)}
}

func TestObservationTargetedRecoveryOnlyRestartsObservationAndSender(t *testing.T){
 states:=map[string]windows.SERVICE_STATUS_PROCESS{
  observationWriterRole:{CurrentState:windows.SERVICE_RUNNING,ProcessId:7},
  "FISender":{CurrentState:windows.SERVICE_RUNNING,ProcessId:8},
 }
 var calls []string
 ops:=targetedSCMOps{
  status:func(role string)(windows.SERVICE_STATUS_PROCESS,error){s,ok:=states[role];if !ok{t.Fatalf("unrelated service queried: %s",role)};return s,nil},
  verifyAuthority:func()error{return nil},
  stop:func(role string)error{calls=append(calls,"stop "+role);states[role]=windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_STOPPED};return nil},
  start:func(role string)error{calls=append(calls,"start "+role);states[role]=windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_RUNNING,ProcessId:10};return nil},
 }
 err:=runTargetedWriterSequence(context.Background(),observationWriterRole,ops,func(verify func()error)error{calls=append(calls,"measure");return verify()})
 want:=[]string{"stop FISender","stop "+observationWriterRole,"measure","start "+observationWriterRole,"start FISender"}
 if err!=nil||!reflect.DeepEqual(calls,want){t.Fatalf("observation recovery: %v %v",calls,err)}
}


func TestTargetedRecoverySelectsOnlyExactSpilloverOwner(t *testing.T){
 c,roots,_,pool,ids:=spilloverGrantFixture(t)
 c.SharedSpillover=true
 for _,lane:=range c.Placement.Lanes{
  id:=ids[lane.Drive+"-"+string(lane.Producer.ID)]
  target,err:=selectProducerRecoveryTarget(c,roots,id)
  if err!=nil||target.spillover==nil||target.role!=roleForProducer(lane.Producer.ID)||target.root.Spec.Path!=lane.WorkingRoot||target.spillover.pool.Spec!=c.Placement.SenderPool||target.rootID!=id{t.Fatalf("wrong recovery target %s: %+v %v",id,target,err)}
 }
 for _,id:=range []string{pool[0].ID,pool[0].ID+"\\.fi-spillover\\z-usn",ids["G-usn"]+"\\foreign"}{
  if _,err:=selectProducerRecoveryTarget(c,roots,id);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("uninstalled recovery target accepted",id,err)}
 }
 c.SharedSpillover=false
 if _,err:=selectProducerRecoveryTarget(c,roots,ids["G-usn"]);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("disabled spillover admitted",err)}
}
