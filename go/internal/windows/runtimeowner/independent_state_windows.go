// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package runtimeowner

import (
 "errors"
 "os"
 "path/filepath"
 "strings"
 "sync"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

type independentStateBinding struct{
 storage config.StorageSettings
 resources config.ProducerResourceSettings
 source string
 role ficustody.ProducerID
 state string
}
var independentStateMu sync.Mutex
var independentState independentStateBinding

// BindIndependentProducerState is the sole process-local state selection
// for a producer. It validates the installed native writer token, exact
// protected directory identities and role ACLs before any state mutation.
// Children perform their own admission; an inherited environment string
// never authorizes a peer directory.
func BindIndependentProducerState(value config.Config,role ficustody.ProducerID)error{
 if value.Storage.Layout!=config.IndependentStorageLayout||value.Source.ID==""{
  return errors.New("FI independent producer requires explicit installed custody authority")
 }
 installed,_,err:=config.LoadDefault()
 if err!=nil{return err}
 if installed.Storage!=value.Storage||installed.Source.ID!=value.Source.ID||installed.ProducerResources!=value.ProducerResources{
  return errors.New("FI independent producer storage authority changed")
 }
 layout,err:=value.IndependentProducerLayout()
 if err!=nil{return err}
 lane,err:=layout.Producer(role)
 if err!=nil{return err}
 w:=value.Storage.IndependentWriters
 if err:=w.ValidateForProducers(value.ProducerResources.Configured());err!=nil{return err}
 sids:=ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender,Security:w.Security}
 if _,err:=ficustody.AdmitIndependentRuntimeLane(layout,sids,ficustody.IndependentRuntimeRole{Producer:role});err!=nil{return err}
 proposed:=independentStateBinding{storage:value.Storage,resources:value.ProducerResources,source:value.Source.ID,role:role,state:lane.State}
 independentStateMu.Lock()
 defer independentStateMu.Unlock()
 if independentState.role!=""&&independentState!=proposed{return errors.New("FI runtime cannot switch independent producer ownership")}
 if prior:=strings.TrimSpace(os.Getenv("FI_STATE_DIR"));prior!=""&&!strings.EqualFold(filepath.Clean(prior),lane.State){
  return errors.New("FI_STATE_DIR conflicts with admitted producer custody")
 }
 // Existing supporting-source/security helpers read this process-local
 // value. It is derived from the admitted role, not an operator override.
 if err:=os.Setenv("FI_STATE_DIR",lane.State);err!=nil{return err}
 independentState=proposed
 return nil
}

func independentBoundState(installed config.Config,override string)(string,error){
 independentStateMu.Lock()
 defer independentStateMu.Unlock()
 b:=independentState
 if b.role==""||b.storage!=installed.Storage||b.source!=installed.Source.ID||b.resources!=installed.ProducerResources{
  return "",errors.New("FI independent producer state is not admitted for installed configuration")
 }
 if override!=""&&!strings.EqualFold(filepath.Clean(override),b.state){
  return "",errors.New("FI_STATE_DIR conflicts with admitted producer state")
 }
 return b.state,nil
}
