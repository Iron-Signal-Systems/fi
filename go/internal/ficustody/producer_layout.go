// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import (
 "errors"
 "fmt"
)

// ProducerID is a closed source ownership identity, not a path supplied by a
// collector or by a transport message.
type ProducerID string
const (
 ServerProducer ProducerID = "collector"
 GovernedProducer ProducerID = "governed-collector"
 GovernedObservationProducer ProducerID = "governed-observation"
 USNProducer ProducerID = "usn"
 SecurityProducer ProducerID = "security"
)

func ProducerIDs() [3]ProducerID {
 return [3]ProducerID{ServerProducer,GovernedProducer,USNProducer}
}

type ProducerLayout struct {
 ID ProducerID
 Root, State, Work, Spool, Release, PublicationLock, FrozenRaw, SenderStage, Capture string
}

// IndependentLayout keeps all producer namespaces beneath ONE native
// custody anchor without granting any producer another producer's path.
// Structural layout is not native identity, ACL or exclusion authority.
type IndependentLayout struct {
 root string
 fourProducers bool
 fiveProducers bool
}

func NewIndependentWindowsLayout(root string)(IndependentLayout,error){
 normalized,err:=normalizeWindowsDirectory(root)
 if err!=nil{return IndependentLayout{},err}
 return IndependentLayout{root:normalized},nil
}
// NewFourProducerWindowsLayout selects the new explicit custody inventory.
// The existing constructor intentionally remains the installed three-lane
// contract until the fresh installer and runtime select all four together.
func NewFourProducerWindowsLayout(root string)(IndependentLayout,error){
 l,err:=NewIndependentWindowsLayout(root)
 if err!=nil{return IndependentLayout{},err}
 l.fourProducers=true
 return l,nil
}
// NewFiveProducerWindowsLayout is the structural planning contract for
// the separated governed producer. It does not grant native ACL admission.
// Runtime activation must switch the entire native service inventory together.
func NewFiveProducerWindowsLayout(root string)(IndependentLayout,error){
 l,err:=NewFourProducerWindowsLayout(root)
 if err!=nil{return IndependentLayout{},err}
 l.fiveProducers=true
 return l,nil
}
func (l IndependentLayout) FiveProducers()bool{return l.fiveProducers}
func (l IndependentLayout) ProducerIDs()[]ProducerID{
 ids:=ProducerIDs()
 out:=append([]ProducerID(nil),ids[:]...)
 if l.fourProducers{out=append(out,SecurityProducer)}
 if l.fiveProducers{out=append(out,GovernedObservationProducer)}
 return out
}
func (l IndependentLayout) FourProducers()bool{return l.fourProducers}
func (l IndependentLayout) Root()string{return l.root}
func (l IndependentLayout) SenderState()string{
 if l.root==""{return ""}
 return l.root+`\sender\state`
}
func (l IndependentLayout) Producer(id ProducerID)(ProducerLayout,error){
 if l.root==""{return ProducerLayout{},errors.New("missing verified FI structural custody root")}
 switch id {
 case ServerProducer,GovernedProducer,USNProducer:
 case GovernedObservationProducer:
  if !l.fiveProducers{return ProducerLayout{},errors.New("governed observations require explicit five-producer custody")}
 case SecurityProducer:
  if !l.fourProducers{return ProducerLayout{},errors.New("Security producer requires explicit four-producer custody")}
 default:return ProducerLayout{},fmt.Errorf("unknown FI producer %q",id)
 }
 root:=l.root+`\`+string(id)
 p:=ProducerLayout{
  ID:id,Root:root,State:root+`\state`,Spool:root+`\spool`,Release:root+`\release`,
  // Match the existing native spool/work and rollover derivations exactly.
  Work:root+`\.fi-spool-collector-work`,
  PublicationLock:root+`\state\spool-publish-boundary.lock`,
  FrozenRaw:root+`\generation-raw`,
  SenderStage:l.root+`\sender\stage\`+string(id),
 }
 if id==USNProducer||id==SecurityProducer{p.Capture=root+`\capture`}
 return p,nil
}

// VerifyProducer rejects another owner's paths even if all paths are within
// the same native exclusion root. No partial or legacy layout is accepted.
func (l IndependentLayout) VerifyProducer(p ProducerLayout)error{
 want,err:=l.Producer(p.ID)
 if err!=nil{return err}
 if p!=want{return fmt.Errorf("FI producer %q layout differs from its exact owned namespace",p.ID)}
 return nil
}
