// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package config

import(
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestFourProducerConfigurationInventory(t *testing.T){
 legacy,err:=Parse(strings.NewReader(independentStorageFixture()))
 if err!=nil{t.Fatal(err)}
 if err:=legacy.Storage.IndependentWriters.ValidateForProducers(false);err!=nil{t.Fatal(err)}
 if err:=legacy.Storage.IndependentWriters.ValidateForProducers(true);err==nil{t.Fatal("four producers accepted without Security identity")}
 l,err:=legacy.IndependentProducerLayout()
 if err!=nil||len(l.ProducerIDs())!=3{t.Fatalf("legacy inventory %v",err)}
 proposal:=adaptiveProposalFixture()+"security.workers_max = 12\n"
 cfg,err:=ParseDeploymentProposal(strings.NewReader(proposal))
 if err!=nil{t.Fatal(err)}
 l,err=cfg.IndependentProducerLayout()
 if err!=nil||len(l.ProducerIDs())!=4{t.Fatalf("four producer inventory %v",err)}
 p,err:=l.Producer(ficustody.SecurityProducer)
 if err!=nil||p.Capture==""||p.Spool==""||p.Release==""{t.Fatal("missing Security paths")}
 w:=legacy.Storage.IndependentWriters
 w.Security="S-1-5-21-111-222-333-1005"
 if err:=w.ValidateForProducers(true);err!=nil{t.Fatal(err)}
 if err:=w.ValidateForProducers(false);err==nil{t.Fatal("legacy inventory accepted extra writer")}
 w.Security=w.USN
 if err:=w.ValidateForProducers(true);err==nil{t.Fatal("duplicate Security identity")}
 sid:="storage.security_writer_sid = S-1-5-21-111-222-333-1005\n"
 if _,err:=ParseDeploymentProposal(strings.NewReader(proposal+sid));err==nil{t.Fatal("operator-supplied Security SID")}
 if _,err:=Parse(strings.NewReader(independentStorageFixture()+sid));err==nil{t.Fatal("extra writer implicitly activated")}
 installed,err:=Parse(strings.NewReader(independentStorageFixture()+sid+"security.workers_max = 12\n"))
 if err!=nil{t.Fatal(err)}
 if installed.ProducerResources!=cfg.ProducerResources{t.Fatal("installed producer resource authority changed")}
 l,err=installed.IndependentProducerLayout()
 if err!=nil||!l.FourProducers(){t.Fatal("installed fourth producer not admitted")}
 if _,err:=Parse(strings.NewReader(independentStorageFixture()+"storage.security_writer_sid = S-1-5-21-111-222-333-1003\nsecurity.workers_max = 12\n"));err==nil{t.Fatal("shared Security writer admitted")}
}
