// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package config

import("strings";"testing")

func TestIndependentDeploymentProposalCannotAuthorizeRuntime(t *testing.T){
 bound:=independentStorageFixture()
 lines:=strings.Split(bound,"\n")
 var proposal []string
 for _,line:=range lines{if !strings.Contains(line,"_writer_sid ="){proposal=append(proposal,line)}}
 raw:=strings.Join(proposal,"\n")
 c,err:=ParseDeploymentProposal(strings.NewReader(raw))
 if err!=nil||c.Storage.Layout!=IndependentStorageLayout||c.Storage.IndependentWriters!=(IndependentWriterSettings{}){t.Fatalf("proposal rejected: %v",err)}
 if _,err:=Parse(strings.NewReader(raw));err==nil{t.Fatal("unbound proposal admitted as runtime")}
 if _,err:=ParseDeploymentProposal(strings.NewReader(bound));err==nil{t.Fatal("operator-supplied SID admitted")}
}
