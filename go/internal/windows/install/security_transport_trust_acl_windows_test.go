// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import "testing"

func TestSecurityOperationalReadersDoNotExtendTransportTrustACL(t *testing.T){
 for _,four:=range []bool{false,true}{
  ids,err:=deriveInstallerIdentities("ISS-FS-22B","ISS",true,four)
  if err!=nil{t.Fatal(err)}
  program:=map[string]bool{}
  for _,id:=range ids.additionalIndependentIdentities(){program[id.Account]=true}
  trust:=map[string]bool{}
  for _,id:=range ids.independentTransportTrustReaders(){
   if !program[id.Account]||trust[id.Account]{t.Fatal("invalid transport trust reader")}
   trust[id.Account]=true
  }
  if len(trust)!=3||!trust[ids.Governed.Account]||!trust[ids.Source.Account]||!trust[ids.Sender.Account]{
   t.Fatal("existing exact transport trust reader inventory changed")
  }
  if four&&(!program[ids.Security.Account]||trust[ids.Security.Account]){
   t.Fatal("Security requires common config and executable read but not transport trust")
  }
 }
}
