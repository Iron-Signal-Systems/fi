// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import ("testing";"github.com/Iron-Signal-Systems/fi/go/internal/config")

func TestIndependentInstallerServiceAndIdentityContract(t *testing.T){
 ids,err:=deriveInstallerIdentities("ISS-FS-22B","ISS",true)
 if err!=nil{t.Fatal(err)}
 if len(desiredFIIdentityList(ids))!=7{t.Fatal("incomplete AD identity set")}
 seen:=map[string]bool{}
 for _,id:=range desiredFIIdentityList(ids){if id.Account==""||seen[id.Account]{t.Fatal("shared or empty account")};seen[id.Account]=true}
 want:=map[string]string{"FICollector":ids.CollectorSender.Account,"FIGovernedRootCollector":ids.Governed.Account,"FIUSNEngine":ids.Source.Account,"FISender":ids.Sender.Account}
 contracts:=approval2Server2016ServiceContracts(ids)
 if len(contracts)!=8{t.Fatal("missing SCM role")}
 for _,c:=range contracts{
  if a,ok:=want[c.Name];ok{
   if c.Account!=a{t.Fatalf("service %s wrong account",c.Name)}
   delete(want,c.Name)
  }
  if p,ok:=expectedFIServiceExecutablePath(c.Name);!ok||p!=c.Executable{t.Fatalf("service %s image differs",c.Name)}
 }
 if len(want)!=0{t.Fatal("independent service absent")}
}

func TestInstalledIndependentWritersRejectReassignedADIdentity(t *testing.T){
 ids,err:=deriveInstallerIdentities("ISS-FS-22B","ISS",true)
 if err!=nil{t.Fatal(err)}
 w:=config.IndependentWriterSettings{Server:"S-1-5-21-1-2-3-1001",Governed:"S-1-5-21-1-2-3-1002",USN:"S-1-5-21-1-2-3-1003",Sender:"S-1-5-21-1-2-3-1004"}
 ids.CollectorSender.SID=w.Server;ids.Governed.SID=w.Governed;ids.Source.SID=w.USN;ids.Sender.SID=w.Sender
 c:=ConfigState{StorageLayout:config.IndependentStorageLayout,IndependentWriters:w}
 if err:=verifyInstalledIndependentWriterBinding(c,ids);err!=nil{t.Fatal(err)}
 ids.Source.SID="S-1-5-21-1-2-3-1005"
 if err:=verifyInstalledIndependentWriterBinding(c,ids);err==nil{t.Fatal("reassigned source identity accepted")}
 ids.Source.SID=""
 if err:=verifyInstalledIndependentWriterBinding(c,ids);err==nil{t.Fatal("unknown AD identity accepted")}
}
