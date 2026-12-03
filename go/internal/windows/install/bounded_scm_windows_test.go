// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "testing"
 "golang.org/x/sys/windows"
)
func TestBoundedSCMContractsPreserveIndependentWriters(t *testing.T){
 var ids DesiredFIIdentities
 ids.Independent=true
 ids.Security.Account="domain\\security$"
 cs,err:=approval2ConfiguredServiceContracts(ids,true,true)
 if err!=nil||len(cs)!=10||cs[0].Name!=boundedAuthorityName{t.Fatal("bounded service inventory",err)}
 seen:=0
 for _,c:=range cs{
  if boundedWriterService(c.Name){
   seen++
   if c.SIDType!=windows.SERVICE_SID_TYPE_UNRESTRICTED||!sameSCMDependencies(c.Dependencies,[]string{boundedAuthorityName}){t.Fatal("incorrect writer SCM dependency",c.Name)}
  }else if len(c.Dependencies)!=0{t.Fatal("unexpected nonwriter dependency",c.Name)}
  if c.Name=="FICRLRefresher"&&c.SIDType!=windows.SERVICE_SID_TYPE_UNRESTRICTED{t.Fatal("CRL SID regressed")}
 }
 if seen!=5{t.Fatal("missing writer")}
 legacy,err:=approval2ConfiguredServiceContracts(ids,false,false)
 if err!=nil||len(legacy)!=9{t.Fatal("legacy SCM changed",err)}
 for _,c:=range legacy{if len(c.Dependencies)!=0||c.Name==boundedAuthorityName{t.Fatal("bounded dependency leaked")}}
 ids.Security.Account=""
 if _,err:=approval2ConfiguredServiceContracts(ids,true,false);err==nil{t.Fatal("incomplete writer inventory accepted")}
}
