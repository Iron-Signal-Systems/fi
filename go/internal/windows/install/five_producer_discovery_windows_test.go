// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package install

import "testing"

func TestFreshFiveProducerDiscoveryUsesProposalInventory(t *testing.T){
 var report Report
 report.Host.Computer="ISS-FS-22B"
 report.Join.Name="ISS"
 report.Config.Presence=presenceAbsent
 for _,five:=range []bool{false,true}{
  report.freshFiveProducerProposal=five
  ids,err:=discoveryInstallerIdentities(report)
  if err!=nil{t.Fatal(err)}
  if (ids.GovernedObservation.Account!="")!=five{t.Fatal("incorrect fresh identity inventory")}
  if five{
   if ids.GovernedObservation.Account!=`ISS\gFI-OBS-FS22B$`{t.Fatal(ids.GovernedObservation.Account)}
   // An authoritative absent AD lookup permits deferred local registration;
   // a missing discovery row or unknown AD state must still block.
   report.AD.GMSADiscoveryKnown=true
   discoverGMSAs(&report)
   state,ok:=findLocalGMSA(report.GMSAs,ids.GovernedObservation.SAMAccountName)
   if !ok||state.State!="pending_ad_creation"{t.Fatalf("missing pending observation identity: %+v",state)}
   var plan InstallPlan
   planLocalGMSAs(&plan,report,ids,nil)
   if plan.HasBlockers(){t.Fatal("authoritative pending account blocked local phase")}
   report.GMSAs=nil
   report.AD.GMSADiscoveryKnown=false
   discoverGMSAs(&report)
   plan=InstallPlan{}
   planLocalGMSAs(&plan,report,ids,nil)
   if !plan.HasBlockers(){t.Fatal("unknown LDAP state admitted")}
  }
 }
 report.Config.Presence=presencePresent
 report.Config.StorageLayout="independent-v1"
 report.freshFiveProducerProposal=true
 ids,err:=discoveryInstallerIdentities(report)
 if err!=nil||ids.GovernedObservation.Account!=""{t.Fatal("proposal overrode installed inventory",err)}
}
