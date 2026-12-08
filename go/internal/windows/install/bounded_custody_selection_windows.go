// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "errors"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

// Select the bounded custody transaction only from the approved typed
// configuration and freshly bound AD identities. Never fall through to
// the legacy single-root path on a failed bounded preflight.
func provisionApprovedBoundedCustody(report Report,value config.Config,ids IndependentFIIdentities)(func()error,error){
 if !value.BoundedStorage.Configured(){return nil,errors.New("FI bounded installation selection missing")}
 // Fresh bounded installations must select explicit independent producer
 // budgets. Older installed configurations remain readable for diagnostics;
 // do not silently install the superseded shared-volume capacity design.
 if !value.BoundedStorage.IndependentProducerCapacityConfigured(){return nil,errors.New("FI fresh bounded installation requires explicit independent producer storage policies")}
 w:=ids.Writers()
 if value.Storage.IndependentWriters!=(config.IndependentWriterSettings{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender,Security:w.Security,GovernedObservation:w.GovernedObservation}){return nil,errors.New("FI bounded custody identity differs from approved configuration")}
 native,err:=usn.VerifyBoundedFreshSourcePlacement(value)
 if err!=nil{return nil,err}
 seed,err:=freshSupportingSIDSeed(report,ids)
 if err!=nil{return nil,err}
 routes,err:=usn.BoundedFreshSeedRoutes(native,native.Sources,value.GovernedRoots)
 if err!=nil{return nil,err}
 setup:=&freshNativeSeedInstall{placement:native,routes:routes,auditWriterSID:ids.USNReader.SID}
 _,rollback,err:=provisionBoundedFreshCustodyTransaction(native.Placement,ids,value.Source.ID,native.SourceGUIDs,&seed,setup,native.SharedSpillover)
 return rollback,err
}
