// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "context"
 "errors"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/supportingstate"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

// Only the fresh pre-start boundary may require pristine checkpoints.
// Runtime rediscovery must not mistakenly demand empty live state.
func verifyBoundedBeforeActivation(c config.Config)error{
 if !c.BoundedStorage.Configured(){return errors.New("FI bounded pre-start configuration absent")}
 native,err:=usn.VerifyBoundedFreshSourcePlacement(c)
 if err!=nil{return err}
 startup,err:=storagebroker.StartupConfigFromSources(c,native.Sources)
 if err!=nil{return err}
 if startup.SharedSpillover!=native.SharedSpillover{return ficustody.ErrAccountingAccess}
 if err:=storagebroker.ValidateSharedPoolDrainWorkspace(startup);err!=nil{return err}
 s:=startup.Writers
 if err:=storagebroker.VerifyStorageSCMContractsForPlacement(native.Placement);err!=nil{return err}
 routes,err:=usn.BoundedFreshSeedRoutes(native,native.Sources,c.GovernedRoots)
 if err!=nil{return err}
 if err:=usn.VerifyBoundedFreshSeeds(context.Background(),native,s,routes);err!=nil{return err}
 security,err:=native.Placement.Lane(native.Placement.Anchor[:1],ficustody.SecurityProducer)
 if err!=nil{return err}
 if err:=verifyFreshSecurityCapturePath(security.Producer.Capture,c.Source.ID);err!=nil{return err}
 server,err:=native.Placement.Lane(native.Placement.Anchor[:1],ficustody.ServerProducer)
 if err!=nil{return err}
 state,err:=supportingstate.LoadAccounted(filepath.Join(server.Producer.State,supportingstate.DefaultStateFileName))
 if err!=nil{return err}
 prefix,err:=freshAccountDomainPrefix(s.Server)
 if err!=nil||state.DomainSIDPrefix!=prefix||len(state.RelevantSIDs)!=0{return errors.Join(err,errors.New("FI bounded supporting fresh seed domain or inventory changed"))}
 if !strings.Contains(c.Source.ID,"."){return errors.New("FI bounded source DNS identity missing")}
 return nil
}
