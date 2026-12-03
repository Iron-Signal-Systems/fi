// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"fmt"
	"strings"
)

func verifyApproval2ServiceStartBoundary(
	contract approval2ServiceContract,
	identities DesiredFIIdentities,
) error {
    // Only this narrowly constrained SYSTEM metadata publisher may use an
    // OS built-in identity instead of the sealed FI gMSA identity set.
    // All normal capture/transport services retain their sealed identities.
    if contract.Name==boundedAuthorityName {
        a:=boundedAuthorityContract()
        if contract.Account!=a.Account||contract.Executable!=a.Executable||contract.Path!=a.Path||len(contract.Args)!=1||contract.Args[0]!=a.Args[0]||contract.SIDType!=a.SIDType||contract.StartType!=a.StartType||len(contract.Dependencies)!=0{return fmt.Errorf("FI storage authority contract is not sealed")}
        state,err:=discoverACL(contract.Executable,"FI storage authority executable")
        if err!=nil{return err}
        if !hasAllowMaskSID(state,"S-1-5-18",fileReadExecuteMask,0){return fmt.Errorf("LocalSystem cannot execute storage authority")}
        for _,entry:=range state.Entries{if entry.Type=="DENY"&&strings.EqualFold(entry.SID,"S-1-5-18")&&entry.Mask&fileReadExecuteMask!=0{return fmt.Errorf("storage authority executable denies LocalSystem execution")}}
        return nil
    }
    if contract.Name=="FIRootConfigUpdater" {
        if contract.Account!="LocalSystem"||
            !strings.EqualFold(contract.Executable,`C:\Program Files\FI\fi-root-config-updater.exe`)||
            len(contract.Args)!=1||contract.Args[0]!="-root-config-updater-service"{
            return fmt.Errorf("FI root config publisher service contract is not sealed")
        }
        state,err:=discoverACL(contract.Executable,"FI root publisher executable")
        if err!=nil{return err}
        if !hasAllowMaskSID(state,"S-1-5-18",fileReadExecuteMask,0){
            return fmt.Errorf("LocalSystem cannot execute FI root publisher binary")
        }
        for _,entry:=range state.Entries{
            if entry.Type=="DENY"&&strings.EqualFold(entry.SID,"S-1-5-18")&&
                entry.Mask&fileReadExecuteMask!=0{
                return fmt.Errorf("root publisher executable denies LocalSystem execution")
            }
        }
        return nil
    }
	identity, found :=
		desiredFIIdentityByAccount(
			identities,
			contract.Account,
		)
	if !found {
		return fmt.Errorf(
			"service %s account %s is not present in the sealed FI identity set",
			contract.Name,
			contract.Account,
		)
	}

	sid, err :=
		authoritativeDesiredFIIdentitySID(
			identity,
		)
	if err != nil {
		return fmt.Errorf(
			"service %s identity revalidation: %w",
			contract.Name,
			err,
		)
	}

	executable := strings.TrimSpace(
		contract.Executable,
	)
	if executable == "" {
		return fmt.Errorf(
			"service %s executable path is empty",
			contract.Name,
		)
	}

	state, err :=
		discoverACL(
			executable,
			"Approval 2 pre-start "+contract.Name+" executable",
		)
	if err != nil {
		return fmt.Errorf(
			"discover executable ACL for service %s path=%s: %w",
			contract.Name,
			executable,
			err,
		)
	}

	sealedSID := strings.ToUpper(
		strings.TrimSpace(
			sid.String(),
		),
	)

	for _, entry := range state.Entries {
		if entry.Type != "DENY" ||
			!strings.EqualFold(
				strings.TrimSpace(
					entry.SID,
				),
				sealedSID,
			) {
			continue
		}

		if entry.Mask&
			fileReadExecuteMask != 0 {
			return fmt.Errorf(
				"service %s executable ACL contains a DENY ACE for sealed_sid=%s mask=0x%08X path=%s",
				contract.Name,
				sealedSID,
				entry.Mask,
				executable,
			)
		}
	}

	if !hasAllowMaskSID(
		state,
		sealedSID,
		fileReadExecuteMask,
		0,
	) {
		return fmt.Errorf(
			"service %s executable does not grant sealed_sid=%s required read/execute mask=0x%08X path=%s",
			contract.Name,
			sealedSID,
			fileReadExecuteMask,
			executable,
		)
	}

    if contract.Name=="FICRLRefresher" && contract.SIDType!=0 {
        if err:=verifyInstalledCRLAPI(identities.CRLRefresher);err!=nil{return fmt.Errorf("CRL API pre-start gate: %w",err)}
    }

	return nil
}
