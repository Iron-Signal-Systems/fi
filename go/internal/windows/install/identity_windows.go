// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"fmt"
	"strings"
)

type DesiredFIIdentities struct {
    Independent bool
    Governed, Source, Sender, Security DesiredFIIdentity
    GovernedObservation DesiredFIIdentity
	CRLRefresher    DesiredFIIdentity
	CollectorSender DesiredFIIdentity
	ObjReader       DesiredFIIdentity
	USNReader       DesiredFIIdentity
}

type DesiredFIIdentity struct {
	Account        string
	Role           string
	SAMAccountName string
	SID            string
}

func DeriveDesiredFIIdentities(
	computer string,
	domainNetBIOS string,
) (DesiredFIIdentities, error) {
	computer = strings.TrimSpace(computer)
	domainNetBIOS = strings.TrimSpace(domainNetBIOS)

	if computer == "" || computer == notKnown {
		return DesiredFIIdentities{}, fmt.Errorf(
			"computer name is unavailable",
		)
	}
	if domainNetBIOS == "" || domainNetBIOS == notKnown {
		return DesiredFIIdentities{}, fmt.Errorf(
			"domain NetBIOS name is unavailable",
		)
	}

	token := desiredFIHostToken(
		computer,
		domainNetBIOS,
	)
	if token == "" {
		return DesiredFIIdentities{}, fmt.Errorf(
			"computer name %q does not produce a usable FI identity token",
			computer,
		)
	}

	collector, err := desiredFIIdentity(
		domainNetBIOS,
		"FICollector/FISender",
		"gFI-"+token+"$",
	)
	if err != nil {
		return DesiredFIIdentities{}, err
	}
	crlRefresher, err := desiredFIIdentity(
		domainNetBIOS,
		"FICRLRefresher",
		"gFI-CRL-"+token+"$",
	)
	if err != nil {
		return DesiredFIIdentities{}, err
	}
	usn, err := desiredFIIdentity(
		domainNetBIOS,
		"FIUSNReader",
		"gFI-USN-"+token+"$",
	)
	if err != nil {
		return DesiredFIIdentities{}, err
	}
	obj, err := desiredFIIdentity(
		domainNetBIOS,
		"FIObjReader",
		"gFI-OBJ-"+token+"$",
	)
	if err != nil {
		return DesiredFIIdentities{}, err
	}

	return DesiredFIIdentities{
		CRLRefresher:    crlRefresher,
		CollectorSender: collector,
		ObjReader:       obj,
		USNReader:       usn,
	}, nil
}

func desiredFIHostToken(
	computer string,
	domainNetBIOS string,
) string {
	computer = strings.ToUpper(
		strings.TrimSpace(computer),
	)
	domainNetBIOS = strings.ToUpper(
		strings.TrimSpace(domainNetBIOS),
	)

	prefix := domainNetBIOS + "-"
	if domainNetBIOS != "" &&
		strings.HasPrefix(computer, prefix) {
		computer = strings.TrimPrefix(
			computer,
			prefix,
		)
	}

	var builder strings.Builder
	for _, current := range computer {
		switch {
		case current >= 'A' && current <= 'Z':
			builder.WriteRune(current)
		case current >= '0' && current <= '9':
			builder.WriteRune(current)
		}
	}

	return builder.String()
}

func desiredFIIdentity(
	domainNetBIOS string,
	role string,
	sam string,
) (DesiredFIIdentity, error) {
	// sAMAccountName remains constrained to the legacy 20-character maximum.
	// Do not silently truncate because that can create identity collisions.
	if len(sam) > 20 {
		return DesiredFIIdentity{}, fmt.Errorf(
			"%s derived gMSA SAM name %q exceeds 20 characters; explicit operator naming is required",
			role,
			sam,
		)
	}

	return DesiredFIIdentity{
		Account:        domainNetBIOS + `\` + sam,
		Role:           role,
		SAMAccountName: sam,
	}, nil
}

func desiredFIIdentityList(
 identities DesiredFIIdentities,
) []DesiredFIIdentity {
 if identities.Independent{
  result:=[]DesiredFIIdentity{identities.CollectorSender,identities.Governed,identities.Source,identities.Sender,identities.CRLRefresher,identities.USNReader,identities.ObjReader}
  if identities.Security.Account!=""{result=append(result,identities.Security)}
  if identities.GovernedObservation.Account!=""{result=append(result,identities.GovernedObservation)}
  return result
 }
 return []DesiredFIIdentity{
		identities.CollectorSender,
		identities.CRLRefresher,
		identities.USNReader,
		identities.ObjReader,
	}
}

func deriveInstallerIdentities(computer,domain string,independent bool,four ...bool)(DesiredFIIdentities,error){
 if len(four)>1{return DesiredFIIdentities{},fmt.Errorf("ambiguous FI role inventory")}
 enabled:=len(four)==1&&four[0]
 if !independent{
  if enabled{return DesiredFIIdentities{},fmt.Errorf("four FI producers require independent custody")}
  return DeriveDesiredFIIdentities(computer,domain)
 }
 i,err:=DeriveIndependentFIIdentities(computer,domain,four...)
 if err!=nil{return DesiredFIIdentities{},err}
 return DesiredFIIdentities{Independent:true,CollectorSender:i.Server,Governed:i.Governed,Source:i.Source,Sender:i.Sender,Security:i.Security,CRLRefresher:i.CRLRefresher,USNReader:i.USNReader,ObjReader:i.ObjReader},nil
}
// Five-producer selection is explicit; the staged parser still blocks
// deployment until every installation and runtime route is complete.
func deriveInstallerIdentitiesForInventory(computer,domain string,independent,four,five bool)(DesiredFIIdentities,error){
 if !five{return deriveInstallerIdentities(computer,domain,independent,four)}
 if !independent||!four{return DesiredFIIdentities{},fmt.Errorf("FI five-producer identity inventory requires bounded independent custody")}
 i,err:=DeriveFiveProducerFIIdentities(computer,domain)
 if err!=nil{return DesiredFIIdentities{},err}
 return DesiredFIIdentities{Independent:true,CollectorSender:i.Server,Governed:i.Governed,Source:i.Source,Sender:i.Sender,Security:i.Security,GovernedObservation:i.GovernedObservation,CRLRefresher:i.CRLRefresher,USNReader:i.USNReader,ObjReader:i.ObjReader},nil
}
func(i DesiredFIIdentities) senderIdentity()DesiredFIIdentity{
 if i.Independent{return i.Sender}
 return i.CollectorSender
}
func(i DesiredFIIdentities) governedIdentity()DesiredFIIdentity{
 if i.Independent{return i.Governed}
 return i.CollectorSender
}

func(i DesiredFIIdentities) additionalIndependentIdentities()[]DesiredFIIdentity{
 if !i.Independent{return nil}
 result:=[]DesiredFIIdentity{i.Governed,i.Source,i.Sender}
 if i.Security.Account!=""{result=append(result,i.Security)}
 if i.GovernedObservation.Account!=""{result=append(result,i.GovernedObservation)}
 return result
}

func independentRoleGroupMembership(id DesiredFIIdentity,group string)bool{
 return ((id.Role=="FIGovernedRootCollector"||id.Role=="FIGovernedObservationEngine")&&group=="Performance Monitor Users")||
  (id.Role=="FISecurityEngine"&&group=="Event Log Readers")
}

// Independent transport trust readers are deliberately narrower than the
// common program and operational configuration readers. The Security
// engine consumes its own capture and spool, never transport credentials.
func(i DesiredFIIdentities) independentTransportTrustReaders()[]DesiredFIIdentity{
 if !i.Independent{return nil}
 return []DesiredFIIdentity{i.Governed,i.Source,i.Sender}
}
