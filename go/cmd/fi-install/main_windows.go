// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
)

type repeatedStringFlag []string

func (value *repeatedStringFlag) Set(input string) error {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return fmt.Errorf("value cannot be empty")
	}
	*value = append(
		*value,
		trimmed,
	)
	return nil
}

func (value *repeatedStringFlag) String() string {
	if value == nil {
		return ""
	}
	return strings.Join(
		[]string(*value),
		",",
	)
}

func main() {
	apply := flag.Bool(
		"apply",
		true,
		"apply the exact validated Windows Server desired-state plan after explicit approval boundaries; enabled by default",
	)
	planOnly := flag.Bool(
		"plan-only",
		false,
		"perform discovery and planning only; do not mutate FI, Active Directory, PKI, or local system state",
	)

	receiverAddress := flag.String(
		"receiver-address",
		"",
		"new-install deployment input: FI receiver address",
	)
	receiverName := flag.String(
		"receiver-name",
		"",
		"new-install deployment input: FI receiver DNS/name",
	)
	spoolDir := flag.String(
		"spool-dir",
		"",
		"new-install deployment input: FI spool directory",
	)
	stageDir := flag.String(
		"stage-dir",
		"",
		"new-install deployment input: FI stage directory; defaults to C:\\ProgramData\\FI\\transport-v2-drain\\stage",
	)
	stateDir := flag.String(
		"state-dir",
		"",
		"new-install deployment input: FI state directory; defaults to C:\\ProgramData\\FI\\state",
	)
	configPath := flag.String(
		"config",
		"",
		"new-install deployment configuration file; when omitted, missing configuration values are collected interactively",
	)
	pkiChoice := flag.String(
		"pki-choice",
		"",
		"new-install deployment input: reuse, enroll, or create",
	)

	var governedRoots repeatedStringFlag
	flag.Var(
		&governedRoots,
		"governed-root",
		"new-install deployment input: governed root; repeat for multiple roots",
	)

    crlTemplateCA:=flag.String("crl-template-ca","","domain-side CRL template verification/provisioning; exact enterprise CA host\\name")
    provisionCRLTemplate:=flag.Bool("provision-crl-template",false,"authorize creation and publication of only the dedicated CRL template on the selected CA; never modify existing templates")
    prepareCRLConfig:=flag.String("prepare-crl-config","","write a new deployment configuration with verified dedicated CRL HTTPS machine certificate; no FI installation")
    crlBind:=flag.String("crl-bind","","exact local CRL HTTPS listener IP:port")
    crlBackend:=flag.String("crl-backend","","exact backend source IP")
    crlEnroll:=flag.Bool("crl-enroll",false,"explicitly authorize dedicated CRL server certificate enrollment if no unique valid existing identity")
    retryInventoryPath:=flag.String("retained-retry-inventory","","explicit prior replacement native archive inventory JSON; validate on a clean FI host and bind to the fresh plan")
	flag.Parse()
    if *crlTemplateCA!=""||*provisionCRLTemplate{
        if *crlTemplateCA==""||*prepareCRLConfig!=""||*crlBind!=""||*crlBackend!=""||*crlEnroll||*configPath!=""||*pkiChoice!=""||len(governedRoots)!=0||*receiverAddress!=""||*receiverName!=""||*spoolDir!=""||*stageDir!=""||*stateDir!=""||(*provisionCRLTemplate&&(*planOnly||!*apply)){
            fmt.Fprintln(os.Stderr,"FI CRL template mode requires -crl-template-ca alone for verification, or with -provision-crl-template for explicitly authorized domain provisioning")
            os.Exit(1)
        }
        if err:=install.RunCRLTemplatePrerequisite(*crlTemplateCA,*provisionCRLTemplate,os.Stdout);err!=nil{
            fmt.Fprintf(os.Stderr,"FI CRL TEMPLATE PREREQUISITE FAILED: %v\n",err)
            os.Exit(1)
        }
        return
    }
    if *prepareCRLConfig!=""{
        if *planOnly||!*apply||*configPath==""||*crlBind==""||*crlBackend==""||*pkiChoice!=""||len(governedRoots)!=0||*receiverAddress!=""||*receiverName!=""||*spoolDir!=""||*stageDir!=""||*stateDir!=""{
            fmt.Fprintln(os.Stderr,"CRL configuration preparation requires -config, -prepare-crl-config, -crl-bind, -crl-backend and optional -crl-enroll; no installation flags")
            os.Exit(1)
        }
        if err:=install.PrepareCRLDeploymentConfig(*configPath,*prepareCRLConfig,*crlBind,*crlBackend,*crlEnroll,os.Stdout);err!=nil{
            fmt.Fprintf(os.Stderr,"FI CRL CONFIG PREPARATION FAILED: %v\n",err)
            os.Exit(1)
        }
        return
    }
    if *crlBind!=""||*crlBackend!=""||*crlEnroll{
        fmt.Fprintln(os.Stderr,"CRL preparation flags require -prepare-crl-config")
        os.Exit(1)
    }

	doApply :=
		*apply &&
			!*planOnly

    // Read-only planning of an explicit deployment must enforce the same
    // CRL prerequisite as the actual fresh-install path.
    if !doApply&&*configPath!=""{
        if err:=install.PreflightFreshCRLAPI(*configPath);err!=nil{
            fmt.Fprintf(os.Stderr,"FI CRL HTTPS PREFLIGHT: %v\n",err)
            os.Exit(1)
        }
    }

    var retainedInventory string
    if *retryInventoryPath!=""{
        var err error
        retainedInventory,err=loadRetainedRetryInventory(*configPath,*retryInventoryPath)
        if err!=nil{fmt.Fprintf(os.Stderr,"FI RETAINED RETRY INVENTORY BLOCKED: %v\n",err);os.Exit(1)}
    }
    // Development replacement takes place before install.log is opened: Windows
    // cannot remove the old FI state tree while that log file is held open.
    if doApply {
        inline:=len(governedRoots)>0 || *receiverAddress!="" ||
            *receiverName!="" || *spoolDir!="" || *stageDir!="" || *stateDir!=""
        if *configPath!="" && inline{
            fmt.Fprintln(os.Stderr,"-config cannot be combined with individual FI configuration flags")
            os.Exit(1)
        }
        if err:=validateApplyPKIChoice(*pkiChoice);err!=nil{
            fmt.Fprintf(os.Stderr,"FI PKI choice preflight: %v\n",err)
            os.Exit(1)
        }
        // Validate the required CRL API before retiring any existing FI state.
        if err:=install.PreflightFreshCRLAPI(*configPath);err!=nil{
            fmt.Fprintf(os.Stderr,"FI CRL HTTPS PREFLIGHT: %v\n",err)
            os.Exit(1)
        }
        var replacementInventory string
        selected,replacing,err:=freshOverwriteFI(*configPath,inline,os.Stdin,os.Stdout,&replacementInventory)
        if err!=nil{
            fmt.Fprintf(os.Stderr,"FI FRESH REPLACEMENT BLOCKED: %v\n",err)
            os.Exit(1)
        }
        if replacing{
            if retainedInventory!=""{fmt.Fprintln(os.Stderr,"FI retry inventory cannot be combined with a new replacement");os.Exit(1)}
            retainedInventory=replacementInventory
            *configPath=selected
        }
    }

	// -plan-only remains strictly read-only, including no transcript files.
	if doApply {
		if err := startInstallTranscript(); err != nil {
			fmt.Fprintf(installError, "FI INSTALL LOG FAILED: %v\n", err)
			os.Exit(1)
		}
	}

	// Legacy Approval 2 SACL rollback artifacts require operator review.
	// Never attempt unsafe automatic security descriptor restoration.
	// Check before release-trust prompts, discovery, or any new mutation.
	// Planning-only mode remains strictly read-only.
	if doApply {
		if err := install.RecoverPendingWindowsSACLTransactions(); err != nil {
			fmt.Fprintf(installError, "\nFI SACL LEGACY TRANSACTION BLOCKED: %v\n", err)
			os.Exit(1)
		}
	}

	inputs := install.PlanInputs{
		GovernedRoots:   append([]string(nil), governedRoots...),
		PKIChoice:       strings.TrimSpace(*pkiChoice),
		ReceiverAddress: strings.TrimSpace(*receiverAddress),
		ReceiverName:    strings.TrimSpace(*receiverName),
		SpoolDir:        strings.TrimSpace(*spoolDir),
		StageDir:        strings.TrimSpace(*stageDir),
		StateDir:        strings.TrimSpace(*stateDir),
	}

	if doApply {
		if err := validateApplyPKIChoice(
			inputs.PKIChoice,
		); err != nil {
			fmt.Fprintf(
				installError,
				"\nFI INSTALLER INPUT BLOCKED: %v\n",
				err,
			)
			os.Exit(1)
		}
	}

	// Trust must already be authenticated before ONE installation approval.
	// Do not trigger a separate machine-wide root-trust authorization prompt.
	// Discovery will fail closed if the signed installer is not trusted.
    fiveProposal:=false
    if strings.TrimSpace(*configPath)!=""{
        _,selected,err:=readProposedWriteoverConfig(*configPath)
        if err!=nil{fmt.Fprintf(installError,"FI INSTALLER CONFIG FILE BLOCKED: %v\n",err);os.Exit(1)}
        fiveProposal=selected.ProducerResources.FiveProducerConfigured()
    }
    report := install.DiscoverForFreshProposal(fiveProposal)

	environmentPrerequisites :=
		install.EvaluateEnvironmentPrerequisites(
			report,
		)

	if err := report.WriteText(
		installOutput,
	); err != nil {
		os.Exit(2)
	}
	if err := environmentPrerequisites.WriteText(
		installOutput,
	); err != nil {
		os.Exit(2)
	}

	if doApply &&
		environmentPrerequisites.HasFailures() {
		os.Exit(1)
	}

	if doApply && environmentPrerequisites.HasApprovals() {
		fmt.Fprintln(installError, "FI INSTALL BLOCKED: CA template publication requires an external prerequisite repair; the installer will not request a second acceptance or modify the CA outside the whole-install plan.")
		os.Exit(1)
	}

	var deploymentConfigProposal *install.DeploymentConfigProposal
	if strings.TrimSpace(*configPath) != "" {
		if !inputs.ConfigEmpty() {
			fmt.Fprintln(
				installError,
				"\nFI INSTALLER CONFIG BLOCKED: -config cannot be combined with -receiver-address, -receiver-name, -spool-dir, -stage-dir, -state-dir, or -governed-root",
			)
			os.Exit(1)
		}

		proposal, err := install.LoadReplacementDeploymentConfigProposal(
			report,
			*configPath,
            retainedInventory,
		)
		if err != nil {
			fmt.Fprintf(
				installError,
				"\nFI INSTALLER CONFIG FILE BLOCKED: %v\n",
				err,
			)
			os.Exit(1)
		}

		pkiChoiceValue := inputs.PKIChoice
		inputs = proposal.Inputs
		inputs.PKIChoice = pkiChoiceValue
		deploymentConfigProposal = &proposal
	}
	plan := install.BuildPlanWithInputs(
		report,
		inputs,
	)

	if doApply &&
		plan.HasQuestions() {
		var err error

		inputs, err =
			promptMissingInstallInputs(
				os.Stdin,
				installOutput,
				plan,
				inputs,
			)
		if err != nil {
			fmt.Fprintf(
				installError,
				"\nFI INSTALLER INPUT FAILED: %v\n",
				err,
			)
			os.Exit(1)
		}

		plan = install.BuildPlanWithInputs(
			report,
			inputs,
		)
	}

	if doApply &&
		deploymentConfigProposal == nil &&
		!inputs.ConfigEmpty() {
		proposal, err := install.BuildManualDeploymentConfigProposal(
			report,
			inputs,
		)
		if err != nil {
			fmt.Fprintf(
				installError,
				"\nFI INSTALLER MANUAL CONFIG BLOCKED: %v\n",
				err,
			)
			os.Exit(1)
		}
		deploymentConfigProposal = &proposal
	}

	if deploymentConfigProposal != nil {
		// The complete normalized configuration participates in the ONE
		// whole-install consent, instead of requiring APPROVE-CONFIG first.
		if err := install.WriteDeploymentConfigProposal(
			installOutput,
			*deploymentConfigProposal,
		); err != nil {
			fmt.Fprintf(installError, "FI CONFIG DISPLAY FAILED: %v\n", err)
			os.Exit(1)
		}
	}

	if doApply {
		if err := install.ValidateGovernedRootsForInstall(
			inputs.GovernedRoots,
		); err != nil {
			fmt.Fprintf(
				installError,
				"\nFI INSTALLER INPUT BLOCKED: %v\n",
				err,
			)
			os.Exit(1)
		}

		inputPrerequisites :=
			install.EvaluateInputPrerequisites(
				report,
				inputs,
			)

		if err := inputPrerequisites.WriteText(
			installOutput,
		); err != nil {
			os.Exit(2)
		}

		if inputPrerequisites.HasFailures() {
			os.Exit(1)
		}
	}
	if err := plan.WriteText(installOutput); err != nil {
		os.Exit(2)
	}
	if plan.HasBlockers() {
		os.Exit(1)
	}

	if !doApply {
		if environmentPrerequisites.HasFailures() ||
			environmentPrerequisites.HasApprovals() ||
			!planOnlyDiscoveryFailuresCovered(report, plan) {
			os.Exit(1)
		}
		return
	}

	// ONE operator acceptance seals the full reviewed plan, configuration,
	// release and local scope before the first AD/PKI mutation.
	accepted, err := approveWholeInstall(
		os.Stdin, installOutput, report, plan, deploymentConfigProposal,
	)
	if err != nil {
		fmt.Fprintf(installError, "\nFI INSTALLATION NOT APPROVED: %v\n", err)
		os.Exit(1)
	}
	if err := verifyApprovedConfigUnchanged(deploymentConfigProposal); err != nil {
		fmt.Fprintf(installError, "\nFI APPROVED CONFIG DRIFT: %v\n", err)
		os.Exit(1)
	}

	approval1Required, _ :=
		install.ApprovalRequirements(
			plan,
		)

	if approval1Required {
		receiverPending, err := executeNewInstall(
			report,
			plan,
			inputs,
			accepted,
			deploymentConfigProposal,
		)
		if err != nil {
			fmt.Fprintf(
				installError,
				"\nFI INSTALL FAILED: %v\n",
				err,
			)
			os.Exit(1)
		}

		_ = receiverPending // executeNewInstall reports its own accepted final state.
		return
	}

	if install.RequiresApproval2Controller(
		plan,
	) {
		receiverPending, err := executeLocalApproval2(
			report,
			plan,
			inputs,
			accepted,
		)
		if err != nil {
			fmt.Fprintf(
				installError,
				"\nFI LOCAL REPAIR FAILED: %v\n",
				err,
			)
			os.Exit(1)
		}

		writeAcceptedFinalState(receiverPending)
		return
	}

	if err := install.ValidateServer2016Apply(report, plan); err != nil {
		fmt.Fprintf(installError, "\nFI APPLY BLOCKED: %v\n", err)
		os.Exit(1)
	}
	planHash, err := install.PlanDigest(report, plan)
	if err != nil {
		fmt.Fprintf(installError, "\nFI PLAN DIGEST FAILED: %v\n", err)
		os.Exit(1)
	}
	required1, required2 := install.ApprovalRequirements(plan)
	approvals := install.ApprovalState{
		PlanSHA256: planHash,
		Approval1Required: required1,
		Approval2Required: required2,
		Approval1Given: required1,
		Approval2Given: required2,
	}
	if _, err := install.ApplyServer2016ApprovedPlan(installOutput, report, plan, approvals); err != nil {
		fmt.Fprintf(installError, "\nFI APPLY FAILED: %v\n", err)
		os.Exit(1)
	}

	writeFinalState(false)
}

func planOnlyDiscoveryFailuresCovered(
	report install.Report,
	plan install.InstallPlan,
) bool {
	if plan.HasBlockers() || plan.HasQuestions() {
		return false
	}

	for _, check := range report.Checks {
		if check.Status != "FAIL" {
			continue
		}

		var authority string
		var target string

		switch check.Name {
		case "FICollector/FISender direct Event Log Readers membership":
			if !strings.Contains(check.Detail, "direct_member=false expected=true") {
				return false
			}
			authority = "GROUPS"
			target = plan.Identities.CollectorSender.Account + " -> Event Log Readers"

		case "FIUSNReader direct local Administrator membership":
			if !strings.Contains(check.Detail, "direct_member=false expected=true") {
				return false
			}
			authority = "GROUPS"
			target = plan.Identities.USNReader.Account + " -> Administrators"

		case "FICollector/FISender service-logon right":
			if check.Detail != "SeServiceLogonRight is missing" {
				return false
			}
			authority = "RIGHTS"
			target = plan.Identities.CollectorSender.Account

		case "FIUSNReader service-logon right":
			if check.Detail != "SeServiceLogonRight is missing" {
				return false
			}
			authority = "RIGHTS"
			target = plan.Identities.USNReader.Account

        case "FIGovernedObservationEngine direct account rights":
            account:=plan.Identities.GovernedObservation.Account
            if account==""||check.Detail!="account="+account+" rights=[]"{return false}
            authority="RIGHTS"
            target=account

        case "FIGovernedObservationEngine direct Performance Monitor Users membership":
            account:=plan.Identities.GovernedObservation.Account
            if account==""||check.Detail!="account="+account+" direct_member=false expected=true error=<nil>"{return false}
            authority="GROUPS"
            target=account+" -> Performance Monitor Users"

		case "FIObjReader release-specific rights contract":
			if !strings.Contains(check.Detail, "missing Se") &&
				!strings.Contains(check.Detail, "forbidden Se") {
				return false
			}
			authority = "RIGHTS"
			target = plan.Identities.ObjReader.Account

		default:
			return false
		}

		if strings.TrimSpace(target) == "" {
			return false
		}

		planned := false

		for _, action := range plan.Actions {
			if action.Action == "RECONCILE" &&
				action.Authority == authority &&
				action.Target == target {
				planned = true
				break
			}
		}

		if !planned {
			return false
		}
	}

	return true
}
func validateApplyPKIChoice(
	choice string,
) error {
	choice =
		strings.ToLower(
			strings.TrimSpace(
				choice,
			),
		)

	switch choice {
	case "", "enroll":
		return nil

	case "reuse", "create":
		return fmt.Errorf(
			"apply mode currently supports only -pki-choice enroll; %q remains a planning contract but has no native mutation backend yet",
			choice,
		)

	default:
		return fmt.Errorf(
			"unsupported -pki-choice %q; expected enroll for apply mode",
			choice,
		)
	}
}
func planAsks(
	plan install.InstallPlan,
	text string,
) bool {
	for _, question := range plan.Questions {
		if strings.Contains(
			question,
			text,
		) {
			return true
		}
	}

	return false
}

func promptInstallValue(
	scanner *bufio.Scanner,
	writer io.Writer,
	label string,
) (string, error) {
	if scanner == nil {
		return "", fmt.Errorf(
			"installer input scanner is unavailable",
		)
	}
	if writer == nil {
		return "", fmt.Errorf(
			"installer output writer is unavailable",
		)
	}

	fmt.Fprint(
		writer,
		label,
	)

	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", err
		}

		return "", fmt.Errorf(
			"interactive installer input ended while reading %s",
			strings.TrimSpace(
				label,
			),
		)
	}

	return strings.TrimSpace(
		scanner.Text(),
	), nil
}

func promptRequiredInstallValue(
	scanner *bufio.Scanner,
	writer io.Writer,
	label string,
) (string, error) {
	for {
		value, err :=
			promptInstallValue(
				scanner,
				writer,
				label,
			)
		if err != nil {
			return "", err
		}

		if value != "" {
			return value, nil
		}

		fmt.Fprintln(
			writer,
			"Value is required.",
		)
	}
}

func promptPKIChoice(
	scanner *bufio.Scanner,
	writer io.Writer,
) (string, error) {
	for {
		value, err :=
			promptInstallValue(
				scanner,
				writer,
				"PKI path [enroll]: ",
			)
		if err != nil {
			return "", err
		}

		if value == "" {
			return "enroll", nil
		}

		if strings.EqualFold(
			value,
			"enroll",
		) {
			return "enroll", nil
		}

		fmt.Fprintln(
			writer,
			"Current native FI installer supports only enroll.",
		)
	}
}
func promptMissingInstallInputs(
	reader io.Reader,
	writer io.Writer,
	plan install.InstallPlan,
	inputs install.PlanInputs,
) (install.PlanInputs, error) {
	if reader == nil {
		return inputs, fmt.Errorf(
			"installer input is unavailable",
		)
	}
	if writer == nil {
		return inputs, fmt.Errorf(
			"installer output is unavailable",
		)
	}

	scanner :=
		bufio.NewScanner(
			reader,
		)

	fmt.Fprintln(
		writer,
		"",
	)
	fmt.Fprintln(
		writer,
		"============================================================",
	)
	fmt.Fprintln(
		writer,
		"FI WINDOWS INSTALLER - REQUIRED DEPLOYMENT INPUT",
	)
	fmt.Fprintln(
		writer,
		"============================================================",
	)

	var err error

	if planAsks(
		plan,
		"receiver address",
	) && strings.TrimSpace(
		inputs.ReceiverAddress,
	) == "" {
		inputs.ReceiverAddress, err =
			promptRequiredInstallValue(
				scanner,
				writer,
				"FI receiver address: ",
			)
		if err != nil {
			return inputs, err
		}
	}

	if planAsks(
		plan,
		"receiver DNS/name",
	) && strings.TrimSpace(
		inputs.ReceiverName,
	) == "" {
		inputs.ReceiverName, err =
			promptRequiredInstallValue(
				scanner,
				writer,
				"FI receiver DNS/name: ",
			)
		if err != nil {
			return inputs, err
		}
	}

	if planAsks(
		plan,
		"spool location",
	) && strings.TrimSpace(
		inputs.SpoolDir,
	) == "" {
		inputs.SpoolDir, err =
			promptRequiredInstallValue(
				scanner,
				writer,
				"FI spool directory: ",
			)
		if err != nil {
			return inputs, err
		}
	}

	if planAsks(
		plan,
		"governed root",
	) && len(
		inputs.GovernedRoots,
	) == 0 {
		first, promptErr :=
			promptRequiredInstallValue(
				scanner,
				writer,
				"Governed root: ",
			)
		if promptErr != nil {
			return inputs, promptErr
		}

		inputs.GovernedRoots =
			append(
				inputs.GovernedRoots,
				first,
			)

		for {
			additional, promptErr :=
				promptInstallValue(
					scanner,
					writer,
					"Additional governed root [blank to finish]: ",
				)
			if promptErr != nil {
				return inputs, promptErr
			}

			if additional == "" {
				break
			}

			inputs.GovernedRoots =
				append(
					inputs.GovernedRoots,
					additional,
				)
		}
	}

	if planAsks(
		plan,
		"PKI path",
	) && strings.TrimSpace(
		inputs.PKIChoice,
	) == "" {
		inputs.PKIChoice, err =
			promptPKIChoice(
				scanner,
				writer,
			)
		if err != nil {
			return inputs, err
		}
	}

	return inputs, nil
}
func executeNewInstall(
	report install.Report,
	plan install.InstallPlan,
	inputs install.PlanInputs,
	accepted wholeInstallAcceptance,
	proposal *install.DeploymentConfigProposal,
) (bool, error) {
	approval1Required, _ := install.ApprovalRequirements(
		plan,
	)
	if !approval1Required {
		return false, fmt.Errorf(
			"install plan does not contain an Approval 1 AD/PKI boundary",
		)
	}

	approval1, err := sealedBoundary(report, plan, 1)
	if err != nil {
		return false, fmt.Errorf(
			"AD / PKI phase authorization failed: %w",
			err,
		)
	}

	approval1Result, err := install.ExecuteServer2016Approval1Controller(
		installOutput,
		report,
		plan,
		inputs,
		approval1,
	)
	if err != nil {
		return false, err
	}

    if inputs.CRLAPI.AutomaticCertificate(){
        resolved,err:=install.ResolveApprovedCRLAPIInputs(inputs,approval1Result)
        if err!=nil{return false,err}
        if err:=accepted.bindDerivedCRLCertificate(inputs,resolved);err!=nil{return false,err}
        inputs=resolved
        fmt.Fprintf(installOutput,"FI CRL PKI HANDOFF: PASS certificate=%s bind=%s backend=%s\n",inputs.CRLAPI.ServerCertificateSHA256,inputs.CRLAPI.Bind,inputs.CRLAPI.BackendAddress)
    }

	// The approved SCM/runtime plan is unchanged when the peer is offline.
	// Only explicit TCP refusal after local PKI validation can defer the
	// remote authentication probe. A TLS or trust failure remains fatal.
	receiverProbe, err := install.ProbeApproval1ReceiverActivation(approval1Result, inputs)
	receiverPending, err := reportReceiverActivation(receiverProbe,err)
	if err != nil {
		return false, fmt.Errorf("receiver mTLS activation failed after PKI: %w", err)
	}

	fmt.Fprintln(
		installOutput,
		"",
	)
	if err := approval1Result.Rediscovered.WriteText(
		installOutput,
	); err != nil {
		return false, err
	}
	if err := approval1Result.Approval2Plan.WriteText(
		installOutput,
	); err != nil {
		return false, err
	}

	if !approval1Result.Approval2Required {
		writeFinalState(receiverPending)
		return receiverPending, nil
	}

	if err := verifyApprovedConfigUnchanged(proposal); err != nil {
		return false, err
	}
	if err := accepted.verifyPostPKIPlan(approval1Result.Approval2Plan); err != nil {
		return false, err
	}
	approval2, err := sealedBoundary(
		approval1Result.Rediscovered,
		approval1Result.Approval2Plan,
		2,
	)
	if err != nil {
		return false, fmt.Errorf(
			"Local installation phase authorization failed: %w",
			err,
		)
	}

	if !strings.EqualFold(
		approval2.BoundarySHA256,
		approval1Result.Approval2SHA256,
	) {
		return false, fmt.Errorf(
			"Local installation plan digest=%s differs from authenticated AD/PKI handoff digest=%s",
			approval2.BoundarySHA256,
			approval1Result.Approval2SHA256,
		)
	}

	_, err = install.ExecuteServer2016Approval2Controller(
		installOutput,
		approval1Result,
		inputs,
		approval2,
	)
	if err==nil {writeAcceptedFinalState(receiverPending)}
	return receiverPending, err
}

func executeLocalApproval2(
	report install.Report,
	plan install.InstallPlan,
	inputs install.PlanInputs,
	accepted wholeInstallAcceptance,
) (bool, error) {
	approval1Required, approval2Required :=
		install.ApprovalRequirements(
			plan,
		)

	if approval1Required {
		return false, fmt.Errorf(
			"local repair path refuses a plan containing Approval 1 AD/PKI mutations",
		)
	}

	if !approval2Required {
		return false, fmt.Errorf(
			"local repair path requires at least one Approval 2 mutation",
		)
	}

	if !install.RequiresApproval2Controller(
		plan,
	) {
		return false, fmt.Errorf(
			"plan does not require the local Approval 2 repair controller",
		)
	}

	fmt.Fprintln(
		installOutput,
		"",
	)
	fmt.Fprintln(
		installOutput,
		"AD / PKI: NO CHANGES REQUIRED - authoritative discovery confirms existing identity and certificates.",
	)

	receiverPending := false
	if install.RequiresReceiverActivation(plan) {
		fmt.Fprintln(installOutput, "RECEIVER mTLS ACTIVATION CHECK")
		probe, probeErr := install.ProbeInstalledReceiverActivation(report)
		var err error
		receiverPending, err = reportReceiverActivation(probe,probeErr)
		if err != nil {
			return false, fmt.Errorf("receiver mTLS activation failed: %w", err)
		}
	}

	if err := accepted.verifyPostPKIPlan(plan); err != nil {
		return false, err
	}
	approval2, err := sealedBoundary(report, plan, 2)
	if err != nil {
		return false, fmt.Errorf(
			"Local installation phase authorization failed: %w",
			err,
		)
	}

	_, err =
		install.ExecuteServer2016LocalApproval2Controller(
			installOutput,
			report,
			plan,
			inputs,
			approval2,
		)

	return receiverPending, err
}

func reportReceiverActivation(result install.ReceiverActivationResult,err error)(bool,error){
 if err==nil{
  writeReceiverActivationPass(result)
  return false,nil
 }
 if !errors.Is(err,install.ErrReceiverActivationOffline){return false,err}
 fmt.Fprintf(installOutput,"RECEIVER mTLS RESULT: PENDING (%v)\n",err)
 fmt.Fprintln(installOutput,"Local PKI prerequisites passed; remote authentication is not yet verified. FISender remains Automatic/Running in the approved service plan.")
 return true,nil
}

func writeReceiverActivationPass(result install.ReceiverActivationResult) {
	fmt.Fprintln(installOutput, "RESULT: PASS")
	fmt.Fprintf(installOutput, "TLS: %s / %s\n", result.TLSVersion, result.CipherSuite)
	fmt.Fprintf(installOutput, "Receiver certificate SHA256: %s\n", result.PeerCertificateSHA256)
	fmt.Fprintln(installOutput, "No FI payload was transmitted by the activation probe.")
}

func writeFinalState(receiverPending bool) {
	post := install.Discover()
	postPlan := install.BuildPlan(post)
	if receiverPending {
		var err error
		post, err = install.NormalizeReceiverPendingReport(post)
		if err != nil {
			fmt.Fprintf(
				installError,
				"\nFI RECEIVER-PENDING FINAL STATE INVALID: %v\n",
				err,
			)
			os.Exit(1)
		}
		postPlan, err = install.BuildReceiverPendingPlan(post)
		if err != nil {
			fmt.Fprintf(
				installError,
				"\nFI RECEIVER-PENDING FINAL PLAN INVALID: %v\n",
				err,
			)
			os.Exit(1)
		}
	}

	fmt.Fprintln(installOutput, "")
	if err := post.WriteText(installOutput); err != nil {
		os.Exit(2)
	}
	if err := postPlan.WriteText(installOutput); err != nil {
		os.Exit(2)
	}
	if post.HasFailures() ||
		postPlan.HasBlockers() ||
		postPlan.HasQuestions() ||
		planHasMutation(postPlan) {
		os.Exit(1)
	}

	writeAcceptedFinalState(receiverPending)
}

// The controller already proved configuration convergence; only sample live
// runtime here, without another complete discovery or rebuilt plan.
func writeAcceptedFinalState(receiverPending bool) {
	// The desired-state plan can converge while runtime services are lost
	// immediately afterward. A full installation is not accepted on a prior
	// discovery snapshot: prove every approved SCM process is Running,
	// Automatic and executing the sealed FI images for the final window.
	// This gate is read-only and must run AFTER all installer mutations and
	// AFTER the last post-install discovery, immediately before PASS.
	// Peer unavailability must never waive the final service stability gate.
	if err := install.VerifyFinalFIServiceStability(); err != nil {
		fmt.Fprintf(installError, "\nFI INSTALLER FINAL RUNTIME FAIL: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintln(installOutput, "FI INSTALLER FINAL RUNTIME STABILITY: PASS")

	if receiverPending {
		fmt.Fprintln(
			installOutput,
			"FI INSTALLER RESULT: PASS_WITH_RECEIVER_PENDING",
		)
		fmt.Fprintln(
			installOutput,
			"All required FI services are installed and stable, including FISender Automatic/Running. Remote mTLS and native delivery acceptance are pending; local custody continues within approved limits.",
		)
		return
	}
	fmt.Fprintln(installOutput, "FI INSTALLER RESULT: PASS")
}

func planHasMutation(
	plan install.InstallPlan,
) bool {
	for _, action := range plan.Actions {
		if action.Action == "CREATE" ||
			action.Action == "RECONCILE" {
			return true
		}
	}
	return false
}
