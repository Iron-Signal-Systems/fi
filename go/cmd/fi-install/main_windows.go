// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
	"bufio"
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

	flag.Parse()

	doApply :=
		*apply &&
			!*planOnly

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
	report := install.Discover()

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

		proposal, err := install.LoadDeploymentConfigProposal(
			report,
			*configPath,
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
				"\nFI APPROVAL-1/2 INSTALL FAILED: %v\n",
				err,
			)
			os.Exit(1)
		}

		writeFinalState(receiverPending)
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

		writeFinalState(receiverPending)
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
			"Approval 1 failed: %w",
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

	// No second decision prompt. An unreachable receiver stops safely;
	// the approved sender plan must not change without operator acceptance.
	receiverProbe, err := install.ProbeApproval1ReceiverActivation(approval1Result, inputs)
	if err != nil {
		return false, fmt.Errorf("receiver mTLS activation failed after PKI: %w", err)
	}
	writeReceiverActivationPass(receiverProbe)
	receiverPending := false
	if err != nil {
		return false, err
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
			"Approval 2 failed: %w",
			err,
		)
	}

	if !strings.EqualFold(
		approval2.BoundarySHA256,
		approval1Result.Approval2SHA256,
	) {
		return false, fmt.Errorf(
			"Approval 2 digest=%s does not match Approval 1 sealed digest=%s",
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
		"Approval 1: NOT REQUIRED - authoritative discovery contains no AD/PKI mutations.",
	)

	receiverPending := false
	if install.RequiresReceiverActivation(plan) {
		_, err := install.ProbeInstalledReceiverActivation(report)
		selectedPending := false
		if err != nil {
			return false, err
		}
		if selectedPending {
			plan, inputs, err =
				install.RebuildInstalledApproval2ForReceiverPending(
					report,
					inputs,
				)
			if err != nil {
				return false, err
			}
			receiverPending = true

			fmt.Fprintln(installOutput, "RECEIVER ACTIVATION RESULT: PENDING")
			fmt.Fprintln(installOutput, "Approval 2 has been rebuilt so the installed FISender will converge to Manual/Stopped; all other approved FI local state may converge normally.")
			if err := plan.WriteText(installOutput); err != nil {
				return false, err
			}
			if plan.HasBlockers() {
				return false, fmt.Errorf(
					"receiver-pending local repair plan contains blockers",
				)
			}
			if plan.HasQuestions() {
				return false, fmt.Errorf(
					"receiver-pending local repair plan contains unanswered questions",
				)
			}

			approval1Pending, approval2Pending :=
				install.ApprovalRequirements(
					plan,
				)
			if approval1Pending {
				return false, fmt.Errorf(
					"receiver-pending local repair unexpectedly requires Approval 1",
				)
			}
			if !approval2Pending {
				return true, nil
			}
			if !install.RequiresApproval2Controller(
				plan,
			) {
				return false, fmt.Errorf(
					"receiver-pending plan does not require the local Approval 2 repair controller",
				)
			}
		}
	}

	if err := accepted.verifyPostPKIPlan(plan); err != nil {
		return false, err
	}
	approval2, err := sealedBoundary(report, plan, 2)
	if err != nil {
		return false, fmt.Errorf(
			"Approval 2 failed: %w",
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

func resolveApproval1ReceiverActivation(
	result install.Approval1ControllerResult,
	inputs install.PlanInputs,
) (install.Approval1ControllerResult, install.PlanInputs, bool, error) {
	for {
		fmt.Fprintln(installOutput, "")
		fmt.Fprintln(installOutput, "============================================================")
		fmt.Fprintln(installOutput, "FI WINDOWS INSTALLER - RECEIVER mTLS ACTIVATION CHECK")
		fmt.Fprintln(installOutput, "============================================================")
		fmt.Fprintf(installOutput, "Receiver: %s (%s)\n", inputs.ReceiverName, inputs.ReceiverAddress)
		fmt.Fprintln(installOutput, "Probe behavior: authenticated TLS handshake only; no FI payload is transmitted.")

		probe, err := install.ProbeApproval1ReceiverActivation(result, inputs)
		if err == nil {
			writeReceiverActivationPass(probe)
			return result, inputs, false, nil
		}

		fmt.Fprintf(installOutput, "RESULT: FAIL\nReason: %v\n", err)
		choice, choiceErr := promptReceiverActivationFailure(
			os.Stdin,
			installOutput,
			"Install with Receiver Pending",
		)
		if choiceErr != nil {
			return result, inputs, false, choiceErr
		}
		switch choice {
		case "abort":
			return result, inputs, false, fmt.Errorf(
				"receiver mTLS activation failed; operator selected Abort: %w",
				err,
			)
		case "retry":
			continue
		case "pending":
			pendingResult, pendingInputs, rebuildErr :=
				install.RebuildApproval2ForReceiverPending(result, inputs)
			if rebuildErr != nil {
				return result, inputs, false, rebuildErr
			}
			fmt.Fprintln(installOutput, "RECEIVER ACTIVATION RESULT: PENDING")
			fmt.Fprintln(installOutput, "Approval 2 has been re-sealed so FISender will be installed Manual/Stopped; all other approved FI local state may converge normally.")
			return pendingResult, pendingInputs, true, nil
		}
	}
}

func resolveInstalledReceiverActivation(
	report install.Report,
) (bool, error) {
	for {
		fmt.Fprintln(installOutput, "")
		fmt.Fprintln(installOutput, "============================================================")
		fmt.Fprintln(installOutput, "FI WINDOWS INSTALLER - RECEIVER mTLS ACTIVATION CHECK")
		fmt.Fprintln(installOutput, "============================================================")
		fmt.Fprintf(installOutput, "Receiver: %s (%s)\n", report.Config.ReceiverName, report.Config.ReceiverAddress)
		fmt.Fprintln(installOutput, "Probe behavior: authenticated TLS handshake only; no FI payload is transmitted.")

		probe, err := install.ProbeInstalledReceiverActivation(report)
		if err == nil {
			writeReceiverActivationPass(probe)
			return false, nil
		}

		fmt.Fprintf(installOutput, "RESULT: FAIL\nReason: %v\n", err)
		choice, choiceErr := promptReceiverActivationFailure(
			os.Stdin,
			installOutput,
			"Install/keep Receiver Pending (FISender Manual/Stopped)",
		)
		if choiceErr != nil {
			return false, choiceErr
		}
		switch choice {
		case "abort":
			return false, fmt.Errorf(
				"receiver mTLS activation failed; operator selected Abort: %w",
				err,
			)
		case "retry":
			continue
		case "pending":
			return true, nil
		}
	}
}

func promptReceiverActivationFailure(
	reader io.Reader,
	writer io.Writer,
	pendingLabel string,
) (string, error) {
	if reader == nil || writer == nil {
		return "", fmt.Errorf("receiver activation choice requires input and output")
	}
	fmt.Fprintln(writer, "")
	fmt.Fprintln(writer, "Receiver activation did not succeed.")
	fmt.Fprintln(writer, "[A] Abort")
	fmt.Fprintln(writer, "[R] Retry")
	fmt.Fprintf(writer, "[P] %s\n> ", pendingLabel)

	scanner := bufio.NewScanner(reader)
	if !scanner.Scan() {
		if scanner.Err() != nil {
			return "", fmt.Errorf("read receiver activation choice: %w", scanner.Err())
		}
		return "", fmt.Errorf("receiver activation choice was not provided")
	}
	switch strings.ToLower(strings.TrimSpace(scanner.Text())) {
	case "a", "abort":
		return "abort", nil
	case "r", "retry":
		return "retry", nil
	case "p", "pending":
		return "pending", nil
	default:
		return "", fmt.Errorf("receiver activation choice must be A, R, or P")
	}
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

	if receiverPending {
		fmt.Fprintln(
			installOutput,
			"FI INSTALLER RESULT: PASS_WITH_RECEIVER_PENDING",
		)
		fmt.Fprintln(
			installOutput,
			"FISender is installed but intentionally Manual/Stopped. Correct the receiver, rerun fi-install, and the receiver activation probe must pass before FISender is enabled.",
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
