// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

type Approval2ControllerResult struct {
	Applied           []AppliedMutation
	Approval          ApprovalBoundaryState
	PostPlan          InstallPlan
	RecordPath        string
	RecordSHA256      string
	Rediscovered      Report
	RollbackAttempted bool
	RollbackErrors    []string
	TransactionID     string
}

type approval2ControllerBackend interface {
	ApplyLocalIdentities(
		report Report,
		plan InstallPlan,
	) (func() error, error)

	ApplyTransportTrust(
		report Report,
		plan InstallPlan,
		handoff approval1PKIHandoff,
		transactionID string,
	) (func() error, error)

	BuildPlan(
		report Report,
		inputs PlanInputs,
		handoff approval1PKIHandoff,
	) InstallPlan

	Rediscover() Report
}

type approval2ExtendedControllerBackend interface {
	approval2ControllerBackend

	ApplyOperationalConfig(
		report Report,
		plan InstallPlan,
		inputs PlanInputs,
		handoff approval1PKIHandoff,
		transactionID string,
	) (func() error, error)

	ApplyRemainingLocal(
		report Report,
		plan InstallPlan,
		transactionID string,
	) ([]approval2ControllerStep, []AppliedMutation, error)
}

type approval2ControllerStep struct {
	commit   func() error
	name     string
	rollback func() error
}

func approval2RuntimeSnapshotFromReport(
	report Report,
) ([]serviceRuntimeSnapshot, error) {
	snapshots := make(
		[]serviceRuntimeSnapshot,
		0,
		len(report.Services),
	)

	seen := make(
		map[string]struct{},
		len(report.Services),
	)

	for _, state := range report.Services {
		name :=
			strings.TrimSpace(
				state.Name,
			)

		if name == "" {
			return nil, errors.New(
				"service runtime snapshot contains an empty service name",
			)
		}

		key :=
			strings.ToLower(
				name,
			)

		if _, found :=
			seen[key]; found {
			return nil, fmt.Errorf(
				"service runtime snapshot contains duplicate service %s",
				name,
			)
		}

		seen[key] =
			struct{}{}

		switch state.Presence {
		case presenceAbsent:
			continue

		case presencePresent:

		default:
			return nil, fmt.Errorf(
				"service %s presence=%s cannot be used as an Approval 2 rollback runtime snapshot",
				name,
				state.Presence,
			)
		}

		snapshot :=
			serviceRuntimeSnapshot{
				Name: name,
			}

		switch state.State {
		case "Running":
			snapshot.WasRunning =
				true

		case "Stopped":
			snapshot.WasRunning =
				false

		default:
			return nil, fmt.Errorf(
				"service %s runtime state=%s is not stable enough for Approval 2 rollback capture",
				name,
				state.State,
			)
		}

		snapshots = append(
			snapshots,
			snapshot,
		)
	}

	return snapshots, nil
}

func rollbackApproval2ControllerSteps(
	steps []approval2ControllerStep,
	restoreRuntime func() error,
) []string {
	found := make(
		[]string,
		0,
		len(steps)+1,
	)

	for index := len(steps) - 1; index >= 0; index-- {
		step :=
			steps[index]

		if step.rollback == nil {
			continue
		}

		if err := step.rollback(); err != nil {
			found = append(
				found,
				step.name+
					": "+
					err.Error(),
			)
		}
	}

	if restoreRuntime != nil {
		if err := restoreRuntime(); err != nil {
			found = append(
				found,
				"RUNTIME SNAPSHOT: "+
					err.Error(),
			)
		}
	}

	return found
}

// executeApproval2ControllerWithBackend is deliberately separate from the
// legacy one-plan ApplyServer2016ApprovedPlan path. The Approval-2 controller
// consumes only the exact post-Approval-1 report, plan, typed PKI handoff, and
// Approval-2 digest established by Approval 1.
//
// Before the first local mutation it performs an authoritative rediscovery,
// rebuilds the local plan, and requires the Approval-2 digest to remain exact.
// All successful local mutation steps remain rollback-owned until final
// authoritative discovery proves complete convergence.
func executeApproval2ControllerWithBackend(
	writer io.Writer,
	approval1 Approval1ControllerResult,
	inputs PlanInputs,
	approval ApprovalBoundaryState,
	backend approval2ControllerBackend,
) (Approval2ControllerResult, error) {
	if writer == nil {
		return Approval2ControllerResult{}, errors.New(
			"Approval 2 controller output writer is required",
		)
	}

	if backend == nil {
		return Approval2ControllerResult{}, errors.New(
			"Approval 2 controller backend is required",
		)
	}

	if !approval1.OldPlanInvalidated {
		return Approval2ControllerResult{}, errors.New(
			"Approval 2 requires a completed Approval 1 result that invalidated the pre-Approval-1 plan",
		)
	}

	if !approval1.Approval2Required {
		return Approval2ControllerResult{}, errors.New(
			"Approval 1 result does not require Approval 2",
		)
	}

	if strings.TrimSpace(
		approval1.Approval2SHA256,
	) == "" {
		return Approval2ControllerResult{}, errors.New(
			"Approval 1 result does not contain the sealed Approval 2 digest",
		)
	}

	if err := validateApproval2ControllerPlan(
		approval1.Rediscovered,
		approval1.Approval2Plan,
		approval1.PKI.Handoff,
	); err != nil {
		return Approval2ControllerResult{}, fmt.Errorf(
			"sealed post-Approval-1 plan is not eligible for Approval 2: %w",
			err,
		)
	}

	if err := validateApproval2BackendCoverage(
		approval1.Rediscovered,
		approval1.Approval2Plan,
		approval1.PKI.Handoff,
		backend,
	); err != nil {
		return Approval2ControllerResult{}, err
	}

	if err := validateApprovalBoundaryState(
		approval1.Rediscovered,
		approval1.Approval2Plan,
		approval,
		approvalBoundaryLocal,
	); err != nil {
		return Approval2ControllerResult{}, err
	}

	if !strings.EqualFold(
		approval.BoundarySHA256,
		approval1.Approval2SHA256,
	) {
		return Approval2ControllerResult{}, fmt.Errorf(
			"Approval 2 digest does not match the digest sealed by Approval 1: approval1=%s approval2=%s",
			approval1.Approval2SHA256,
			approval.BoundarySHA256,
		)
	}

    progress:=newInstallerProgress(writer,10*time.Second)
    defer progress.close()
    writer=progress
    if native,ok:=backend.(*server2016Approval2Backend);ok{
        native.progress=progress
        defer func(){native.progress=nil}()
    }

	result := Approval2ControllerResult{
		Approval:       approval,
		Applied:        make([]AppliedMutation, 0),
		RollbackErrors: make([]string, 0),
	}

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
		"FI WINDOWS INSTALLER - PHASE 2: LOCAL SYSTEM",
	)
	fmt.Fprintln(
		writer,
		"============================================================",
	)
	fmt.Fprintf(
		writer,
		"Validated Phase 2 SHA256: %s\n",
		approval.BoundarySHA256,
	)
	fmt.Fprintln(
		writer,
		"PRE-MUTATION REDISCOVERY: authoritative local state must still match the sealed Approval 2 digest",
	)

    finishDiscovery:=progress.begin("Pre-mutation rediscovery and approval digest")
	current := backend.Rediscover()

	currentPlan := backend.BuildPlan(
		current,
		inputs,
		approval1.PKI.Handoff,
	)

	if err := validateApproval2ControllerPlan(
		current,
		currentPlan,
		approval1.PKI.Handoff,
	); err != nil {
		return result, fmt.Errorf(
			"Approval 2 pre-mutation rediscovery failed validation: %w",
			err,
		)
	}

	if err := validateApproval2BackendCoverage(
		current,
		currentPlan,
		approval1.PKI.Handoff,
		backend,
	); err != nil {
		return result, err
	}

	currentDigest, err := ApprovalBoundaryDigest(
		current,
		currentPlan,
		approvalBoundaryLocal,
	)
	if err != nil {
		return result, err
	}

	if !strings.EqualFold(
		currentDigest,
		approval.BoundarySHA256,
	) ||
		!strings.EqualFold(
			currentDigest,
			approval1.Approval2SHA256,
		) {
		return result, fmt.Errorf(
			"state changed after Approval 2; sealed SHA256=%s approved SHA256=%s revalidated SHA256=%s; no mutation was performed",
			approval1.Approval2SHA256,
			approval.BoundarySHA256,
			currentDigest,
		)
	}

    finishDiscovery(nil)
	runtimeRollbackRequired :=
		planHasMutationAuthority(
			currentPlan,
			"PACKAGE",
		) ||
			planHasMutationAuthority(
				currentPlan,
				"SCM",
			) ||
			planHasMutationAuthority(
				currentPlan,
				"RUNTIME",
			)

	runtimeSnapshot :=
		make(
			[]serviceRuntimeSnapshot,
			0,
		)

	if runtimeRollbackRequired {
		runtimeSnapshot, err =
			approval2RuntimeSnapshotFromReport(
				current,
			)
		if err != nil {
			return result, fmt.Errorf(
				"capture Approval 2 pre-mutation service runtime state: %w",
				err,
			)
		}
	}

	runtimeMutationAttempted :=
		false

	startedAt := time.Now().UTC()

	result.TransactionID = startedAt.Format(
		"20060102T150405.000000000Z",
	)

	steps := make(
		[]approval2ControllerStep,
		0,
		12,
	)

	rollbackAll := func(
		cause error,
	) (
		Approval2ControllerResult,
		error,
	) {
		result.RollbackAttempted =
			len(steps) != 0 ||
				runtimeMutationAttempted

		var restoreRuntime func() error

		if runtimeMutationAttempted &&
			len(runtimeSnapshot) != 0 {
			restoreRuntime =
				func() error {
					return restoreApproval2FIServicesFromSnapshot(
						runtimeSnapshot,
					)
				}
		}

		// Windows audit policy and SACL mutations are approved durable host
		// prerequisites, not FI-owned reversible configuration. Report this
		// clearly even when another Approval 2 step is the failing step.
		if planHasMutationAuthority(currentPlan, "WINDOWS AUDIT") ||
			planHasMutationAuthority(currentPlan, "WINDOWS SACL") {
			cause = fmt.Errorf("%w; approved Windows audit/SACL prerequisites may remain active after rollback; rediscovery and renewed Approval 2 will reconcile them on retry", cause)
		}

        progress.abortActive()
        finishRollback:=progress.begin("Rollback transaction-owned local state")
		result.RollbackErrors =
			rollbackApproval2ControllerSteps(
				steps,
				restoreRuntime,
			)

        if len(result.RollbackErrors)>0{finishRollback(errors.New("rollback errors"))}else{finishRollback(nil)}
		if len(result.RollbackErrors) == 0 {
			return result, cause
		}

		return result, fmt.Errorf(
			"%w; Approval 2 rollback errors: %s",
			cause,
			strings.Join(
				result.RollbackErrors,
				"; ",
			),
		)
	}

	if planHasMutationAuthority(
		currentPlan,
		"LOCAL ID",
	) {
		fmt.Fprintln(
			writer,
			"APPLY LOCAL ID: install exact approved FI gMSAs into the native local Netlogon store",
		)

        finish:=progress.begin("Local managed service accounts")
		rollback, err := backend.ApplyLocalIdentities(
			current,
			currentPlan,
		)
        finish(err)
		if err != nil {
			return rollbackAll(
				fmt.Errorf(
					"Approval 2 LOCAL ID transaction failed: %w",
					err,
				),
			)
		}

		steps = append(
			steps,
			approval2ControllerStep{
				name:     "LOCAL ID",
				rollback: rollback,
			},
		)

		result.Applied = append(
			result.Applied,
			AppliedMutation{
				Authority: "LOCAL ID",
				Target:    "FI managed service accounts",
			},
		)
	}

	extended, _ := backend.(approval2ExtendedControllerBackend)

	if approval2OperationalConfigRequired(
		current,
		currentPlan,
	) {
		fmt.Fprintln(
			writer,
			"APPLY CONFIG: create exact approved FI operational configuration and FI-owned directory roots",
		)

        finish:=progress.begin("Operational configuration and FI-owned storage roots")
		rollback, err := extended.ApplyOperationalConfig(
			current,
			currentPlan,
			inputs,
			approval1.PKI.Handoff,
			result.TransactionID,
		)
        finish(err)
		if err != nil {
			return rollbackAll(
				fmt.Errorf(
					"Approval 2 operational CONFIG transaction failed: %w",
					err,
				),
			)
		}

		steps = append(
			steps,
			approval2ControllerStep{
				name:     "CONFIG operational",
				rollback: rollback,
			},
		)

		result.Applied = append(
			result.Applied,
			AppliedMutation{
				Authority: "CONFIG",
				Target:    "FI operational configuration",
			},
		)
	}

	if approval2TransportConfigRequired(
		current,
		currentPlan,
		approval1.PKI.Handoff,
	) {
		if retainedTransportCRLMigrationRequired(
			current,
		) {
			fmt.Fprintln(
				writer,
				"APPLY CONFIG: migrate retained validated CRL into dedicated activation namespace and atomically update transport trust",
			)
		} else {
			fmt.Fprintln(
				writer,
				"APPLY CONFIG: bind the exact Approval 1 transport PKI handoff to local FI trust",
			)
		}

        finish:=progress.begin("Transport PKI trust and CRL")
		rollback, err := backend.ApplyTransportTrust(
			current,
			currentPlan,
			approval1.PKI.Handoff,
			result.TransactionID,
		)
        finish(err)
		if err != nil {
			return rollbackAll(
				fmt.Errorf(
					"Approval 2 transport-trust CONFIG transaction failed: %w",
					err,
				),
			)
		}

		steps = append(
			steps,
			approval2ControllerStep{
				name:     "CONFIG transport trust",
				rollback: rollback,
			},
		)

		result.Applied = append(
			result.Applied,
			AppliedMutation{
				Authority: "CONFIG",
				Target:    "FI transport trust",
			},
		)
	}

	if planHasMutationAuthority(currentPlan, "WINDOWS AUDIT") ||
		planHasMutationAuthority(currentPlan, "WINDOWS SACL") {
		fmt.Fprintln(writer, "APPROVED PERSISTENT WINDOWS SECURITY: audit policy and governed-root SACL changes remain on the host even if later FI installation steps fail; rerunning fi-install re-evaluates any remaining requirements.")
	}

	if approval2RemainingLocalRequired(
		currentPlan,
	) {
		fmt.Fprintln(
			writer,
			"APPLY LOCAL SYSTEM: release trust, package, rights, groups, services, ACLs, and runtime in rollback-safe order",
		)

		runtimeMutationAttempted =
			runtimeRollbackRequired

        finish:=progress.begin("Apply local system transaction")
		additionalSteps, applied, err :=
			extended.ApplyRemainingLocal(
				current,
				currentPlan,
				result.TransactionID,
			)
        finish(err)
		if err != nil {
			return rollbackAll(
				fmt.Errorf(
					"Approval 2 local-system transaction failed: %w",
					err,
				),
			)
		}

		steps = append(
			steps,
			additionalSteps...,
		)
		result.Applied = append(
			result.Applied,
			applied...,
		)
	}

	fmt.Fprintln(
		writer,
		"POST-APPROVAL-2 REDISCOVERY: prove the complete local installation converged",
	)

    finishPost:=progress.begin("Post-mutation rediscovery and convergence verification")
	post := backend.Rediscover()

	if inputs.ReceiverPending {
		var err error
		post, err = NormalizeReceiverPendingReport(post)
		if err != nil {
			return rollbackAll(
				fmt.Errorf(
					"receiver-pending post-Approval-2 state is invalid: %w",
					err,
				),
			)
		}
	}

	postPlan := backend.BuildPlan(
		post,
		inputs,
		approval1.PKI.Handoff,
	)
	if inputs.ReceiverPending {
		postPlan = NormalizeReceiverPendingPlan(postPlan)
	}

	result.Rediscovered = post
	result.PostPlan = postPlan

	if post.HasFailures() {
		// The persistent install record retains the complete check set.
		// Emit the actual failures to the operator transcript *before*
		// rollback so the failure is actionable without guessing.
		for _, check := range post.Checks {
			if check.Status != checkFail {
				continue
			}
			fmt.Fprintf(writer,
				"POST-APPROVAL-2 DISCOVERY FAIL: %s: %s\n",
				check.Name, check.Detail,
			)
		}
		return rollbackAll(
			errors.New(
				"post-Approval-2 discovery contains failures (see individual check failures above and install record)",
			),
		)
	}

	if postPlan.HasBlockers() {
		for _, action := range postPlan.Actions {
			if action.Action == planActionBlocked {
				fmt.Fprintf(writer, "POST-APPROVAL-2 PLAN BLOCKED: %s / %s: %s\n", action.Authority, action.Target, action.Detail)
			}
		}
		return rollbackAll(
			errors.New(
				"post-Approval-2 plan contains blockers",
			),
		)
	}

	if postPlan.HasQuestions() {
		return rollbackAll(
			errors.New(
				"post-Approval-2 plan contains unanswered questions",
			),
		)
	}

	if hasApprovalBoundaryMutation(
		postPlan,
		approvalBoundaryLocal,
	) {
		return rollbackAll(
			errors.New(
				"post-Approval-2 rediscovery still contains local mutations; Approval 2 did not converge",
			),
		)
	}

	if hasApprovalBoundaryMutation(
		postPlan,
		approvalBoundaryInfrastructure,
	) {
		return rollbackAll(
			errors.New(
				"post-Approval-2 rediscovery unexpectedly contains Approval 1 mutations",
			),
		)
	}

    finishPost(nil)
	for _, step := range steps {
		if step.commit == nil {
			continue
		}
        finish:=progress.begin("Finalize "+step.name)
        err:=step.commit()
        finish(err)
		if err != nil {
			return result, fmt.Errorf(
				"Approval 2 converged, but transaction cleanup failed at %s: %w",
				step.name,
				err,
			)
		}
	}

	if inputs.ReceiverPending {
		fmt.Fprintln(
			writer,
			"APPROVAL 2 RESULT: PASS_WITH_RECEIVER_PENDING",
		)
		fmt.Fprintln(
			writer,
			"Authoritative local installation converged with FI services Automatic/Running; receiver unavailable; the sender retries transport independently of source capture.",
		)
	} else {
		fmt.Fprintln(
			writer,
			"APPROVAL 2 RESULT: PASS",
		)
		fmt.Fprintln(
			writer,
			"Authoritative post-mutation discovery converged with no remaining mutations.",
		)
	}

	return result, nil
}

func validateApproval2BackendCoverage(
	report Report,
	plan InstallPlan,
	handoff approval1PKIHandoff,
	backend approval2ControllerBackend,
) error {
	_, extended := backend.(approval2ExtendedControllerBackend)

	if extended {
		return nil
	}

	if approval2OperationalConfigRequired(
		report,
		plan,
	) {
		return errors.New(
			"Approval 2 operational CONFIG mutation is not implemented by the current backend",
		)
	}

	for _, action := range plan.Actions {
		if !planActionMutates(
			action.Action,
		) {
			continue
		}

		switch action.Authority {
		case "LOCAL ID":
			continue
		case "CONFIG":
			if approval2TransportConfigTarget(
				report,
				handoff,
				action.Target,
			) {
				continue
			}
		}

		return fmt.Errorf(
			"Approval 2 mutating authority %q is not implemented by the current backend; target=%s",
			action.Authority,
			action.Target,
		)
	}

	return nil
}

func validateApproval2ControllerPlan(
	report Report,
	plan InstallPlan,
	handoff approval1PKIHandoff,
) error {
	if !installerMutationSupportedBuild(report.Host.BuildNumber) {
		return fmt.Errorf(
			"Approval 2 controller does not support Windows build %d",
			report.Host.BuildNumber,
		)
	}

	if !report.Host.Elevated {
		return errors.New(
			"Approval 2 controller requires an elevated administrator session",
		)
	}

	if report.Join.Status != "domain" {
		return fmt.Errorf(
			"Approval 2 controller requires a domain-joined source; observed status=%s",
			valueOrNotKnown(
				report.Join.Status,
			),
		)
	}

	if plan.HasBlockers() {
		return errors.New(
			"plan contains blockers",
		)
	}

	if plan.HasQuestions() {
		return errors.New(
			"plan still contains unanswered questions",
		)
	}

	if err := validateAuthenticatedRelease(
		report,
	); err != nil {
		return err
	}

	if hasApprovalBoundaryMutation(
		plan,
		approvalBoundaryInfrastructure,
	) {
		return errors.New(
			"Approval 2 plan still contains Approval 1 infrastructure mutations",
		)
	}

	_, approval2Required := ApprovalRequirements(
		plan,
	)
	if !approval2Required {
		return errors.New(
			"Approval 2 is not required by the current plan",
		)
	}

	return validateApproval2ControllerMutationScope(
		report,
		plan,
		handoff,
	)
}

func validateApproval2ControllerMutationScope(
	report Report,
	plan InstallPlan,
	handoff approval1PKIHandoff,
) error {
	operationalConfig := 0
	sourceConfig := 0
	crlConfig := 0
	trustConfig := 0

	migration :=
		retainedTransportCRLMigrationRequired(
			report,
		)

	for _, action := range plan.Actions {
		if !planActionMutates(
			action.Action,
		) {
			continue
		}

		switch action.Authority {
		case "LOCAL ID":
			if action.Action != planActionReconcile {
				return fmt.Errorf(
					"Approval 2 controller supports LOCAL ID only as RECONCILE; action=%s target=%s",
					action.Action,
					action.Target,
				)
			}

		case "CONFIG":
			target :=
				strings.TrimSpace(
					action.Target,
				)

			switch {
			case strings.EqualFold(
				target,
				strings.TrimSpace(
					report.Config.Path,
				),
			):
				if action.Action != planActionCreate {
					return fmt.Errorf(
						"Approval 2 operational CONFIG supports CREATE only; action=%s target=%s",
						action.Action,
						action.Target,
					)
				}

				operationalConfig++

			case strings.EqualFold(
				target,
				approval2ExpectedSourceTarget(
					report,
				),
			):
				if action.Action != planActionCreate {
					return fmt.Errorf(
						"Approval 2 source CONFIG supports CREATE only; action=%s target=%s",
						action.Action,
						action.Target,
					)
				}

				sourceConfig++

			case migration &&
				strings.EqualFold(
					target,
					strings.TrimSpace(
						approval1TransportCRLDestination,
					),
				):
				if action.Action != planActionReconcile {
					return fmt.Errorf(
						"Approval 2 retained CRL migration supports RECONCILE only; action=%s target=%s",
						action.Action,
						action.Target,
					)
				}

				crlConfig++

			case migration &&
				strings.EqualFold(
					target,
					strings.TrimSpace(
						report.Trust.Path,
					),
				):
				if action.Action != planActionReconcile {
					return fmt.Errorf(
						"Approval 2 retained trust migration supports RECONCILE only; action=%s target=%s",
						action.Action,
						action.Target,
					)
				}

				trustConfig++

			case handoff.complete() &&
				strings.EqualFold(
					target,
					strings.TrimSpace(
						handoff.CRLDestinationPath,
					),
				):
				if action.Action != planActionCreate {
					return fmt.Errorf(
						"Approval 2 new-install transport CRL CONFIG supports CREATE only; action=%s target=%s",
						action.Action,
						action.Target,
					)
				}

				crlConfig++

			case handoff.complete() &&
				strings.EqualFold(
					target,
					strings.TrimSpace(
						report.Trust.Path,
					),
				):
				if action.Action != planActionCreate {
					return fmt.Errorf(
						"Approval 2 new-install transport trust CONFIG supports CREATE only; action=%s target=%s",
						action.Action,
						action.Target,
					)
				}

				trustConfig++

			default:
				if !handoff.complete() &&
					!migration {
					return fmt.Errorf(
						"Approval 2 CONFIG mutation requires a complete typed Approval 1 PKI handoff or an authoritative retained-CRL migration: %w",
						handoff.validate(),
					)
				}

				return fmt.Errorf(
					"Approval 2 CONFIG target %q is not implemented by the current controller",
					action.Target,
				)
			}

		case "RIGHTS", "GROUPS", "ACL", "RUNTIME":
			if action.Action != planActionReconcile {
				return fmt.Errorf(
					"Approval 2 %s supports RECONCILE only; action=%s target=%s",
					action.Authority,
					action.Action,
					action.Target,
				)
			}

		case "WINDOWS AUDIT", "WINDOWS SACL":
			if action.Action != planActionReconcile {
				return fmt.Errorf(
					"Approval 2 %s supports RECONCILE only; action=%s target=%s",
					action.Authority,
					action.Action,
					action.Target,
				)
			}

		case "RELEASE TRUST", "PACKAGE", "SCM":
			if action.Action != planActionCreate &&
				action.Action != planActionReconcile {
				return fmt.Errorf(
					"Approval 2 %s supports CREATE or RECONCILE only; action=%s target=%s",
					action.Authority,
					action.Action,
					action.Target,
				)
			}

		default:
			return fmt.Errorf(
				"Approval 2 mutating authority %q is not implemented by the current controller; target=%s",
				action.Authority,
				action.Target,
			)
		}
	}

	// The delegated local transaction owns policy and SACL rollback, but its
	// approved plan must have the complete, exact Windows Security contract.
	if planHasMutationAuthority(plan, "WINDOWS AUDIT") ||
		planHasMutationAuthority(plan, "WINDOWS SACL") {
		if _, err := approvedWindowsSecurityPreStartRoots(plan); err != nil {
			return fmt.Errorf(
				"Approval 2 Windows Security mutation contract invalid: %w",
				err,
			)
		}
	}

	if operationalConfig != 0 ||
		sourceConfig != 0 {
		if operationalConfig != 1 ||
			sourceConfig != 1 {
			return fmt.Errorf(
				"Approval 2 operational CONFIG requires exactly one config CREATE and one source.id CREATE; config=%d source=%d",
				operationalConfig,
				sourceConfig,
			)
		}
	}

	if crlConfig != 0 ||
		trustConfig != 0 {
		if migration {
			if crlConfig != 1 ||
				trustConfig != 1 {
				return fmt.Errorf(
					"Approval 2 retained CRL migration requires exactly one CRL RECONCILE and one trust-config RECONCILE; crl=%d trust=%d",
					crlConfig,
					trustConfig,
				)
			}
		} else {
			if err := handoff.validate(); err != nil {
				return fmt.Errorf(
					"Approval 2 transport CONFIG requires a complete typed Approval 1 PKI handoff: %w",
					err,
				)
			}

			if crlConfig != 1 ||
				trustConfig != 1 {
				return fmt.Errorf(
					"Approval 2 transport CONFIG requires exactly one approved CRL CREATE and one approved trust-config CREATE; crl=%d trust=%d",
					crlConfig,
					trustConfig,
				)
			}
		}
	}

	return nil
}

func approval2TransportConfigRequired(
	report Report,
	plan InstallPlan,
	handoff approval1PKIHandoff,
) bool {
	for _, action := range plan.Actions {
		if action.Authority != "CONFIG" ||
			!planActionMutates(
				action.Action,
			) {
			continue
		}

		if approval2TransportConfigTarget(
			report,
			handoff,
			action.Target,
		) {
			return true
		}
	}

	return false
}

func approval2TransportConfigTarget(
	report Report,
	handoff approval1PKIHandoff,
	target string,
) bool {
	target = strings.TrimSpace(
		target,
	)

	if retainedTransportCRLMigrationRequired(
		report,
	) {
		return strings.EqualFold(
			target,
			strings.TrimSpace(
				approval1TransportCRLDestination,
			),
		) || strings.EqualFold(
			target,
			strings.TrimSpace(
				report.Trust.Path,
			),
		)
	}

	if !handoff.complete() {
		return false
	}

	return strings.EqualFold(
		target,
		strings.TrimSpace(
			handoff.CRLDestinationPath,
		),
	) || strings.EqualFold(
		target,
		strings.TrimSpace(
			report.Trust.Path,
		),
	)
}

func approval2RemainingLocalRequired(
	plan InstallPlan,
) bool {
	for _, authority := range []string{
		"RELEASE TRUST",
		"PACKAGE",
		"RIGHTS",
		"GROUPS",
		"SCM",
		"ACL",
		"RUNTIME",
		"WINDOWS AUDIT",
		"WINDOWS SACL",
	} {
		if planHasMutationAuthority(
			plan,
			authority,
		) {
			return true
		}
	}

	return false
}
