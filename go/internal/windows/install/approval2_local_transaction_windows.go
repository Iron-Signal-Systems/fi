// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

func applyServer2016Approval2RemainingLocal(
	report Report,
	plan InstallPlan,
	transactionID string,
    reporting ...*installerProgress,
) ([]approval2ControllerStep, []AppliedMutation, error) {
	if !validApproval2TransactionID(
		transactionID,
	) {
		return nil, nil, fmt.Errorf(
			"invalid Approval 2 transaction ID %q",
			transactionID,
		)
	}

    progress:=optionalInstallerProgress(reporting)
    finish:=func(error){}
	steps := make(
		[]approval2ControllerStep,
		0,
		8,
	)
	applied := make(
		[]AppliedMutation,
		0,
		8,
	)

	rollbackOwned := func() error {
		var found []error
		for index := len(steps) - 1; index >= 0; index-- {
			step := steps[index]
			if step.rollback == nil {
				continue
			}
			if err := step.rollback(); err != nil {
				found = append(
					found,
					fmt.Errorf(
						"%s: %w",
						step.name,
						err,
					),
				)
			}
		}
		return errors.Join(
			found...,
		)
	}

	fail := func(
		authority string,
		err error,
	) ([]approval2ControllerStep, []AppliedMutation, error) {
        finish(err)
        completeRollback:=progress.begin("Rollback local-system steps")
		rollbackErr := rollbackOwned()
        completeRollback(rollbackErr)
		base := fmt.Errorf(
			"%s transaction failed: %w",
			authority,
			err,
		)
		if rollbackErr != nil {
			base = errors.Join(
				base,
				fmt.Errorf(
					"rollback transaction-owned Approval 2 local state: %w",
					rollbackErr,
				),
			)
		}
		if planHasMutationAuthority(plan, "WINDOWS AUDIT") || planHasMutationAuthority(plan, "WINDOWS SACL") {
			base = fmt.Errorf("%w; approved Windows audit/SACL prerequisites may remain applied and will be rediscovered on the next installer run (never assume byte-exact SACL rollback)", base)
		}
		return nil, nil, base
	}

	if planHasMutationAuthority(
		plan,
		"RELEASE TRUST",
	) {
        finish=progress.begin("Install release trust")
		current := Discover()
		rollback, commit, err := installReleaseTrust(
			current,
			transactionID,
		)
		if err != nil {
			return fail(
				"RELEASE TRUST",
				err,
			)
		}
		steps = append(
			steps,
			approval2ControllerStep{
				commit:   commit,
				name:     "RELEASE TRUST",
				rollback: rollback,
			},
		)
		applied = append(
			applied,
			AppliedMutation{
				Authority: "RELEASE TRUST",
				Target:    installedReleaseTrustRoot,
			},
		)
        finish(nil)
	}

	if planHasMutationAuthority(
		plan,
		"PACKAGE",
	) {
        finish=progress.begin("Verify and install runtime package")
		current := Discover()
		rollback, commit, err := replaceApproval2RuntimeBinaries(
			current,
			transactionID,
		)
		if err != nil {
			return fail(
				"PACKAGE",
				err,
			)
		}
		steps = append(
			steps,
			approval2ControllerStep{
				commit:   commit,
				name:     "PACKAGE",
				rollback: rollback,
			},
		)
		applied = append(
			applied,
			AppliedMutation{
				Authority: "PACKAGE",
				Target:    `C:\Program Files\FI`,
			},
		)
        finish(nil)
	}

	if planHasMutationAuthority(
		plan,
		"RIGHTS",
	) {
        finish=progress.begin("Reconcile service logon rights")
		rollback, err := reconcileServer2016Rights(
			plan.Identities,
		)
		if err != nil {
			return fail(
				"RIGHTS",
				err,
			)
		}
		steps = append(
			steps,
			approval2ControllerStep{
				name:     "RIGHTS",
				rollback: rollback,
			},
		)
		applied = append(
			applied,
			AppliedMutation{
				Authority: "RIGHTS",
				Target:    "FI service identities",
			},
		)
        finish(nil)
	}

	if planHasMutationAuthority(
		plan,
		"GROUPS",
	) {
        finish=progress.begin("Reconcile local groups")
		rollback, err := reconcileServer2016Groups(
			plan.Identities,
		)
		if err != nil {
			return fail(
				"GROUPS",
				err,
			)
		}
		steps = append(
			steps,
			approval2ControllerStep{
				name:     "GROUPS",
				rollback: rollback,
			},
		)
		applied = append(
			applied,
			AppliedMutation{
				Authority: "GROUPS",
				Target:    "FI service identities",
			},
		)
        finish(nil)
	}

	var activateCreatedServices func() error

	if planHasMutationAuthority(
		plan,
		"SCM",
	) {
        finish=progress.begin("Configure Windows services")
		current := Discover()
		rollback, activate, err := reconcileServer2016Services(
			current,
			plan.Identities,
			plan,
            progress,
		)
		if err != nil {
			return fail(
				"SCM",
				err,
			)
		}
		activateCreatedServices = activate
		steps = append(
			steps,
			approval2ControllerStep{
				name:     "SCM",
				rollback: rollback,
			},
		)
		applied = append(
			applied,
			AppliedMutation{
				Authority: "SCM",
				Target:    "FI services",
			},
		)
        finish(nil)
	}

	if planHasMutationAuthority(
		plan,
		"ACL",
	) {
        finish=progress.begin("Apply and verify filesystem and key ACLs")
		filesystemRollback, err :=
			prepareCRLRefresherSecurityFilesystem()
		if err != nil {
			return fail(
				"ACL",
				err,
			)
		}

		current := Discover()

		aclRollback, err :=
			reconcileServer2016ACLs(
				current,
				plan.Identities,
				plan,
			)
		if err != nil {
			return fail(
				"ACL",
				errors.Join(
					err,
					filesystemRollback(),
				),
			)
		}

		rollback :=
			func() error {
				return errors.Join(
					aclRollback(),
					filesystemRollback(),
				)
			}

		steps = append(
			steps,
			approval2ControllerStep{
				name:     "ACL",
				rollback: rollback,
			},
		)

		applied = append(
			applied,
			AppliedMutation{
				Authority: "ACL",
				Target:    "FI-owned roots",
			},
		)
        finish(nil)
	}

	// Windows audit policy and governed-root SACLs are durable, explicitly
	// approved HOST prerequisites. Windows inheritance changes cannot be
	// byte-exactly undone through the supported named-security APIs; never
	// pretend these mutations are part of FI's rollback closure. If another
	// Approval 2 step fails later, retrying the same installer command will
	// discover and reconcile only the remaining host security requirements.
	if planHasMutationAuthority(plan, "WINDOWS AUDIT") {
        finish=progress.begin("Apply Windows audit policy")
		if _, err := applyApproval2WindowsAudit(); err != nil {
			return fail("WINDOWS AUDIT", err)
		}
		applied = append(applied, AppliedMutation{
			Authority: "WINDOWS AUDIT", Target: "PERSISTENT host policy: advanced audit precedence and FI audit subcategories",
		})
        finish(nil)
	}

	if planHasMutationAuthority(plan, "WINDOWS SACL") {
        finish=progress.begin("Apply governed-root SACLs")
		if err := applyApproval2WindowsSACL(plan); err != nil {
			return fail("WINDOWS SACL", err)
		}
		applied = append(applied, AppliedMutation{
			Authority: "WINDOWS SACL", Target: "PERSISTENT approved governed-root audit rules (not rolled back on installer failure)",
		})
        finish(nil)
	}

	// Fresh installs must never activate FICollector without effective
	// Windows event-generation policy, readable Security channel, and
	// complete governed-root SACL prerequisites.
	if report.WindowsAudit.Known {
        finish=progress.begin("Verify Windows security before activation")
		if err := verifyWindowsSecurityPreStart(plan); err != nil {
			return fail("WINDOWS SECURITY PRESTART", err)
		}
        finish(nil)
	}

    if planTargetMutates(plan,"ACL",crlAPIInstallTarget) {
        finish=progress.begin("Configure CRL HTTPS security")
        rollback,err:=applyCRLAPIInstall(plan)
        if err!=nil{return fail("CRL API",err)}
        steps=append(steps,approval2ControllerStep{name:"CRL API",rollback:rollback})
        applied=append(applied,AppliedMutation{Authority:"ACL",Target:crlAPIInstallTarget})
        finish(nil)
    }

	if activateCreatedServices != nil {
        finish=progress.begin("Activate created services")
		if err := activateCreatedServices(); err != nil {
			return fail(
				"SCM activation",
				err,
			)
		}
        finish(nil)
	}

	if planHasMutationAuthority(
		plan,
		"RUNTIME",
	) {
        finish=progress.begin("Reconcile service runtime")
		rollback, err := reconcileFIRuntimeServices(
			plan,
            progress,
		)
		if err != nil {
			return fail(
				"RUNTIME",
				err,
			)
		}
		steps = append(
			steps,
			approval2ControllerStep{
				name:     "RUNTIME",
				rollback: rollback,
			},
		)
		applied = append(
			applied,
			AppliedMutation{
				Authority: "RUNTIME",
				Target:    "FI services",
			},
		)
        finish(nil)
	}

	if approval2BrokerReadinessRequired(
		plan,
	) {
        finish=progress.begin("Verify broker readiness")
		if err := waitForFIBrokerPipes(
			10 * time.Second,
		); err != nil {
			return fail(
				"BROKER READINESS",
				err,
			)
		}
        finish(nil)
	}

	if approval2ServiceStabilityRequired(
		plan,
	) {
        finish=progress.begin("Verify service stability and required runtime readiness")
		if err := waitForFIServiceStability(
			approval2ServiceStabilityWindow,
		); err != nil {
			return fail(
				"SERVICE READINESS",
				err,
			)
		}

        // Source mode intentionally installs FICollector Manual/Stopped:
        // the first start will perform the immutable NTFS baseline under
        // its gMSA. Requiring ServiceStarted during this installer transaction
        // would falsely time out a legitimate multi-hour first baseline.
        // Legacy installs still demand the exact existing runtime gate.
		if approval2CollectorRuntimeReadinessRequired(plan) &&
            Discover().Config.USNMode!="volume-source-v1" {
			if err := waitForFICollectorRuntimeReadinessFromRediscovery(
				Discover,
				transactionID,
				approval2CollectorRuntimeReadinessTimeout,
			); err != nil {
				return fail(
					"COLLECTOR READINESS",
					err,
				)
			}
		}
        finish(nil)
	}

	for _, action := range plan.Actions {
		if !planActionMutates(
			action.Action,
		) {
			continue
		}
		switch action.Authority {
		case "LOCAL ID", "CONFIG", "RELEASE TRUST", "PACKAGE", "RIGHTS", "GROUPS", "SCM", "ACL", "RUNTIME", "WINDOWS AUDIT", "WINDOWS SACL":
			continue
		default:
			return fail(
				"LOCAL SYSTEM",
				fmt.Errorf(
					"unexpected approved authority %q target=%s",
					action.Authority,
					strings.TrimSpace(
						action.Target,
					),
				),
			)
		}
	}

	_ = report

	return steps, applied, nil
}

// The collector emits a ServiceStarted record only when it actually starts.
// A sender-only repair must not require a new collector startup event.
func approval2CollectorRuntimeReadinessRequired(plan InstallPlan) bool {
	// PACKAGE replacement stops and restores running FI services, including
	// FICollector, regardless of which binary triggered the replacement.
	if planHasMutationAuthority(plan, "PACKAGE") {
		return true
	}

	if planTargetMutates(plan, "RUNTIME", "FICollector") {
		return true
	}

	// Existing FICollector SCM configuration changes do not imply a restart.
	for _, action := range plan.Actions {
		if action.Authority == "SCM" &&
			action.Target == "FICollector" &&
			action.Action == planActionCreate {
			return true
		}
	}

	return false
}

func approval2BrokerReadinessRequired(
	plan InstallPlan,
) bool {
	for _, authority := range []string{
		"SCM",
		"RUNTIME",
	} {
		for _, name := range []string{
			"FIUSNReader",
			"FIObjReader",
		} {
			if planTargetMutates(
				plan,
				authority,
				name,
			) {
				return true
			}
		}
	}

	return false
}
