// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "bufio"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
)

// Installer output is mirrored to a durable human-readable log. Its creation
// is an explicitly disclosed diagnostic write even before install approval.
var installOutput io.Writer = os.Stdout
var installError io.Writer = os.Stderr

func startInstallTranscript() error {
    programData := strings.TrimSpace(os.Getenv("ProgramData"))
    if programData == "" {
        return errors.New("ProgramData is unavailable; refusing an unlogged installation")
    }
    dir := filepath.Join(programData, "FI", "install")
    if err := os.MkdirAll(dir, 0700); err != nil {
        return fmt.Errorf("create installer transcript directory: %w", err)
    }
    path := filepath.Join(dir, "install.log")
    file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
    if err != nil {
        return fmt.Errorf("open installer transcript: %w", err)
    }
    // The file descriptor remains open until process exit; every line is
    // written directly rather than buffered, including failure/rollback paths.
    installOutput = io.MultiWriter(os.Stdout, file)
    installError = io.MultiWriter(os.Stderr, file)
    fmt.Fprintln(installOutput, "\n============================================================")
    fmt.Fprintf(installOutput, "FI INSTALL SESSION UTC: %s\n", time.Now().UTC().Format(time.RFC3339Nano))
    fmt.Fprintf(installOutput, "Full console transcript: %s\n", path)
    fmt.Fprintln(installOutput, "============================================================")
    return nil
}

type wholeInstallAcceptance struct {
    Digest string
    ApprovedLocal map[string]install.PlanAction
    InfrastructureApproved bool
    ConfigDigest string
}

func actionKey(action install.PlanAction) string {
    return strings.ToUpper(strings.TrimSpace(action.Authority)) + "\x00" +
        strings.ToLower(strings.TrimSpace(action.Target))
}

func isMutation(action install.PlanAction) bool {
    return action.Action == "CREATE" || action.Action == "RECONCILE"
}

func approveWholeInstall(reader io.Reader, writer io.Writer, report install.Report, plan install.InstallPlan, proposal *install.DeploymentConfigProposal) (wholeInstallAcceptance, error) {
    var result wholeInstallAcceptance
    if reader == nil || writer == nil {
        return result, errors.New("single approval requires input and output")
    }
    if plan.HasBlockers() || plan.HasQuestions() {
        return result, errors.New("installer cannot request approval of a blocked or incomplete plan")
    }
    planHash, err := install.PlanDigest(report, plan)
    if err != nil {
        return result, err
    }
    if proposal != nil {
        result.ConfigDigest = proposal.DigestSHA256
    }
    digest := sha256.Sum256([]byte("FI-WHOLE-INSTALL-V1\n" + planHash + "\n" + result.ConfigDigest + "\n"))
    result.Digest = strings.ToUpper(hex.EncodeToString(digest[:]))
    result.ApprovedLocal = make(map[string]install.PlanAction)
    count := 0
    for _, action := range plan.Actions {
        if !isMutation(action) {
            continue
        }
        count++
        switch action.Authority {
        case "AD", "PKI":
            result.InfrastructureApproved = true
        default:
            result.ApprovedLocal[actionKey(action)] = action
        }
    }

    fmt.Fprintln(writer, "\n============================================================")
    fmt.Fprintln(writer, "FI WINDOWS INSTALLER - ONE INSTALLATION ACCEPTANCE")
    fmt.Fprintln(writer, "============================================================")
    fmt.Fprintln(writer, "Review the exact configuration and proposed changes displayed above.")
    fmt.Fprintf(writer, "Planned changes: %d\n", count)
    fmt.Fprintf(writer, "Whole-install approval SHA256: %s\n", result.Digest)
    fmt.Fprintln(writer, "This one approval covers AD/PKI, derived verified certificate trust,")
    fmt.Fprintln(writer, "the receiver mTLS readiness check, and the local FI installation.")
    fmt.Fprintln(writer, "Runtime rediscovery and rollback checks remain mandatory.")
    fmt.Fprintln(writer, "Unexpected post-enrollment changes will STOP, not be silently approved.")
    fmt.Fprintln(writer, "Progress, failures and rollback are written to install.log.")
    fmt.Fprintln(writer, "Type APPROVE to authorize the entire installation. Any other input aborts.")
    fmt.Fprint(writer, "> ")

    scanner := bufio.NewScanner(reader)
    if !scanner.Scan() {
        if scanner.Err() != nil {
            return result, scanner.Err()
        }
        return result, errors.New("installation approval not provided")
    }
    if strings.TrimSpace(scanner.Text()) != "APPROVE" {
        return result, errors.New("installation approval rejected; no installation mutations authorized")
    }
    fmt.Fprintf(writer, "INSTALLATION ACCEPTED: %s\n", result.Digest)
    return result, nil
}

func sealedBoundary(report install.Report, plan install.InstallPlan, boundary int) (install.ApprovalBoundaryState, error) {
    planHash, err := install.PlanDigest(report, plan)
    if err != nil {
        return install.ApprovalBoundaryState{}, err
    }
    digest, err := install.ApprovalBoundaryDigest(report, plan, boundary)
    if err != nil {
        return install.ApprovalBoundaryState{}, err
    }
    a1, a2 := install.ApprovalRequirements(plan)
    required := a2
    if boundary == 1 {
        required = a1
    }
    return install.ApprovalBoundaryState{
        Boundary: boundary, BoundarySHA256: digest, Given: required,
        Required: required, ReviewedPlanSHA256: planHash,
    }, nil
}

func validPKIFingerprint(value string) bool {
    if len(value) != 64 {
        return false
    }
    _, err := hex.DecodeString(value)
    return err == nil
}

func approvedDerivedPKILocalAction(action install.PlanAction) bool {
    target := strings.ToLower(strings.TrimSpace(action.Target))
    switch {
    case action.Authority == "CONFIG" &&
        target == `c:\programdata\fi\pki\crl\fi-transport-ca.crl.pem`:
        return true
    case action.Authority == "CONFIG" &&
        target == `c:\programdata\fi\config\fi-transport-trust.conf`:
        return true
    case action.Authority == "ACL" &&
        strings.HasPrefix(target, "fi batch-signing cng private key sha256="):
        return validPKIFingerprint(strings.TrimPrefix(target, "fi batch-signing cng private key sha256="))
    case action.Authority == "ACL" &&
        strings.HasPrefix(target, "fi transport cng private key sha256="):
        return validPKIFingerprint(strings.TrimPrefix(target, "fi transport cng private key sha256="))
    }
    return false
}

// After Approval 1 the true certificate fingerprints cannot be predicted.
// Only the fixed trust-file targets and bound CNG key ACLs can be newly
// introduced; all other local actions must have been explicitly proposed
// before the ONE operator acceptance. The native approval controllers then
// independently re-derive and check their exact cryptographic digests.
func (accepted wholeInstallAcceptance) verifyPostPKIPlan(plan install.InstallPlan) error {
    if plan.HasBlockers() || plan.HasQuestions() {
        return errors.New("post-PKI plan has unresolved blockers/questions")
    }
    for _, action := range plan.Actions {
        if !isMutation(action) {
            continue
        }
        if action.Authority == "AD" || action.Authority == "PKI" {
            return fmt.Errorf("unexpected post-PKI infrastructure mutation: %s %s", action.Authority, action.Target)
        }
        if prior, ok := accepted.ApprovedLocal[actionKey(action)]; ok {
            // The operator approved the printed action details as well as the
            // target. Do not silently authorize different local semantics.
            if prior.Action == action.Action && prior.Detail == action.Detail {
                continue
            }
            return fmt.Errorf("post-PKI action drift for %s %s: approved=%q observed=%q", action.Authority, action.Target, prior.Detail, action.Detail)
        }
        if accepted.InfrastructureApproved && approvedDerivedPKILocalAction(action) {
            continue
        }
        return fmt.Errorf("post-PKI local mutation not covered by the ONE approved plan: %s %s %s", action.Action, action.Authority, action.Target)
    }
    return nil
}

func verifyApprovedConfigUnchanged(proposal *install.DeploymentConfigProposal) error {
    if proposal == nil || !strings.EqualFold(proposal.SourceMode, "FILE") {
        return nil
    }
    raw, err := os.ReadFile(proposal.SourcePath)
    if err != nil {
        return fmt.Errorf("re-read approved config source: %w", err)
    }
    sum := sha256.Sum256(raw)
    actual := strings.ToUpper(hex.EncodeToString(sum[:]))
    if !strings.EqualFold(actual, proposal.SourceSHA256) {
        return fmt.Errorf("approved config file changed: approved SHA256=%s actual SHA256=%s", proposal.SourceSHA256, actual)
    }
    return nil
}

// Permit precisely the enrollment-derived pin in the previously approved
// CRL ACL/firewall action. No authority, action, endpoint, account, or
// other local detail may change. verifyPostPKIPlan checks the full result.
func (accepted *wholeInstallAcceptance) bindDerivedCRLCertificate(before,after install.PlanInputs)error{
 if !accepted.InfrastructureApproved||!before.CRLAPI.AutomaticCertificate(){return errors.New("CRL enrollment not authorized by whole-install approval")}
 expected,err:=before.CRLAPI.ResolveAutomaticCertificate(after.CRLAPI.ServerCertificateSHA256)
 if err!=nil||expected!=after.CRLAPI{return errors.New("CRL enrollment changed approved network settings or returned invalid identity")}
 key:=actionKey(install.PlanAction{Authority:"ACL",Target:"FI CRL API dedicated key and scoped firewall"})
 action,ok:=accepted.ApprovedLocal[key]
 if !ok||action.Action!="RECONCILE"||strings.Count(action.Detail,"server_sha256=auto;")!=1{return errors.New("automatic CRL key/firewall action not approved")}
 action.Detail=strings.Replace(action.Detail,"server_sha256=auto;","server_sha256="+expected.ServerCertificateSHA256+";",1)
 accepted.ApprovedLocal[key]=action
 return nil
}
