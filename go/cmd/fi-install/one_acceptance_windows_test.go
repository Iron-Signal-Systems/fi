// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "bytes"
    "go/ast"
    "go/parser"
    "go/token"
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
)

func TestWholeInstallSingleAcceptanceCoversAllAuthorities(t *testing.T) {
    plan := install.InstallPlan{Actions: []install.PlanAction{
        {Action: "RECONCILE", Authority: "PKI", Target: "FI transport PKI"},
        {Action: "CREATE", Authority: "CONFIG", Target: `C:\ProgramData\FI\config\fi.conf`},
        {Action: "CREATE", Authority: "SCM", Target: "FIUSNReader"},
        {Action: "RECONCILE", Authority: "ACL", Target: `C:\ProgramData\FI\usn-capture`},
    }}
    var output bytes.Buffer
    accepted, err := approveWholeInstall(
        strings.NewReader("APPROVE\n"), &output, install.Report{}, plan, nil,
    )
    if err != nil {
        t.Fatal(err)
    }
    if !accepted.InfrastructureApproved {
        t.Fatal("single approval did not cover AD/PKI")
    }
    if strings.Count(output.String(), "Type APPROVE") != 1 {
        t.Fatalf("expected one approval prompt; got:\n%s", output.String())
    }
    if len(accepted.Digest) != 64 {
        t.Fatalf("unsealed whole-install digest %q", accepted.Digest)
    }

    post := install.InstallPlan{Actions: []install.PlanAction{
        {Action: "CREATE", Authority: "CONFIG", Target: `C:\ProgramData\FI\config\fi.conf`},
        {Action: "CREATE", Authority: "SCM", Target: "FIUSNReader"},
        {Action: "RECONCILE", Authority: "ACL", Target: `C:\ProgramData\FI\usn-capture`},
        {Action: "CREATE", Authority: "CONFIG", Target: `C:\ProgramData\FI\pki\crl\fi-transport-ca.crl.pem`},
        {Action: "CREATE", Authority: "CONFIG", Target: `C:\ProgramData\FI\config\fi-transport-trust.conf`},
        {Action: "RECONCILE", Authority: "ACL", Target: "FI transport CNG private key SHA256=" + strings.Repeat("a", 64)},
        {Action: "RECONCILE", Authority: "ACL", Target: "FI batch-signing CNG private key SHA256=" + strings.Repeat("b", 64)},
    }}
    if err := accepted.verifyPostPKIPlan(post); err != nil {
        t.Fatalf("verified derived PKI local plan rejected: %v", err)
    }
}

func TestWholeInstallAcceptanceRejectsAdditionalMutation(t *testing.T) {
    plan := install.InstallPlan{Actions: []install.PlanAction{
        {Action: "CREATE", Authority: "SCM", Target: "FIUSNReader"},
    }}
    accepted, err := approveWholeInstall(
        strings.NewReader("APPROVE\n"), &bytes.Buffer{}, install.Report{}, plan, nil,
    )
    if err != nil {
        t.Fatal(err)
    }
    for _, unexpected := range []install.PlanAction{
        {Action: "CREATE", Authority: "SCM", Target: "FISender"},
        {Action: "RECONCILE", Authority: "PKI", Target: "unexpected CA change"},
        {Action: "CREATE", Authority: "CONFIG", Target: `C:\ProgramData\FI\pki\crl\fi-transport-ca.crl.pem`},
    } {
        if err := accepted.verifyPostPKIPlan(install.InstallPlan{
            Actions: []install.PlanAction{unexpected},
        }); err == nil {
            t.Fatalf("unapproved mutation accepted: %+v", unexpected)
        }
    }
}

func TestWholeInstallAcceptanceRejectsIncorrectInput(t *testing.T) {
    plan := install.InstallPlan{Actions: []install.PlanAction{
        {Action: "CREATE", Authority: "SCM", Target: "FIUSNReader"},
    }}
    for _, input := range []string{"YES\n", "approve\n", "\n", ""} {
        if _, err := approveWholeInstall(strings.NewReader(input), &bytes.Buffer{}, install.Report{}, plan, nil); err == nil {
            t.Fatalf("unexpectedly approved %q", input)
        }
    }
}

func TestWholeInstallAcceptanceDetectsConfigSourceDrift(t *testing.T) {
    path := filepath.Join(t.TempDir(), "fi.conf")
    original := []byte("version_id: 1.1\n")
    if err := os.WriteFile(path, original, 0600); err != nil {
        t.Fatal(err)
    }
    proposal := &install.DeploymentConfigProposal{
        SourceMode: "FILE",
        SourcePath: path,
        SourceSHA256: "90E1B8F46589D20F2BE5DBB0CB33A366F42BFBA4251DE74128E4674F076F8F2",
    }
    if err := verifyApprovedConfigUnchanged(proposal); err == nil {
        t.Fatal("incorrect approved source SHA256 accepted")
    }
}

func TestInstallerEntrypointHasExactlyOneAcceptancePath(t *testing.T) {
    syntax, err := parser.ParseFile(token.NewFileSet(), "main_windows.go", nil, 0)
    if err != nil {
        t.Fatal(err)
    }
    forbidden := map[string]bool{
        "PromptApprovals": true,
        "PromptApproval1Boundary": true,
        "PromptApproval2Boundary": true,
        "PromptDeploymentConfigApproval": true,
        "PromptCATemplatePublicationApproval": true,
        "FirstRunDevelopmentSigningTrust": true,
        "resolveApproval1ReceiverActivation": true,
        "resolveInstalledReceiverActivation": true,
    }
    approvals := 0
    for _, declaration := range syntax.Decls {
        fn, ok := declaration.(*ast.FuncDecl)
        if !ok || fn.Body == nil {
            continue
        }
        if fn.Name.Name != "main" &&
            fn.Name.Name != "executeNewInstall" &&
            fn.Name.Name != "executeLocalApproval2" {
            continue
        }
        ast.Inspect(fn.Body, func(n ast.Node) bool {
            call, ok := n.(*ast.CallExpr)
            if !ok {
                return true
            }
            switch c := call.Fun.(type) {
            case *ast.Ident:
                if c.Name == "approveWholeInstall" {
                    approvals++
                }
                if forbidden[c.Name] {
                    t.Errorf("live installer path calls secondary prompt %s", c.Name)
                }
            case *ast.SelectorExpr:
                if forbidden[c.Sel.Name] {
                    t.Errorf("live installer path calls secondary approval %s", c.Sel.Name)
                }
            }
            return true
        })
    }
    if approvals != 1 {
        t.Fatalf("whole-install acceptance sites=%d want exactly 1", approvals)
    }
}

func TestWholeInstallRejectsPostPKIActionDetailsDrift(t *testing.T) {
    before := install.InstallPlan{Actions: []install.PlanAction{
        {Action: "CREATE", Authority: "SCM", Target: "FIUSNReader", Detail: "Manual/Stopped"},
    }}
    accepted, err := approveWholeInstall(
        strings.NewReader("APPROVE\n"), &bytes.Buffer{}, install.Report{}, before, nil,
    )
    if err != nil {
        t.Fatal(err)
    }
    after := install.InstallPlan{Actions: []install.PlanAction{
        {Action: "CREATE", Authority: "SCM", Target: "FIUSNReader", Detail: "Automatic/Running"},
    }}
    if err := accepted.verifyPostPKIPlan(after); err == nil {
        t.Fatal("post-PKI change to service startup behavior was silently accepted")
    }
}
