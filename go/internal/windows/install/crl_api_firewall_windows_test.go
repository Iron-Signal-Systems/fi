// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
    "os"
    "os/exec"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestCRLAPIFirewallScopeExactAddresses(t *testing.T) {
    settings := config.CRLAPISettings{
        Bind: "192.0.2.20:8444", BackendAddress: "192.0.2.21",
        ServerCertificateSHA256: strings.Repeat("a", 64),
        BackendClientCertificateSHA256: strings.Repeat("b", 64),
    }
    scope, err := crlAPIFirewallScopeFor(settings)
    if err != nil { t.Fatal(err) }
    if scope.LocalAddress != "192.0.2.20" || scope.LocalPort != "8444" || scope.RemoteAddress != "192.0.2.21" {
        t.Fatalf("scope mismatch: %+v", scope)
    }
    for _, bad := range []string{"", "0.0.0.0", "192.0.2.0/24", "*", "backend.example.org", "127.0.0.1"} {
        candidate := settings
        candidate.BackendAddress = bad
        if _, err := crlAPIFirewallScopeFor(candidate); err == nil { t.Fatalf("admitted remote scope %q", bad) }
    }
    if _, err := crlAPIFirewallScopeFor(config.CRLAPISettings{}); err == nil { t.Fatal("disabled API authorized firewall creation") }
}

func TestCRLAPIFirewallScriptScopedMutationContract(t *testing.T) {
    for _, required := range []string{
        "-PolicyStore PersistentStore", "Find-Rule 'ActiveStore'",
        "-Profile Domain", "-Protocol TCP", "-LocalPort $env:FI_CRL_FW_PORT",
        "-LocalAddress $env:FI_CRL_FW_LOCAL", "-RemoteAddress $env:FI_CRL_FW_REMOTE",
        "-Program $program", "-Service $service", "-EdgeTraversalPolicy Block",
        "DefaultInboundAction", "rollback refuses non-owned rule",
        "Check-Rule $local[0]", "Check-Rule $active[0]",
    } {
        if !strings.Contains(crlAPIFirewallScript, required) { t.Fatalf("missing firewall constraint %q", required) }
    }
}

func TestCRLAPIFirewallPowerShellParsesWithoutExecuting(t *testing.T) {
    root:=os.Getenv("SystemRoot")
    if !filepath.IsAbs(root){t.Fatal("Windows SystemRoot unavailable")}
    shell:=filepath.Join(root,"System32","WindowsPowerShell","v1.0","powershell.exe")
    cmd:=exec.Command(shell,"-NoLogo","-NoProfile","-NonInteractive","-Command",
        "$tokens=$null; $errors=$null; [System.Management.Automation.Language.Parser]::ParseInput($env:FI_CRL_FW_PARSE_SOURCE,[ref]$tokens,[ref]$errors) | Out-Null; if ($errors.Count -ne 0) { $errors | ForEach-Object { Write-Output $_.Message }; exit 1 }; Write-Output 'PARSE_PASS'")
    cmd.Env=append(os.Environ(),"FI_CRL_FW_PARSE_SOURCE="+crlAPIFirewallScript)
    output,err:=cmd.CombinedOutput()
    if err!=nil||strings.TrimSpace(string(output))!="PARSE_PASS"{t.Fatalf("firewall script syntax: %v: %s",err,output)}
}
