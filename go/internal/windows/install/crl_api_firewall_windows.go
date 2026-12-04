// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
    "context"
    "crypto/rand"
    "encoding/hex"
    "errors"
    "fmt"
    "net"
    "os"
    "os/exec"
    "path/filepath"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "golang.org/x/sys/windows"
    "golang.org/x/sys/windows/svc"
    "golang.org/x/sys/windows/svc/mgr"
)

const crlAPIFirewallRuleName = "FI-CRL-HTTPS-Inbound-v1"

type crlAPIFirewallScope struct {
    LocalAddress, LocalPort, RemoteAddress string
}

func crlAPIFirewallScopeFor(settings config.CRLAPISettings) (crlAPIFirewallScope, error) {
    if !settings.Configured() {
        return crlAPIFirewallScope{}, errors.New("CRL API is not configured")
    }
    if err := settings.Validate(); err != nil { return crlAPIFirewallScope{}, err }
    host, port, err := net.SplitHostPort(settings.Bind)
    if err != nil { return crlAPIFirewallScope{}, err }
    ip := net.ParseIP(host)
    if ip == nil || !ip.IsGlobalUnicast() {
        return crlAPIFirewallScope{}, errors.New("CRL API listener requires a unicast address")
    }
    return crlAPIFirewallScope{ip.String(), port, settings.BackendAddress}, nil
}

// Use the Windows NetSecurity provider, not an unrestricted netsh command.
// Inputs are passed as environment values, never interpolated into script
// source. Read back the actual persistent and effective policy filters.
// No unrelated firewall rule, profile or global firewall policy is changed.
const crlAPIFirewallScript = `
$ErrorActionPreference = 'Stop'
Import-Module NetSecurity -ErrorAction Stop
$name = 'FI-CRL-HTTPS-Inbound-v1'
$program = 'C:\Program Files\FI\fi-crl-refresher.exe'
$service = 'FICRLRefresher'
$marker = 'FI CRL API transaction: ' + $env:FI_CRL_FW_TOKEN
function Find-Rule($store) {
    @(Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop | Where-Object { $_.Name -eq $name })
}
function Check-Single($values, $expected, $field) {
    $items = @($values)
    if ($items.Count -ne 1 -or [string]$items[0] -ne $expected) { throw "CRL firewall mismatch: $field" }
}
function Check-Address($values, $expected, $field) {
    $items = @($values)
    if ($items.Count -ne 1) { throw "CRL firewall mismatch: $field" }
    $value = [string]$items[0]
    $bits = if ($expected.Contains(':')) { '128' } else { '32' }
    if ($value -ne $expected -and $value -ne "$expected/$bits") { throw "CRL firewall mismatch: $field" }
}
function Check-Rule($rule) {
    Check-Single $rule.Name $name 'name'
    Check-Single $rule.Enabled 'True' 'enabled'
    Check-Single $rule.Direction 'Inbound' 'direction'
    Check-Single $rule.Action 'Allow' 'action'
    Check-Single $rule.Profile 'Domain' 'profile'
    Check-Single $rule.EdgeTraversalPolicy 'Block' 'edge traversal'
    $port = @($rule | Get-NetFirewallPortFilter)
    $addr = @($rule | Get-NetFirewallAddressFilter)
    $app = @($rule | Get-NetFirewallApplicationFilter)
    $svc = @($rule | Get-NetFirewallServiceFilter)
    if ($port.Count -ne 1 -or $addr.Count -ne 1 -or $app.Count -ne 1 -or $svc.Count -ne 1) { throw 'CRL firewall filter count mismatch' }
    Check-Single $port[0].Protocol 'TCP' 'protocol'
    Check-Single $port[0].LocalPort $env:FI_CRL_FW_PORT 'local port'
    Check-Single $port[0].RemotePort 'Any' 'remote port'
    Check-Address $addr[0].LocalAddress $env:FI_CRL_FW_LOCAL 'local address'
    Check-Address $addr[0].RemoteAddress $env:FI_CRL_FW_REMOTE 'remote address'
    Check-Single $app[0].Program $program 'program'
    Check-Single $svc[0].Service $service 'service'
}
$local = @(Find-Rule 'PersistentStore')
switch ($env:FI_CRL_FW_OPERATION) {
    'preflight' {
        $address = @(Get-NetIPAddress -IPAddress $env:FI_CRL_FW_LOCAL -ErrorAction Stop | Where-Object { $_.AddressState -eq 'Preferred' })
        if ($address.Count -ne 1) { throw 'CRL bind IP must belong to one preferred local interface' }
        $profile = @(Get-NetConnectionProfile -InterfaceIndex $address[0].InterfaceIndex -ErrorAction Stop)
        if ($profile.Count -ne 1 -or [string]$profile[0].NetworkCategory -ne 'DomainAuthenticated') { throw 'CRL listener interface must use the DomainAuthenticated firewall profile' }
        $domain = Get-NetFirewallProfile -PolicyStore ActiveStore -Name Domain
        if ([string]$domain.Enabled -ne 'True' -or [string]$domain.DefaultInboundAction -ne 'Block') { throw 'Effective Domain firewall must be enabled with default inbound Block' }
        $active = @(Find-Rule 'ActiveStore')
        if ($local.Count -ne 0 -or $active.Count -ne 0) {
            if ($local.Count -ne 1 -or $active.Count -ne 1) { throw 'CRL firewall rule missing or ambiguous' }
            if ($local[0].Description -notmatch '^FI CRL API transaction: [0-9a-f]{32}
        if ($local.Count -ne 0 -or @(Find-Rule 'ActiveStore').Count -ne 0) { throw 'CRL firewall rule already exists; refusing to overwrite' }
        if (-not (Test-Path -LiteralPath $program -PathType Leaf)) { throw 'CRL refresher executable not installed' }
        $domain = Get-NetFirewallProfile -PolicyStore ActiveStore -Name Domain
        if ([string]$domain.Enabled -ne 'True' -or [string]$domain.DefaultInboundAction -ne 'Block') { throw 'Effective Domain firewall must be enabled with default inbound Block' }
        New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName 'FI CRL HTTPS from configured backend' -Description $marker -Direction Inbound -Action Allow -Enabled True -Profile Domain -Protocol TCP -LocalPort $env:FI_CRL_FW_PORT -LocalAddress $env:FI_CRL_FW_LOCAL -RemoteAddress $env:FI_CRL_FW_REMOTE -Program $program -Service $service -EdgeTraversalPolicy Block | Out-Null
        $local = @(Find-Rule 'PersistentStore')
        $active = @(Find-Rule 'ActiveStore')
        if ($local.Count -ne 1 -or $active.Count -ne 1) { throw 'CRL firewall persistent/effective rule missing or ambiguous' }
        Check-Single $local[0].Description $marker 'transaction owner'
        Check-Single $active[0].Description $marker 'effective transaction owner'
        Check-Rule $local[0]
        Check-Rule $active[0]
        Write-Output 'FI_CRL_FIREWALL_CREATE_PASS'
    }
    'listener' {
        $deadline = [DateTime]::UtcNow.AddSeconds(20)
        do {
            $scm = Get-CimInstance -ClassName Win32_Service -Filter "Name='FICRLRefresher'"
            if ($null -ne $scm -and $scm.State -eq 'Running' -and $scm.ProcessId -gt 0) {
                $listeners = @(Get-NetTCPConnection -State Listen -LocalPort ([uint16]$env:FI_CRL_FW_PORT) -ErrorAction SilentlyContinue)
                $owned = @($listeners | Where-Object { $_.OwningProcess -eq $scm.ProcessId })
                if ($owned.Count -eq 1 -and $owned[0].LocalAddress -eq $env:FI_CRL_FW_LOCAL) {
                    Write-Output 'FI_CRL_FIREWALL_LISTENER_PASS'
                    break
                }
            }
            if ([DateTime]::UtcNow -ge $deadline) { throw 'CRL HTTPS listener not verified under the FICRLRefresher SCM process' }
            Start-Sleep -Milliseconds 500
        } while ($true)
    }
    'verify' {
        $active = @(Find-Rule 'ActiveStore')
        if ($local.Count -ne 1 -or $active.Count -ne 1) { throw 'CRL firewall persistent/effective rule missing or ambiguous' }
        if ($local[0].Description -notmatch '^FI CRL API transaction: [0-9a-f]{32}$' -or $active[0].Description -ne $local[0].Description) { throw 'CRL firewall ownership mismatch' }
        $domain = Get-NetFirewallProfile -PolicyStore ActiveStore -Name Domain
        if ([string]$domain.Enabled -ne 'True' -or [string]$domain.DefaultInboundAction -ne 'Block') { throw 'Effective Domain firewall must be enabled with default inbound Block' }
        Check-Rule $local[0]
        Check-Rule $active[0]
        Write-Output 'FI_CRL_FIREWALL_VERIFY_PASS'
    }
    'rollback' {
        if ($local.Count -eq 0) { Write-Output 'FI_CRL_FIREWALL_ROLLBACK_PASS'; break }
        if ($local.Count -ne 1 -or $local[0].Description -ne $marker) { throw 'CRL firewall rollback refuses non-owned rule' }
        $local[0] | Remove-NetFirewallRule -ErrorAction Stop
        if (@(Find-Rule 'PersistentStore').Count -ne 0) { throw 'CRL firewall rollback readback failed' }
        Write-Output 'FI_CRL_FIREWALL_ROLLBACK_PASS'
    }
    default { throw 'Unknown CRL firewall operation' }
}
`

func runCRLAPIFirewall(scope crlAPIFirewallScope, operation, token string) error {
    root := os.Getenv("SystemRoot")
    if !filepath.IsAbs(root) { return errors.New("Windows SystemRoot unavailable") }
    exe := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
    defer cancel()
    cmd := exec.CommandContext(ctx, exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", crlAPIFirewallScript)
    cmd.Env = append(os.Environ(), "FI_CRL_FW_OPERATION="+operation, "FI_CRL_FW_TOKEN="+token,
        "FI_CRL_FW_LOCAL="+scope.LocalAddress, "FI_CRL_FW_REMOTE="+scope.RemoteAddress, "FI_CRL_FW_PORT="+scope.LocalPort)
    output, err := cmd.CombinedOutput()
    if err != nil { return fmt.Errorf("CRL firewall %s: %w: %s", operation, err, strings.TrimSpace(string(output))) }
    expected := "FI_CRL_FIREWALL_"+strings.ToUpper(operation)+"_PASS"
    if strings.TrimSpace(string(output)) != expected { return fmt.Errorf("CRL firewall %s did not confirm readback", operation) }
    return nil
}

// A service-scoped Windows Firewall rule requires a service SID in the
// service token. Refuse provisioning until SCM has the intended stopped
// service configuration, rather than creating an ineffective rule.
func verifyCRLAPIFirewallService() error {
    manager, err := mgr.Connect()
    if err != nil { return err }
    defer manager.Disconnect()
    service, err := manager.OpenService("FICRLRefresher")
    if err != nil { return err }
    defer service.Close()
    state, err := service.Query()
    if err != nil { return err }
    if state.State != svc.Stopped { return errors.New("CRL refresher must be stopped for firewall provisioning") }
    cfg, err := service.Config()
    if err != nil { return err }
    if cfg.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
        return errors.New("CRL refresher requires unrestricted service SID for service-scoped firewall")
    }
    if !strings.EqualFold(strings.TrimSpace(cfg.BinaryPathName), `"C:\Program Files\FI\fi-crl-refresher.exe"`) {
        return errors.New("CRL refresher SCM executable differs from firewall program")
    }
    return nil
}

// Fresh-install component. Invoke only within approved installer transaction,
// before starting FICRLRefresher. On later failure call returned rollback.
func createCRLAPIFirewall(settings config.CRLAPISettings) (func() error, error) {
    scope, err := crlAPIFirewallScopeFor(settings)
    if err != nil { return nil, err }
    if err := verifyCRLAPIFirewallService(); err != nil { return nil, err }
    // A fresh local replacement can preserve an exact previously installed
    // FI rule. It is not owned by the new transaction and is not rolled back.
    if err := runCRLAPIFirewall(scope, "verify", ""); err == nil {
        return func() error { return nil }, nil
    }
    var random [16]byte
    if _, err := rand.Read(random[:]); err != nil { return nil, err }
    token := hex.EncodeToString(random[:])
    rollback := func() error { return runCRLAPIFirewall(scope, "rollback", token) }
    if err := runCRLAPIFirewall(scope, "create", token); err != nil {
        return nil, errors.Join(err, rollback())
    }
    return rollback, nil
}
 -or $active[0].Description -ne $local[0].Description) { throw 'CRL firewall ownership mismatch' }
            Check-Rule $local[0]
            Check-Rule $active[0]
        }
        Write-Output 'FI_CRL_FIREWALL_PREFLIGHT_PASS'
    }
    'create' {
        if ($local.Count -ne 0 -or @(Find-Rule 'ActiveStore').Count -ne 0) { throw 'CRL firewall rule already exists; refusing to overwrite' }
        if (-not (Test-Path -LiteralPath $program -PathType Leaf)) { throw 'CRL refresher executable not installed' }
        $domain = Get-NetFirewallProfile -PolicyStore ActiveStore -Name Domain
        if ([string]$domain.Enabled -ne 'True' -or [string]$domain.DefaultInboundAction -ne 'Block') { throw 'Effective Domain firewall must be enabled with default inbound Block' }
        New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName 'FI CRL HTTPS from configured backend' -Description $marker -Direction Inbound -Action Allow -Enabled True -Profile Domain -Protocol TCP -LocalPort $env:FI_CRL_FW_PORT -LocalAddress $env:FI_CRL_FW_LOCAL -RemoteAddress $env:FI_CRL_FW_REMOTE -Program $program -Service $service -EdgeTraversalPolicy Block | Out-Null
        $local = @(Find-Rule 'PersistentStore')
        $active = @(Find-Rule 'ActiveStore')
        if ($local.Count -ne 1 -or $active.Count -ne 1) { throw 'CRL firewall persistent/effective rule missing or ambiguous' }
        Check-Single $local[0].Description $marker 'transaction owner'
        Check-Single $active[0].Description $marker 'effective transaction owner'
        Check-Rule $local[0]
        Check-Rule $active[0]
        Write-Output 'FI_CRL_FIREWALL_CREATE_PASS'
    }
    'listener' {
        $deadline = [DateTime]::UtcNow.AddSeconds(20)
        do {
            $scm = Get-CimInstance -ClassName Win32_Service -Filter "Name='FICRLRefresher'"
            if ($null -ne $scm -and $scm.State -eq 'Running' -and $scm.ProcessId -gt 0) {
                $listeners = @(Get-NetTCPConnection -State Listen -LocalPort ([uint16]$env:FI_CRL_FW_PORT) -ErrorAction SilentlyContinue)
                $owned = @($listeners | Where-Object { $_.OwningProcess -eq $scm.ProcessId })
                if ($owned.Count -eq 1 -and $owned[0].LocalAddress -eq $env:FI_CRL_FW_LOCAL) {
                    Write-Output 'FI_CRL_FIREWALL_LISTENER_PASS'
                    break
                }
            }
            if ([DateTime]::UtcNow -ge $deadline) { throw 'CRL HTTPS listener not verified under the FICRLRefresher SCM process' }
            Start-Sleep -Milliseconds 500
        } while ($true)
    }
    'verify' {
        $active = @(Find-Rule 'ActiveStore')
        if ($local.Count -ne 1 -or $active.Count -ne 1) { throw 'CRL firewall persistent/effective rule missing or ambiguous' }
        if ($local[0].Description -notmatch '^FI CRL API transaction: [0-9a-f]{32}$' -or $active[0].Description -ne $local[0].Description) { throw 'CRL firewall ownership mismatch' }
        $domain = Get-NetFirewallProfile -PolicyStore ActiveStore -Name Domain
        if ([string]$domain.Enabled -ne 'True' -or [string]$domain.DefaultInboundAction -ne 'Block') { throw 'Effective Domain firewall must be enabled with default inbound Block' }
        Check-Rule $local[0]
        Check-Rule $active[0]
        Write-Output 'FI_CRL_FIREWALL_VERIFY_PASS'
    }
    'rollback' {
        if ($local.Count -eq 0) { Write-Output 'FI_CRL_FIREWALL_ROLLBACK_PASS'; break }
        if ($local.Count -ne 1 -or $local[0].Description -ne $marker) { throw 'CRL firewall rollback refuses non-owned rule' }
        $local[0] | Remove-NetFirewallRule -ErrorAction Stop
        if (@(Find-Rule 'PersistentStore').Count -ne 0) { throw 'CRL firewall rollback readback failed' }
        Write-Output 'FI_CRL_FIREWALL_ROLLBACK_PASS'
    }
    default { throw 'Unknown CRL firewall operation' }
}
`

func runCRLAPIFirewall(scope crlAPIFirewallScope, operation, token string) error {
    root := os.Getenv("SystemRoot")
    if !filepath.IsAbs(root) { return errors.New("Windows SystemRoot unavailable") }
    exe := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
    defer cancel()
    cmd := exec.CommandContext(ctx, exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", crlAPIFirewallScript)
    cmd.Env = append(os.Environ(), "FI_CRL_FW_OPERATION="+operation, "FI_CRL_FW_TOKEN="+token,
        "FI_CRL_FW_LOCAL="+scope.LocalAddress, "FI_CRL_FW_REMOTE="+scope.RemoteAddress, "FI_CRL_FW_PORT="+scope.LocalPort)
    output, err := cmd.CombinedOutput()
    if err != nil { return fmt.Errorf("CRL firewall %s: %w: %s", operation, err, strings.TrimSpace(string(output))) }
    expected := "FI_CRL_FIREWALL_"+strings.ToUpper(operation)+"_PASS"
    if strings.TrimSpace(string(output)) != expected { return fmt.Errorf("CRL firewall %s did not confirm readback", operation) }
    return nil
}

// A service-scoped Windows Firewall rule requires a service SID in the
// service token. Refuse provisioning until SCM has the intended stopped
// service configuration, rather than creating an ineffective rule.
func verifyCRLAPIFirewallService() error {
    manager, err := mgr.Connect()
    if err != nil { return err }
    defer manager.Disconnect()
    service, err := manager.OpenService("FICRLRefresher")
    if err != nil { return err }
    defer service.Close()
    state, err := service.Query()
    if err != nil { return err }
    if state.State != svc.Stopped { return errors.New("CRL refresher must be stopped for firewall provisioning") }
    cfg, err := service.Config()
    if err != nil { return err }
    if cfg.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
        return errors.New("CRL refresher requires unrestricted service SID for service-scoped firewall")
    }
    if !strings.EqualFold(strings.TrimSpace(cfg.BinaryPathName), `"C:\Program Files\FI\fi-crl-refresher.exe"`) {
        return errors.New("CRL refresher SCM executable differs from firewall program")
    }
    return nil
}

// Fresh-install component. Invoke only within approved installer transaction,
// before starting FICRLRefresher. On later failure call returned rollback.
func createCRLAPIFirewall(settings config.CRLAPISettings) (func() error, error) {
    scope, err := crlAPIFirewallScopeFor(settings)
    if err != nil { return nil, err }
    if err := verifyCRLAPIFirewallService(); err != nil { return nil, err }
    // A fresh local replacement can preserve an exact previously installed
    // FI rule. It is not owned by the new transaction and is not rolled back.
    if err := runCRLAPIFirewall(scope, "verify", ""); err == nil {
        return func() error { return nil }, nil
    }
    var random [16]byte
    if _, err := rand.Read(random[:]); err != nil { return nil, err }
    token := hex.EncodeToString(random[:])
    rollback := func() error { return runCRLAPIFirewall(scope, "rollback", token) }
    if err := runCRLAPIFirewall(scope, "create", token); err != nil {
        return nil, errors.Join(err, rollback())
    }
    return rollback, nil
}
