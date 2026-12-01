# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the FI Source Review License.
# Developer-only packaging. This does not install FI or create signing keys.
# Run on AdminBox from a clean, SHA-verified windows-usn checkout.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$RepoRoot,
    [Parameter(Mandatory = $true)][string]$KeysDirectory,
    [Parameter(Mandatory = $true)][string]$ExpectedCommit,
    [Parameter(Mandatory = $true)][string]$ReleaseID,
    [Parameter(Mandatory = $true)][string]$OutputRoot,
    [string]$ExpectedSigningRootSHA256 = 'E006157C9E978BCC9EF057EFDAB15238B6AF3D815ECFDCE2402F861B1F964FEA',
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedReleasePolicySHA256,
    [string]$ExpectedPolicyAuthoritySPKISHA256 = 'D524AFD8581C237F131FC4BB351BE9345FFDB08323DFB03EC6B950A0FF6C0A51'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $true

function Invoke-Checked([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Executable failed with exit code $LASTEXITCODE"
    }
}

$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
$KeysDirectory = (Resolve-Path -LiteralPath $KeysDirectory).Path
if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot '.git'))) {
    throw 'Source must be a real Git checkout; unverified source archives are not accepted for signing.'
}
if ($ExpectedCommit -notmatch '^[a-fA-F0-9]{40}$') {
    throw 'ExpectedCommit must be the full 40-hex-character reviewed commit.'
}
$head = (& git -C $RepoRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $head -ine $ExpectedCommit) {
    throw "Checkout HEAD $head differs from approved source commit $ExpectedCommit"
}
$branch = (& git -C $RepoRoot rev-parse --abbrev-ref HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or ($branch -ne 'windows-usn' -and $branch -ne 'HEAD')) {
    throw "Source must be on windows-usn or an isolated, detached worktree at the exact reviewed commit; found $branch"
}
$changes = @(& git -C $RepoRoot status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $changes.Count -ne 0) {
    throw 'Signing source is not clean. Run the one-step Prepare-FI-USN-22B-Test.ps1 wrapper to build an isolated worktree without changing local development files.'
}
$requiredKeys = @(
    'iss-lab-code-signing-root.cer',
    'iss-lab-code-signing-root.crl',
    'release-trust.json'
)
foreach ($name in $requiredKeys) {
    if (-not (Test-Path -LiteralPath (Join-Path $KeysDirectory $name) -PathType Leaf)) {
        throw "Existing development signing material is incomplete: $name"
    }
}
$actualRootSHA = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $KeysDirectory 'iss-lab-code-signing-root.cer')).Hash
if ($actualRootSHA -ine $ExpectedSigningRootSHA256) {
    throw "Refusing changed signing root: $actualRootSHA expected $ExpectedSigningRootSHA256"
}
$policySHA = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $KeysDirectory 'release-trust.json')).Hash
if ($policySHA -ine $ExpectedReleasePolicySHA256) {
    throw "Refusing unexpected development release policy: $policySHA expected $ExpectedReleasePolicySHA256"
}
if ($ReleaseID -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]+$') {
    throw 'ReleaseID must contain only letters, numbers, dash, underscore or period.'
}
# Authenticode trust and protected Windows ACL integration tests both
# require an elevated token with SeRestorePrivilege *present*. A disabled
# privilege is fine; FI enables it only around the relevant security call.
# Fail before starting a build rather than misdiagnosing host policy as an
# FI code regression or skipping privileged installer acceptance tests.
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'AdminBox signed build requires Run as administrator; current PowerShell token is not elevated.'
}
$privilegeListing = @(& whoami.exe /priv)
if ($LASTEXITCODE -ne 0 -or @($privilegeListing | Where-Object { $_ -match '^\\s*SeRestorePrivilege\\s+' }).Count -eq 0) {
    throw 'AdminBox signed build requires SeRestorePrivilege in the elevated process token. Check the Windows user-right assignment; no test is skipped and no privilege is fabricated.'
}
Write-Host 'ADMINBOX SECURITY PREFLIGHT: elevated token and SeRestorePrivilege present'

$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
if (Test-Path -LiteralPath $OutputRoot) {
    throw "Build output already exists: $OutputRoot. Never overwrite a signed release."
}
New-Item -ItemType Directory -Path $OutputRoot -ErrorAction Stop | Out-Null
$log = Join-Path $OutputRoot 'build.log'
$original = Get-Location
try {
    Start-Transcript -LiteralPath $log -ErrorAction Stop | Out-Null
    Set-Location -LiteralPath (Join-Path $RepoRoot 'go')
    $env:GOTOOLCHAIN = 'go1.27.4'
    Write-Host "SOURCE COMMIT: $head"
    Write-Host "DEVELOPMENT SIGNING ROOT SHA256: $actualRootSHA"
    Invoke-Checked 'go' @('version')
    Invoke-Checked 'go' @('test', '-count=1', './cmd/fi-install', './internal/windows/install', './internal/releaselab')

    $unsigned = Join-Path $OutputRoot 'unsigned'
    $pkg = Join-Path $OutputRoot 'signed-package'
    New-Item -ItemType Directory -Path $unsigned | Out-Null
    $targets = [ordered]@{
        'fi-install.exe' = './cmd/fi-install'
        'fi-collector.exe' = './cmd/fi'
        'fi-root-evaluation.exe' = './cmd/fi'
        'fi-server-baseline.exe' = './cmd/fi'
        'fi-volume-inventory.exe' = './cmd/fi-volume-inventory'
        'fi-root-config-updater.exe' = './cmd/fi'
        'fi-usn-reader.exe' = './cmd/fi-usn'
        'fi-obj-reader.exe' = './cmd/fi-obj'
        'fi-crl-refresher.exe' = './cmd/fi-crl-refresh'
        'fi-sender.exe' = './cmd/fi-sender'
    }
    if ($ExpectedPolicyAuthoritySPKISHA256 -notmatch '^[A-Fa-f0-9]{64}$') {
        throw 'Pinned release-policy authority SPKI must be a complete SHA256.'
    }
    foreach ($entry in $targets.GetEnumerator()) {
        Write-Host "BUILD: $($entry.Key)"
        $buildArgs = @('build', '-trimpath')
        if ($entry.Key -eq 'fi-install.exe') {
            $buildArgs += @(
                '-ldflags',
                "-X github.com/Iron-Signal-Systems/fi/go/internal/windows/install.bootstrapReleasePolicyAuthoritySPKISHA256=$ExpectedPolicyAuthoritySPKISHA256"
            )
        }
        $buildArgs += @('-o', (Join-Path $unsigned $entry.Key), $entry.Value)
        Invoke-Checked 'go' $buildArgs
    }
    # Go build-info can omit linker -X settings. Prove the pinned value
    # exists in the actual compiled PE, independently of build-info formatting.
    $installerPath = Join-Path $unsigned 'fi-install.exe'
    $installerBytes = [IO.File]::ReadAllBytes($installerPath)
    $pinEmbedded = [Text.Encoding]::ASCII.GetString($installerBytes).Contains($ExpectedPolicyAuthoritySPKISHA256)
    if (-not $pinEmbedded) {
        throw 'FI installer executable does not contain the pinned release-policy authority SPKI.'
    }
    Write-Host "INSTALLER POLICY AUTHORITY SPKI SHA256: $ExpectedPolicyAuthoritySPKISHA256"
    $releaseTool = Join-Path $unsigned 'fi-release-lab.exe'
    Invoke-Checked 'go' @('build', '-trimpath', '-o', $releaseTool, './cmd/fi-release-lab')

    # Keep code-signing revocation material fresh under the same existing
    # development root and private key (never rotate or replace the issuer).
    Write-Host 'VERIFY / REFRESH DEVELOPMENT SIGNING CRL'
    Invoke-Checked $releaseTool @('refresh-signing-crl', '-keys', $KeysDirectory)
    
    # SignerSignEx2 requires a locally trusted chain. This is a DEVELOPMENT
    # signing root, not the AD CS transport authority or a production CA.
    # Its key material is retained; trust is temporarily installed only for
    # this signing transaction. Do not silently install a new trust authority.
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Development Authenticode signing requires an elevated AdminBox PowerShell session to temporarily trust the existing signing root and CRL.'
    }
    $rootCertFile = Join-Path $KeysDirectory 'iss-lab-code-signing-root.cer'
    $crlFile = Join-Path $KeysDirectory 'iss-lab-code-signing-root.crl'
    $developmentRoot = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($rootCertFile)
    $rootWasPresent = @(
        Get-ChildItem -Path Cert:\LocalMachine\Root |
            Where-Object { $_.Thumbprint -eq $developmentRoot.Thumbprint }
    ).Count -gt 0
    $trustedForSign = $false
    $crlSHA = (Get-FileHash -Algorithm SHA256 -LiteralPath $crlFile).Hash
    try {
        Write-Host 'DEVELOPMENT SIGNING: verify/install existing code-signing root and current CRL on AdminBox'
        Invoke-Checked $releaseTool @(
            'trust-root',
            '-cert', $rootCertFile,
            '-crl', $crlFile,
            '-confirm-lab-root-install'
        )
        $trustedForSign = $true

        Write-Host "SIGN PACKAGE: $ReleaseID (existing keys only)"
        Invoke-Checked $releaseTool @(
            'sign-package', '-keys', $KeysDirectory,
            '-release-id', $ReleaseID,
            '-installer', (Join-Path $unsigned 'fi-install.exe'),
            '-bin', $unsigned,
            '-out', $pkg
        )
    } finally {
        if ($trustedForSign -and -not $rootWasPresent) {
            Write-Host 'DEVELOPMENT SIGNING: remove transaction-installed code-signing root and CRL'
            Invoke-Checked $releaseTool @(
                'untrust-root',
                '-cert-sha256', $ExpectedSigningRootSHA256,
                '-crl-sha256', $crlSHA,
                '-confirm-lab-root-remove'
            )
            Write-Host 'DEVELOPMENT SIGNING: temporary LocalMachine root/CRL trust removed'
        } elseif ($rootWasPresent) {
            Write-Host 'DEVELOPMENT SIGNING: root was trusted before this build; preserving existing host trust'
        }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $pkg 'manifest.p7s'))) {
        throw 'Signed manifest missing.'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $pkg 'release-trust.p7s'))) {
        throw 'Signed release policy missing.'
    }
    $packageRootSHA = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $pkg 'iss-lab-code-signing-root.cer')).Hash
    if ($packageRootSHA -ine $ExpectedSigningRootSHA256) {
        throw "Signed package has unexpected trust root: $packageRootSHA"
    }
    $hashFile = Join-Path $OutputRoot 'signed-package-sha256.txt'
    Get-ChildItem -LiteralPath $pkg -Recurse -File |
        Sort-Object FullName |
        ForEach-Object {
            $relative = $_.FullName.Substring($pkg.Length).TrimStart('\')
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash
            "$hash  $relative"
        } | Set-Content -LiteralPath $hashFile -Encoding ascii

    Write-Host "PACKAGE SIGNED: $pkg"
    Write-Host "HASH INVENTORY: $hashFile"
    Write-Host 'No keys were generated, replaced, copied to the package, or changed.'
    Write-Host 'Copy only signed-package to 22B using the existing WinRM path.'
} finally {
    Set-Location $original
    Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
}
