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
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Fa-f0-9]{64}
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
$branch = (& git -C $RepoRoot branch --show-current).Trim()
if ($LASTEXITCODE -ne 0 -or $branch -ne 'windows-usn') {
    throw "Source must be on windows-usn; found $branch"
}
$changes = @(& git -C $RepoRoot status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $changes.Count -ne 0) {
    throw 'Source checkout contains uncommitted or untracked changes. Refusing to sign.'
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
        'fi-usn-reader.exe' = './cmd/fi-usn'
        'fi-obj-reader.exe' = './cmd/fi-obj'
        'fi-crl-refresher.exe' = './cmd/fi-crl-refresh'
        'fi-sender.exe' = './cmd/fi-sender'
    }
    foreach ($entry in $targets.GetEnumerator()) {
        Write-Host "BUILD: $($entry.Key)"
        Invoke-Checked 'go' @('build', '-trimpath', '-o', (Join-Path $unsigned $entry.Key), $entry.Value)
    }
    $releaseTool = Join-Path $unsigned 'fi-release-lab.exe'
    Invoke-Checked 'go' @('build', '-trimpath', '-o', $releaseTool, './cmd/fi-release-lab')

    # Refresh only the code-signing revocation document, using the existing
    # root certificate and private key; do not generate a new trust authority.
    Write-Host 'VERIFY / REFRESH DEVELOPMENT SIGNING CRL'
    Invoke-Checked $releaseTool @('refresh-signing-crl', '-keys', $KeysDirectory)

    Write-Host "SIGN PACKAGE: $ReleaseID (existing keys only)"
    Invoke-Checked $releaseTool @(
        'sign-package', '-keys', $KeysDirectory,
        '-release-id', $ReleaseID,
        '-installer', (Join-Path $unsigned 'fi-install.exe'),
        '-bin', $unsigned,
        '-out', $pkg
    )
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
)][string]$ExpectedReleasePolicySHA256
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
$branch = (& git -C $RepoRoot branch --show-current).Trim()
if ($LASTEXITCODE -ne 0 -or $branch -ne 'windows-usn') {
    throw "Source must be on windows-usn; found $branch"
}
$changes = @(& git -C $RepoRoot status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $changes.Count -ne 0) {
    throw 'Source checkout contains uncommitted or untracked changes. Refusing to sign.'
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
        'fi-usn-reader.exe' = './cmd/fi-usn'
        'fi-obj-reader.exe' = './cmd/fi-obj'
        'fi-crl-refresher.exe' = './cmd/fi-crl-refresh'
        'fi-sender.exe' = './cmd/fi-sender'
    }
    foreach ($entry in $targets.GetEnumerator()) {
        Write-Host "BUILD: $($entry.Key)"
        Invoke-Checked 'go' @('build', '-trimpath', '-o', (Join-Path $unsigned $entry.Key), $entry.Value)
    }
    $releaseTool = Join-Path $unsigned 'fi-release-lab.exe'
    Invoke-Checked 'go' @('build', '-trimpath', '-o', $releaseTool, './cmd/fi-release-lab')

    Write-Host "SIGN PACKAGE: $ReleaseID (existing keys only)"
    Invoke-Checked $releaseTool @(
        'sign-package', '-keys', $KeysDirectory,
        '-release-id', $ReleaseID,
        '-installer', (Join-Path $unsigned 'fi-install.exe'),
        '-bin', $unsigned,
        '-out', $pkg
    )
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
