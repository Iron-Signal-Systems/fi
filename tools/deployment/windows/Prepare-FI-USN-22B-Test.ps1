# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the FI Source Review License.
# One AdminBox preparation command: audit the accepted policy, build/sign,
# verify and stage a fresh FI USN test package over WinRM. NO SMB/installation.
[CmdletBinding()]
param(
    [string]$RepoRoot = 'C:\Users\jwood.admin\src\fi',
    [string]$KeysDirectory = "$env:LOCALAPPDATA\ISS\FI\dev-signing-20261128",
    [string]$ComputerName = 'ISS-FS-22B.iss.local',
    [string]$ApprovedPriorPackage = 'C:\FI-USN-install-2e02201',
    [ValidatePattern('^$|^[A-Fa-f0-9]{64}$')][string]$ApprovedReleasePolicySHA256 = '',
    [switch]$BuildOnly,
    [string]$OutputRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $true

$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
$KeysDirectory = (Resolve-Path -LiteralPath $KeysDirectory).Path
$commit = (& git -C $RepoRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[a-fA-F0-9]{40}$') {
    throw 'AdminBox checkout HEAD is not a complete Git commit.'
}
$short = $commit.Substring(0, 12)
if (-not $PSBoundParameters.ContainsKey('OutputRoot')) {
    $OutputRoot = "C:\FI-Release-Lab\usn-prepare-$short"
}
$destination = "C:\FI-USN-install-$short"
$releaseID = "iss-fi-usn-$short"

# Refuse stale FI targets before signing or staging, preserving original custody.
if (-not $BuildOnly) {
$target = Invoke-Command -ComputerName $ComputerName -Authentication Kerberos -ScriptBlock {
    $names = @('FICollector','FISender','FIUSNReader','FIObjReader','FICRLRefresher')
    $services = @(Get-Service -Name $names -ErrorAction SilentlyContinue)
    [pscustomobject]@{
        ServiceCount = [int]$services.Count
        PersistentFI = [bool](Test-Path -LiteralPath 'C:\ProgramData\FI')
        InstalledFI = [bool](Test-Path -LiteralPath 'C:\Program Files\FI')
    }
}
if ($null -eq $target) { throw "Cannot establish FI-free status of $ComputerName" }
if ($target.ServiceCount -gt 0 -or $target.PersistentFI -or $target.InstalledFI) {
    throw "FRESH INSTALL BLOCKED: $ComputerName retains FI services or filesystem state. Do NOT delete original source custody; use an FI-free AD-joined VM or governed snapshot replacement."
}
Write-Host "FI-FREE TARGET VERIFIED: $ComputerName"
}


# An independently verified policy digest is required; never trust a fresh
# digest derived solely from the same local keys used for this signing run.
$approvedHash = $ApprovedReleasePolicySHA256
if ([string]::IsNullOrWhiteSpace($approvedHash)) {
    $approvedHash = Invoke-Command -ComputerName $ComputerName -Authentication Kerberos -ArgumentList $ApprovedPriorPackage -ScriptBlock {
        param([string]$reference)
        $installer = Join-Path $reference 'fi-install.exe'
        $policy = Join-Path $reference 'release-trust.json'
        if (-not (Test-Path -LiteralPath $installer -PathType Leaf) -or
            -not (Test-Path -LiteralPath $policy -PathType Leaf)) {
            throw 'No independent release policy on FI-free target; supply -ApprovedReleasePolicySHA256 from previously accepted evidence.'
        }
        if ((Get-AuthenticodeSignature -LiteralPath $installer).Status -ne 'Valid') {
            throw 'Previously accepted installer lacks valid Authenticode trust.'
        }
        (Get-FileHash -Algorithm SHA256 -LiteralPath $policy).Hash
    }
}
if ([string]$approvedHash -notmatch '^[A-Fa-f0-9]{64}$') {
    throw 'No independently approved release-policy digest available.'
}
$localPolicy = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $KeysDirectory 'release-trust.json')).Hash
if ($approvedHash -ine $localPolicy) {
    throw "Development signing policy differs from the accepted 22B reference: accepted=$approvedHash local=$localPolicy keys_directory=$KeysDirectory. Use the EXISTING signing directory that produced the accepted 22B package; do not generate new signing keys or overwrite a policy."
}

# Always compile from a clean, detached view of the exact committed source.
# A developer may have edited files, test artifacts, or untracked builds in
# the active checkout. None are deleted, staged, reset, copied, or signed.
$branch = (& git -C $RepoRoot branch --show-current).Trim()
if ($LASTEXITCODE -ne 0 -or $branch -ne 'windows-usn') {
    throw "Expected an active windows-usn development checkout; found '$branch'"
}
$remoteHead = (& git -C $RepoRoot rev-parse refs/remotes/origin/windows-usn).Trim()
if ($LASTEXITCODE -ne 0 -or $remoteHead -ine $commit) {
    throw "Local windows-usn commit $commit differs from fetched origin/windows-usn $remoteHead. Fetch and fast-forward first."
}

$sourceStatus = @(& git -C $RepoRoot status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect active development checkout' }
if ($sourceStatus.Count -ne 0) {
    Write-Host "ACTIVE DEVELOPMENT CHECKOUT HAS $($sourceStatus.Count) LOCAL/UNTRACKED CHANGES."
    Write-Host 'They will be preserved. Only the committed Git source will be built.'
}
$tempSource = Join-Path $env:TEMP ("fi-usn-source-$short-" + [guid]::NewGuid().ToString('N'))
Write-Host "CREATE ISOLATED SOURCE: $tempSource"
& git -C $RepoRoot worktree add --detach $tempSource $commit
if ($LASTEXITCODE -ne 0) { throw 'Could not create isolated source worktree; nothing was signed.' }

try {
    $sourceHead = (& git -C $tempSource rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $sourceHead -ine $commit) {
        throw "Isolated source commit differs from approved commit: $sourceHead"
    }
    $isolatedStatus = @(& git -C $tempSource status --porcelain --untracked-files=all)
    if ($LASTEXITCODE -ne 0 -or $isolatedStatus.Count -ne 0) {
        throw 'Isolated signing source is not clean; refusing to sign.'
    }

    $buildScript = Join-Path $tempSource 'tools\deployment\windows\Build-FI-USN-SignedPackage.ps1'
    $transferScript = Join-Path $tempSource 'tools\deployment\windows\Transfer-FI-USN-To22B.ps1'
    Write-Host "APPROVED SOURCE COMMIT: $commit"
    Write-Host "ACCEPTED RELEASE POLICY SHA256: $approvedHash"
    Write-Host "RELEASE ID: $releaseID"
    $buildArgs = @{
        RepoRoot = $tempSource
        KeysDirectory = $KeysDirectory
        ExpectedCommit = $commit
        ReleaseID = $releaseID
        OutputRoot = $OutputRoot
        ExpectedReleasePolicySHA256 = $approvedHash
    }
    & $buildScript @buildArgs
    if (-not $?) { throw 'Signed package creation failed. Nothing is being staged.' }

    $packagePath = Join-Path $OutputRoot 'signed-package'
    if ($BuildOnly) {
        Write-Host "SIGNED BUILD-ONLY PACKAGE READY: $packagePath"
        Write-Host "APPROVED COMMIT: $commit"
        Write-Host 'No WinRM transfer, installation, service activation, or 22B mutation occurred.'
        Write-Host 'Physical test remains blocked until an FI-free target and separate'
        Write-Host 'non-captured NTFS custody have been independently verified.'
    } else {
        & $transferScript -SignedPackageRoot $packagePath -Destination $destination -ComputerName $ComputerName
        if (-not $?) { throw 'Signed package transfer or target verification failed.' }
        Write-Host "STAGED AND VERIFIED ON FI-FREE $($ComputerName): $destination"
        Write-Host 'Installation did NOT run, and no FI service was activated.'
        Write-Host 'NO INSTALL COMMAND: a reviewed fresh configuration with separate'
        Write-Host 'non-captured NTFS custody is required before physical acceptance.'
    }
} finally {
    # Never force-clean the developer checkout. Worktree removal only touches
    # the isolated, generated source, and refuses a modified worktree.
    & git -C $RepoRoot worktree remove $tempSource
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Isolated source could not be safely removed: $tempSource. Inspect it separately; original development checkout is unchanged."
    }
}
