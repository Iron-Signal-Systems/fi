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
    [ValidateSet('windows-usn','windows-usn-storage-simplification')][string]$SourceBranch = 'windows-usn',
    [ValidatePattern('^$|^[A-Fa-f0-9]{40}
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $true

$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
$KeysDirectory = (Resolve-Path -LiteralPath $KeysDirectory).Path
# The isolated storage candidate is build-only and explicitly pinned.
if ($SourceBranch -eq 'windows-usn-storage-simplification') {
    if (-not $BuildOnly -or [string]::IsNullOrWhiteSpace($ExpectedCommit) -or
        [string]::IsNullOrWhiteSpace($ApprovedReleasePolicySHA256)) {
        throw 'Storage simplification requires -BuildOnly, -ExpectedCommit and -ApprovedReleasePolicySHA256.'
    }
}
if ([string]::IsNullOrWhiteSpace($ExpectedCommit)) {
    $commit = (& git -C $RepoRoot rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve checkout HEAD.' }
    $branch = (& git -C $RepoRoot branch --show-current).Trim()
    if ($LASTEXITCODE -ne 0 -or $branch -ne $SourceBranch) {
        throw "Unpinned preparation requires an active $SourceBranch checkout; found '$branch'"
    }
} else {
    $commit = $ExpectedCommit.ToLowerInvariant()
}
if ($commit -notmatch '^[a-fA-f0-9]{40}$') {
    throw 'AdminBox source is not a complete Git commit.'
}
$remoteHead = (& git -C $RepoRoot rev-parse "refs/remotes/origin/$SourceBranch").Trim()
if ($LASTEXITCODE -ne 0 -or $remoteHead -ine $commit) {
    throw "Approved commit $commit differs from fetched origin/$SourceBranch $remoteHead. Fetch the named branch and verify its full SHA first."
}
$short = $commit.Substring(0, 12)
if (-not $PSBoundParameters.ContainsKey('OutputRoot')) {
    $OutputRoot = "C:\FI-Release-Lab\usn-prepare-$short"
}
$destination = "C:\FI-USN-install-$short"
$releaseID = "iss-fi-usn-$short"

# Staging a new *signed package* is not an installation. It must be
# permitted on the dedicated existing FI development test server (ISS-FS-22B).
# The installer performs authenticated destructive replacement preflight and
# requires typed operator consent before touching FI-owned state.
if (-not $BuildOnly) {
    $target = Invoke-Command -ComputerName $ComputerName -Authentication Kerberos -ScriptBlock {
        $names = @('FICollector','FIGovernedRootCollector','FIUSNEngine','FISecurityEngine','FISender','FIUSNReader','FIObjReader','FICRLRefresher','FIRootConfigUpdater')
        $services = @(Get-Service -Name $names -ErrorAction SilentlyContinue)
        [pscustomobject]@{
            ServiceCount = [int]$services.Count
            FIDataPresent = [bool](Test-Path -LiteralPath 'C:\ProgramData\FI')
            FIProgramsPresent = [bool](Test-Path -LiteralPath 'C:\Program Files\FI')
        }
    }
    if ($null -eq $target) { throw "Cannot establish remote target status: $ComputerName" }
    Write-Host "TARGET: $ComputerName"
    Write-Host "EXISTING FI SERVICES: $($target.ServiceCount)"
    Write-Host "FI DATA PRESENT: $($target.FIDataPresent)"
    Write-Host "FI PROGRAMS PRESENT: $($target.FIProgramsPresent)"
    Write-Host "Package staging is allowed. Existing FI installation and custody are NOT modified by transfer."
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
        Write-Host 'No package transfer has occurred. This package can be staged on existing'
        Write-Host 'ISS-FS-22B for a separate explicitly approved FI-only development replacement.'
    } else {
        & $transferScript -SignedPackageRoot $packagePath -Destination $destination -ComputerName $ComputerName
        if (-not $?) { throw 'Signed package transfer or target verification failed.' }
        Write-Host "STAGED AND VERIFIED ON $($ComputerName): $destination"
        Write-Host 'Installation did NOT run, and no FI service was activated.'
        Write-Host 'NO INSTALL COMMAND: FI v1 requires an explicitly reviewed fresh fi.conf'
        Write-Host 'with one protected FI custody root on an existing captured NTFS volume.'
        Write-Host 'Install is permitted only after latest CI and signed FreeBSD SoR acceptance PASS.'
        Write-Host 'Retired dedicated-writer-disk topology and old installed fi.conf must NOT be reused.'
    }
} finally {
    # Never force-clean the developer checkout. Worktree removal only touches
    # the isolated, generated source, and refuses a modified worktree.
    & git -C $RepoRoot worktree remove $tempSource
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Isolated source could not be safely removed: $tempSource. Inspect it separately; original development checkout is unchanged."
    }
}
)][string]$ExpectedCommit = '',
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

# Staging a new *signed package* is not an installation. It must be
# permitted on the dedicated existing FI development test server (ISS-FS-22B).
# The installer performs authenticated destructive replacement preflight and
# requires typed operator consent before touching FI-owned state.
if (-not $BuildOnly) {
    $target = Invoke-Command -ComputerName $ComputerName -Authentication Kerberos -ScriptBlock {
        $names = @('FICollector','FIGovernedRootCollector','FIUSNEngine','FISecurityEngine','FISender','FIUSNReader','FIObjReader','FICRLRefresher','FIRootConfigUpdater')
        $services = @(Get-Service -Name $names -ErrorAction SilentlyContinue)
        [pscustomobject]@{
            ServiceCount = [int]$services.Count
            FIDataPresent = [bool](Test-Path -LiteralPath 'C:\ProgramData\FI')
            FIProgramsPresent = [bool](Test-Path -LiteralPath 'C:\Program Files\FI')
        }
    }
    if ($null -eq $target) { throw "Cannot establish remote target status: $ComputerName" }
    Write-Host "TARGET: $ComputerName"
    Write-Host "EXISTING FI SERVICES: $($target.ServiceCount)"
    Write-Host "FI DATA PRESENT: $($target.FIDataPresent)"
    Write-Host "FI PROGRAMS PRESENT: $($target.FIProgramsPresent)"
    Write-Host "Package staging is allowed. Existing FI installation and custody are NOT modified by transfer."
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
        Write-Host 'No package transfer has occurred. This package can be staged on existing'
        Write-Host 'ISS-FS-22B for a separate explicitly approved FI-only development replacement.'
    } else {
        & $transferScript -SignedPackageRoot $packagePath -Destination $destination -ComputerName $ComputerName
        if (-not $?) { throw 'Signed package transfer or target verification failed.' }
        Write-Host "STAGED AND VERIFIED ON $($ComputerName): $destination"
        Write-Host 'Installation did NOT run, and no FI service was activated.'
        Write-Host 'NO INSTALL COMMAND: FI v1 requires an explicitly reviewed fresh fi.conf'
        Write-Host 'with one protected FI custody root on an existing captured NTFS volume.'
        Write-Host 'Install is permitted only after latest CI and signed FreeBSD SoR acceptance PASS.'
        Write-Host 'Retired dedicated-writer-disk topology and old installed fi.conf must NOT be reused.'
    }
} finally {
    # Never force-clean the developer checkout. Worktree removal only touches
    # the isolated, generated source, and refuses a modified worktree.
    & git -C $RepoRoot worktree remove $tempSource
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Isolated source could not be safely removed: $tempSource. Inspect it separately; original development checkout is unchanged."
    }
}
