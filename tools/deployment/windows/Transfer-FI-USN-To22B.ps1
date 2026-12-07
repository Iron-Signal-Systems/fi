# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the FI Source Review License.
# WinRM-only deployment of a previously signed, reviewed FI test package.
# It does not install FI, modify certificates, or start any FI service.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SignedPackageRoot,
    [Parameter(Mandatory = $true)][string]$Destination,
    [string]$ComputerName = 'ISS-FS-22B.iss.local'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$SignedPackageRoot = (Resolve-Path -LiteralPath $SignedPackageRoot).Path.TrimEnd([char]92)
$required = @(
    'fi-install.exe', 'manifest.json', 'manifest.p7s',
    'release-trust.json', 'release-trust.p7s',
    'iss-lab-code-signing-root.cer', 'iss-lab-code-signing-root.crl',
    'bin\fi-collector.exe', 'bin\fi-governed-root-collector.exe',
    'bin\fi-governed-observation-engine.exe',
    'bin\fi-server-baseline.exe', 'bin\fi-volume-inventory.exe',
    'bin\fi-root-config-updater.exe', 'bin\fi-usn-reader.exe',
    'bin\fi-obj-reader.exe', 'bin\fi-crl-refresher.exe',
    'bin\fi-sender.exe'
)
foreach ($name in $required) {
    $path = Join-Path $SignedPackageRoot $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Signed package missing required file $name"
    }
}
if ($Destination -notmatch '^C:\\FI-USN-install-[A-Za-z0-9_.-]+$') {
    throw 'Use a fresh C:\FI-USN-install-<release> destination; legacy paths may not be overwritten.'
}
$expected = @{}
Get-ChildItem -LiteralPath $SignedPackageRoot -Recurse -File |
    ForEach-Object {
        $rel = $_.FullName.Substring($SignedPackageRoot.Length).TrimStart([char]92)
        $expected[$rel.ToLowerInvariant()] = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash
    }
$session = New-PSSession -ComputerName $ComputerName -Authentication Kerberos -ErrorAction Stop
try {
    Invoke-Command -Session $session -ArgumentList $Destination -ScriptBlock {
        param($dir)
        if (Test-Path -LiteralPath $dir) {
            throw "Destination already exists: $dir; refusing an overwrite."
        }
        New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
    }
    Copy-Item -Path (Join-Path $SignedPackageRoot '*') -Destination $Destination -Recurse -ToSession $session -ErrorAction Stop
    $received = @(Invoke-Command -Session $session -ArgumentList $Destination -ScriptBlock {
        param($dir)
        Get-ChildItem -LiteralPath $dir -Recurse -File |
            ForEach-Object {
                [pscustomobject]@{
                    Relative = $_.FullName.Substring($dir.Length).TrimStart([char]92)
                    SHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash
                }
            }
    })
    if ($received.Count -ne $expected.Count) {
        throw "Transferred file count $($received.Count) does not match expected $($expected.Count)"
    }
    foreach ($entry in $received) {
        $key = $entry.Relative.ToLowerInvariant()
        if (-not $expected.ContainsKey($key)) {
            throw "Unexpected transferred file $($entry.Relative)"
        }
        if ($expected[$key] -ine $entry.SHA256) {
            throw "SHA256 mismatch for transferred file $($entry.Relative)"
        }
    }
    $verifiedSignatures = @(Invoke-Command -Session $session -ArgumentList $Destination -ScriptBlock {
        param($dir)
        @('fi-install.exe', 'bin\fi-collector.exe',
          'bin\fi-governed-root-collector.exe', 'bin\fi-governed-observation-engine.exe',
          'bin\fi-server-baseline.exe',
          'bin\fi-volume-inventory.exe', 'bin\fi-root-config-updater.exe',
          'bin\fi-usn-reader.exe', 'bin\fi-obj-reader.exe',
          'bin\fi-crl-refresher.exe', 'bin\fi-sender.exe') | ForEach-Object {
            $file = Join-Path $dir $_
            [pscustomobject]@{ Name = $_; Status = [string](Get-AuthenticodeSignature -LiteralPath $file).Status }
        }
    })
    foreach ($entry in $verifiedSignatures) {
        if ($entry.Status -ne 'Valid') {
            throw "22B Authenticode validation failed: $($entry.Name): $($entry.Status)"
        }
    }
    Write-Host "WINRM TRANSFER PASS: $ComputerName => $Destination"
    Write-Host "FILES SHA256 VERIFIED: $($expected.Count)"
    Write-Host "ALL $($verifiedSignatures.Count) AUTHENTICODE SIGNATURES: Valid"
    Write-Host 'FI installer NOT started. Run it locally on 22B for one operator acceptance.'
} finally {
    Remove-PSSession $session -ErrorAction SilentlyContinue
}
