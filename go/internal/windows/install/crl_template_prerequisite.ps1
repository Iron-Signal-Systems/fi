# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use governed by repository LICENSE.
# Embedded domain-side prerequisite. No mutation without explicit mode.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
Add-Type -AssemblyName System.DirectoryServices
$Source = 'FI-Batch-Signing'
$Target = 'FI-CRL-API-Server'
$EKU = '1.3.6.1.5.5.7.3.1'
$CA = $env:FI_CRL_TEMPLATE_CA
$Apply = $env:FI_CRL_TEMPLATE_MODE -eq 'provision'
if ($CA -notmatch '^[A-Za-z0-9.-]+\\[^\\\r\n]+$') { throw 'Exact CA host and name required' }
$DC = [string]((Get-ADDomainController -Discover -Writable).HostName | Select-Object -First 1)
$NC = [string]((Get-ADRootDSE -Server $DC).configurationNamingContext | Select-Object -First 1)
if (-not $DC -or -not $NC) { throw 'AD discovery failed' }
$PKI = "CN=Public Key Services,CN=Services,$NC"
$Templates = "CN=Certificate Templates,$PKI"
$OIDPath = "CN=OID,$PKI"
$SourceDN = "CN=$Source,$Templates"
$TargetDN = "CN=$Target,$Templates"
function Single($value) {
    $v = @($value | ForEach-Object { $_ })
    if ($v.Count -ne 1) { throw 'Expected one AD attribute value' }
    $v[0]
}
function Binary($value) {
    if ($value -is [byte[]]) { return ,([byte[]]$value) }
    $v = @($value)
    if ($v.Count -eq 1 -and $v[0] -is [byte[]]) { return ,([byte[]]$v[0]) }
    return ,([byte[]]$v)
}
function Read-Dacl($dn) {
    $entry = New-Object System.DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$DC/$dn"
    try {
        $entry.PSBase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        $entry.PSBase.RefreshCache()
        $entry.PSBase.ObjectSecurity.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    } finally { $entry.PSBase.Dispose() }
}
function Verify-Template($obj,$attributes,$dacl) {
    foreach ($name in $attributes.Keys) {
        $expected = $attributes[$name]
        $observed = $obj.$name
        if ($expected -is [byte[]]) {
            if ([Convert]::ToBase64String((Binary $observed)) -cne [Convert]::ToBase64String($expected)) { throw "Template binary mismatch: $name" }
        } elseif ($expected -is [int]) {
            if ([int](Single $observed) -ne $expected) { throw "Template integer mismatch: $name" }
        } else {
            $a = @($expected | Sort-Object)
            $b = @($observed | Sort-Object)
            if ($a.Count -ne $b.Count -or @(Compare-Object -ReferenceObject $a -DifferenceObject $b).Count -ne 0) { throw "Template attribute mismatch: $name" }
        }
    }
    if ((Read-Dacl $obj.DistinguishedName) -cne $dacl) { throw 'Template DACL differs from approved FI signing template' }
}
$src = Get-ADObject -Server $DC -Identity $SourceDN -Properties *
$schema = [int](Single $src.'msPKI-Template-Schema-Version')
$keySize = [int](Single $src.'msPKI-Minimal-Key-Size')
$privateFlags = [int](Single $src.'msPKI-Private-Key-Flag')
$flags = [int](Single $src.flags)
$usage = Binary $src.pKIKeyUsage
$providers = [string[]]@($src.pKIDefaultCSPs)
if ($schema -lt 3 -or $keySize -lt 3072 -or ($privateFlags -band 0x111) -ne 0 -or ($flags -band 0x40) -eq 0 -or ($flags -band 0x80) -ne 0) { throw 'Source template fails machine key security policy' }
if ($usage.Length -lt 1 -or $usage[0] -ne 128) { throw 'Source template is not signature only' }
for ($i=1; $i -lt $usage.Length; $i++) { if ($usage[$i] -ne 0) { throw 'Source has additional key usage bits' } }
if ($providers.Count -ne 1 -or $providers[0] -notmatch 'Microsoft Software Key Storage Provider$') { throw 'Unexpected source provider' }
$dacl = Read-Dacl $SourceDN
if (-not $dacl) { throw 'Source DACL unavailable' }
$cas = @(Get-ADObject -Server $DC -SearchBase "CN=Enrollment Services,$PKI" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties certificateTemplates,dNSHostName)
$selected = @($cas | Where-Object { "$($_.dNSHostName)\$($_.Name)" -ieq $CA })
if ($selected.Count -ne 1) { throw 'Exact selected enterprise CA not found' }
$caObject = $selected[0]
$before = [string[]]@($caObject.certificateTemplates)
foreach ($n in @('FI-Transport-Client','FI-Batch-Signing','FI-Receiver-TLS')) {
    if ($before -notcontains $n) { throw "Selected CA missing prerequisite $n" }
}
foreach ($other in $cas) {
    if ($other.DistinguishedName -ne $caObject.DistinguishedName -and $other.certificateTemplates -contains $Target) { throw 'CRL template published by another CA' }
}
$attrs = @{}
foreach ($n in @('flags','msPKI-Template-Schema-Version','msPKI-Minimal-Key-Size','msPKI-Private-Key-Flag','msPKI-Enrollment-Flag','msPKI-RA-Signature','pKIDefaultKeySpec','pKIMaxIssuingDepth')) {
    if ($null -ne $src.$n) { $attrs[$n] = [int](Single $src.$n) }
}
foreach ($n in @('msPKI-RA-Application-Policies','msPKI-RA-Policies','pKIDefaultCSPs','pKICriticalExtensions')) {
    $v = [string[]]@($src.$n | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($v.Count -gt 0) { $attrs[$n] = $v }
}
foreach ($n in @('pKIExpirationPeriod','pKIOverlapPeriod')) {
    if ($null -eq $src.$n) { throw "Missing source $n" }
    $attrs[$n] = Binary $src.$n
}
$attrs['msPKI-Certificate-Application-Policy'] = $EKU
$attrs['pKIExtendedKeyUsage'] = $EKU
$attrs['pKIKeyUsage'] = [byte[]]$usage
$attrs['msPKI-Certificate-Name-Flag'] = [int]0x18000000
$attrs['msPKI-Enrollment-Flag'] = [int]($attrs['msPKI-Enrollment-Flag'] -band (-bnot 0x20))
$attrs['flags'] = [int]($attrs['flags'] -band (-bnot 0x20))
$existing = @(Get-ADObject -Server $DC -SearchBase $Templates -LDAPFilter "(cn=$Target)" -Properties *)
if ($existing.Count -gt 1) { throw 'Ambiguous CRL template' }
if ($existing.Count -eq 0) {
    if (-not $Apply) { throw 'Dedicated CRL template absent; domain provisioning is required' }
    if ($before -contains $Target) { throw 'CA publication references missing template; refusing repair' }
    $forestOID = [string](Single (Get-ADObject -Server $DC -Identity $OIDPath -Properties 'msPKI-Cert-Template-OID').'msPKI-Cert-Template-OID')
    if ($forestOID -notmatch '^[0-9]+(\.[0-9]+)+$') { throw 'Forest OID unavailable' }
    do {
        $p1 = Get-Random -Minimum 1000000 -Maximum 99999999
        $p2 = Get-Random -Minimum 10000000 -Maximum 99999999
        $oid = "$forestOID.$p1.$p2"
        $oidName = "$p2.$([guid]::NewGuid().ToString('N'))"
        $collision = Get-ADObject -Server $DC -SearchBase $PKI -LDAPFilter "(|(cn=$oidName)(msPKI-Cert-Template-OID=$oid))"
    } while ($collision)
    $attrs['msPKI-Cert-Template-OID'] = $oid
    $attrs['revision'] = [int]100
    $attrs['msPKI-Template-Minor-Revision'] = [int]0
    New-ADObject -Server $DC -Name $oidName -Type 'msPKI-Enterprise-Oid' -Path $OIDPath -OtherAttributes @{displayName=$Target;flags=[int]1;'msPKI-Cert-Template-OID'=$oid}
    New-ADObject -Server $DC -Name $Target -DisplayName $Target -Type 'pKICertificateTemplate' -Path $Templates -OtherAttributes $attrs
    $entry = New-Object System.DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$DC/$TargetDN"
    try {
        $entry.PSBase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        $entry.PSBase.RefreshCache()
        $acl = $entry.PSBase.ObjectSecurity
        $acl.SetSecurityDescriptorSddlForm($dacl,[System.Security.AccessControl.AccessControlSections]::Access)
        $entry.PSBase.ObjectSecurity = $acl
        $entry.PSBase.CommitChanges()
    } finally { $entry.PSBase.Dispose() }
    $obj = Get-ADObject -Server $DC -Identity $TargetDN -Properties *
} else {
    $obj = $existing[0]
    $oid = [string](Single $obj.'msPKI-Cert-Template-OID')
    if ($oid -notmatch '^[0-9]+(\.[0-9]+)+$') { throw 'Invalid CRL template OID' }
    $attrs['msPKI-Cert-Template-OID'] = $oid
}
$oids = @(Get-ADObject -Server $DC -SearchBase $PKI -LDAPFilter "(msPKI-Cert-Template-OID=$oid)")
$oidObjects = @($oids | Where-Object ObjectClass -eq 'msPKI-Enterprise-Oid')
$templateObjects = @($oids | Where-Object ObjectClass -eq 'pKICertificateTemplate')
if ($oidObjects.Count -ne 1 -or $templateObjects.Count -ne 1 -or $templateObjects[0].DistinguishedName -ne $TargetDN) { throw 'CRL OID ownership ambiguous' }
Verify-Template $obj $attrs $dacl
if ($before -notcontains $Target) {
    if (-not $Apply) { throw 'Verified dedicated template is not published; domain provisioning is required' }
    & "$env:SystemRoot\System32\certutil.exe" -config $CA -dc $DC -SetCATemplates "+$Target"
    if ($LASTEXITCODE -ne 0) { throw 'Publication failed; verified template retained for inspection' }
}
$after = Get-ADObject -Server $DC -Identity $caObject.DistinguishedName -Properties certificateTemplates
foreach ($n in @($before)+@($Target)) {
    if ($after.certificateTemplates -notcontains $n) { throw "CA publication readback missing $n" }
}
$published = & "$env:SystemRoot\System32\certutil.exe" -config $CA -CATemplates
if ($LASTEXITCODE -ne 0 -or -not ($published -match [regex]::Escape($Target))) { throw 'CA runtime publication readback failed' }
Write-Output "FI_CRL_TEMPLATE_PASS ca=$CA oid=$oid"
