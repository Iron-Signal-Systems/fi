# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use governed by repository LICENSE.
# Embedded domain-side prerequisite. No mutation without explicit mode.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.DirectoryServices
$Source = 'FI-Batch-Signing'
$Target = 'FI-CRL-API-Server'
$EKU = '1.3.6.1.5.5.7.3.1'
$CA = $env:FI_CRL_TEMPLATE_CA
$Apply = $env:FI_CRL_TEMPLATE_MODE -eq 'provision'
$Plan = $env:FI_CRL_TEMPLATE_MODE -eq 'plan'
$Expected = $env:FI_CRL_TEMPLATE_EXPECTED
if ($env:FI_CRL_TEMPLATE_MODE -notin @('verify','plan','provision')) { throw 'Invalid template mode' }
if ($CA -notmatch '^[A-Za-z0-9.-]+\\[^\\\r\n]+$') { throw 'Exact CA host and name required' }
$DC = $env:FI_CRL_TEMPLATE_DC
if (-not $DC) {
    $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    try { $DC = $domain.FindDomainController([System.DirectoryServices.ActiveDirectory.LocatorOptions]::WriteableRequired).Name }
    finally { $domain.Dispose() }
}
if ($DC -notmatch '^[A-Za-z0-9.-]+$') { throw 'Invalid authoritative domain controller' }
$auth = [System.DirectoryServices.AuthenticationTypes]::Secure -bor [System.DirectoryServices.AuthenticationTypes]::Signing -bor [System.DirectoryServices.AuthenticationTypes]::Sealing
function Open-Entry([string]$dn) {
    $e = New-Object System.DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$DC/$dn"
    $e.PSBase.AuthenticationType = $auth
    return $e
}
$root = Open-Entry 'RootDSE'
try { $NC = [string]$root.PSBase.Properties['configurationNamingContext'].Value }
finally { $root.PSBase.Dispose() }
if (-not $NC -or ($env:FI_CRL_TEMPLATE_NC -and $NC -ine $env:FI_CRL_TEMPLATE_NC)) { throw 'AD configuration naming context changed' }

# Deliberately limited LDAP adapter: all reads and creates are confined to
# the discovered PKI naming context. No AD module installation is required.
function Get-ADObject {
    param([string]$Server,[string]$Identity,[string]$SearchBase,[string]$LDAPFilter,[string[]]$Properties)
    if ($Server -ine $DC) { throw 'Unexpected directory server' }
    $base = if ($Identity) { $Identity } else { $SearchBase }
    if (-not $base -or ($base -ine $PKI -and -not $base.EndsWith(","+$PKI,[StringComparison]::OrdinalIgnoreCase))) { throw 'Directory read escaped PKI scope' }
    $entry = Open-Entry $base
    $search = New-Object System.DirectoryServices.DirectorySearcher -ArgumentList (,$entry)
    try {
        $search.SearchScope = if ($Identity) { [System.DirectoryServices.SearchScope]::Base } else { [System.DirectoryServices.SearchScope]::Subtree }
        $search.Filter = if ($Identity) { '(objectClass=*)' } else { $LDAPFilter }
        $search.ReferralChasing = [System.DirectoryServices.ReferralChasingOption]::None
        $search.PageSize = 200
        $results = $search.FindAll()
        try {
            if ($Identity -and $results.Count -ne 1) { throw "Missing or ambiguous directory object: $Identity" }
            foreach ($result in $results) {
                $data = @{}
                foreach ($n in $result.Properties.PropertyNames) {
                    $v = $result.Properties[$n]
                    if ($v.Count -eq 1) { $data[$n] = $v[0] }
                    elseif ($v.Count -gt 1) { $data[$n] = @($v | ForEach-Object { $_ }) }
                }
                $classes = @($data['objectclass'])
                $data['ObjectClass'] = $classes[-1]
                $data['Name'] = [string]$data['cn']
                [pscustomobject]$data
            }
        } finally { $results.Dispose() }
    } finally { $search.Dispose(); $entry.PSBase.Dispose() }
}
function New-ADObject {
    param([string]$Server,[string]$Name,[string]$Type,[string]$Path,[string]$DisplayName,[hashtable]$OtherAttributes)
    if (-not $Apply -or $Server -ine $DC) { throw 'Unapproved directory creation' }
    if (($Type -eq 'pKICertificateTemplate' -and ($Path -ine $Templates -or $Name -cne $Target)) -or
        ($Type -eq 'msPKI-Enterprise-Oid' -and ($Path -ine $OIDPath -or $Name -notmatch '^[0-9]+\.[a-f0-9]{32}$')) -or
        $Type -notin @('pKICertificateTemplate','msPKI-Enterprise-Oid')) { throw 'Directory creation escaped FI template scope' }
    $parent = Open-Entry $Path
    try {
        $child = $parent.PSBase.Children.Add("CN=$Name",$Type)
        try {
            $child.PSBase.AuthenticationType = $auth
            if ($DisplayName) { $child.PSBase.Properties['displayName'].Value = $DisplayName }
            foreach ($n in $OtherAttributes.Keys) {
                $v = $OtherAttributes[$n]
                if ($v -is [byte[]]) { [void]$child.PSBase.Properties[$n].Add([byte[]]$v) }
                else { foreach ($item in @($v)) { [void]$child.PSBase.Properties[$n].Add($item) } }
            }
            $child.PSBase.CommitChanges()
        } finally { $child.PSBase.Dispose() }
    } finally { $parent.PSBase.Dispose() }
}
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
    $entry = Open-Entry $dn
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
            if ($a.Count -ne $b.Count -or ($a.Count -gt 0 -and @(Compare-Object -ReferenceObject $a -DifferenceObject $b).Count -ne 0)) { throw "Template attribute mismatch: $name" }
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
$state = 'ready'
$oid = ''
$forestOID = [string](Single (Get-ADObject -Server $DC -Identity $OIDPath -Properties 'msPKI-Cert-Template-OID').'msPKI-Cert-Template-OID')
if ($forestOID -notmatch '^[0-9]+(\.[0-9]+)+$') { throw 'Forest OID unavailable' }
if ($existing.Count -eq 0) {
    if ($before -contains $Target) { throw 'CA publication references missing template; refusing repair' }
    $state = 'create'
} else {
    $obj = $existing[0]
    $oid = [string](Single $obj.'msPKI-Cert-Template-OID')
    if ($oid -notmatch '^[0-9]+(\.[0-9]+)+$') { throw 'Invalid CRL template OID' }
    $attrs['msPKI-Cert-Template-OID'] = $oid
    Verify-Template $obj $attrs $dacl
    $oids = @(Get-ADObject -Server $DC -SearchBase $PKI -LDAPFilter "(msPKI-Cert-Template-OID=$oid)")
    if (@($oids | Where-Object ObjectClass -eq 'msPKI-Enterprise-Oid').Count -ne 1 -or @($oids | Where-Object ObjectClass -eq 'pKICertificateTemplate').Count -ne 1) { throw 'CRL OID ownership ambiguous' }
    if ($before -notcontains $Target) { $state = 'publish' }
}
# Hash the full source-derived policy, DACL, selected CA and exact discovered
# publication state, using sorted values. A new OID is derived only on apply.
$canonical = [ordered]@{version='FI-CRL-TEMPLATE-V1';dc=$DC;nc=$NC;ca=$CA;forestOID=$forestOID;state=$state;oid=$oid;sourceOID=[string]$src.'msPKI-Cert-Template-OID';sourceDacl=$dacl;publication=@($before | Sort-Object);attributes=@(
    foreach ($n in @($attrs.Keys | Sort-Object)) {
        $v = $attrs[$n]
        $encoded = if ($v -is [byte[]]) { [Convert]::ToBase64String($v) } else { @($v | ForEach-Object { [string]$_ } | Sort-Object) }
        [ordered]@{name=$n;value=$encoded}
    }
)}
$sha = [System.Security.Cryptography.SHA256]::Create()
try { $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($canonical | ConvertTo-Json -Compress -Depth 8)))).Replace('-','').ToLowerInvariant() }
finally { $sha.Dispose() }
if ($Plan) { Write-Output "FI_CRL_TEMPLATE_PLAN state=$state oid=$oid digest=$digest"; return }
if ($Expected -and $digest -cne $Expected) { throw 'CRL template state or source security changed after approval' }
if (-not $Apply -and $state -ne 'ready') { throw 'Dedicated CRL template provisioning is required' }
if ($state -eq 'create') {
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
    $entry = Open-Entry $TargetDN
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
$published = & "$env:SystemRoot\System32\certutil.exe" -config $CA -dc $DC -CATemplates
if ($LASTEXITCODE -ne 0 -or -not ($published -match ('(?i)\b'+[regex]::Escape($Target)+'\b'))) { throw 'CA runtime publication readback failed' }
Write-Output "FI_CRL_TEMPLATE_PASS ca=$CA oid=$oid"
