# SPDX-License-Identifier: GPL-3.0-only
# Single pinned ISO 3166-1 officially assigned alpha-2 table (249 codes) and
# conservative BIOS WRDD source policy shared across A-1 host, UEFI diagnostic,
# and production PowerShell readers. Mirrors drivers/ax101/regulatory_mcc_policy.h
# and drivers/ax101-acpi-probe/acpi_a1_wrdd_contract.h byte-for-byte.

$script:MarcoIso3166Alpha2TableId   = 'ISO-3166-1:2020-OBP-249'
$script:MarcoIso3166Alpha2Count     = 249
$script:MarcoBiosWrddSourcePolicyId = 'BiosWrddCnOnly_LinuxIwlwifiV6_12'

$script:MarcoIso3166Alpha2List = @(
    'AD','AE','AF','AG','AI','AL','AM','AO','AQ','AR','AS','AT','AU','AW','AX','AZ',
    'BA','BB','BD','BE','BF','BG','BH','BI','BJ','BL','BM','BN','BO','BQ','BR','BS','BT','BV','BW','BY','BZ',
    'CA','CC','CD','CF','CG','CH','CI','CK','CL','CM','CN','CO','CR','CU','CV','CW','CX','CY','CZ',
    'DE','DJ','DK','DM','DO','DZ',
    'EC','EE','EG','EH','ER','ES','ET',
    'FI','FJ','FK','FM','FO','FR',
    'GA','GB','GD','GE','GF','GG','GH','GI','GL','GM','GN','GP','GQ','GR','GS','GT','GU','GW','GY',
    'HK','HM','HN','HR','HT','HU',
    'ID','IE','IL','IM','IN','IO','IQ','IR','IS','IT',
    'JE','JM','JO','JP',
    'KE','KG','KH','KI','KM','KN','KP','KR','KW','KY','KZ',
    'LA','LB','LC','LI','LK','LR','LS','LT','LU','LV','LY',
    'MA','MC','MD','ME','MF','MG','MH','MK','ML','MM','MN','MO','MP','MQ','MR','MS','MT','MU','MV','MW','MX','MY','MZ',
    'NA','NC','NE','NF','NG','NI','NL','NO','NP','NR','NU','NZ',
    'OM',
    'PA','PE','PF','PG','PH','PK','PL','PM','PN','PR','PS','PT','PW','PY',
    'QA',
    'RE','RO','RS','RU','RW',
    'SA','SB','SC','SD','SE','SG','SH','SI','SJ','SK','SL','SM','SN','SO','SR','SS','ST','SV','SX','SY','SZ',
    'TC','TD','TF','TG','TH','TJ','TK','TL','TM','TN','TO','TR','TT','TV','TW','TZ',
    'UA','UG','UM','US','UY','UZ',
    'VA','VC','VE','VG','VI','VN','VU',
    'WF','WS',
    'YE','YT',
    'ZA','ZM','ZW'
)

$script:MarcoIso3166Alpha2Set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($cc in $script:MarcoIso3166Alpha2List) {
    [void]$script:MarcoIso3166Alpha2Set.Add($cc)
}

function Format-MarcoPrintableMccText([uint32]$Raw32) {
    if ($Raw32 -gt 0xFFFF) { return $null }
    $c0 = ($Raw32 -shr 8) -band 0xFF
    $c1 = $Raw32 -band 0xFF
    if ($c0 -ge 0x20 -and $c0 -le 0x7E -and $c1 -ge 0x20 -and $c1 -le 0x7E) {
        return ([string][char]$c0 + [string][char]$c1)
    }
    return $null
}

function Test-MarcoIso3166OfficiallyAssignedAlpha2([uint32]$Raw32) {
    if ($Raw32 -gt 0xFFFF) { return $false }
    $c0 = ($Raw32 -shr 8) -band 0xFF
    $c1 = $Raw32 -band 0xFF
    if ($c0 -lt 0x41 -or $c0 -gt 0x5A -or $c1 -lt 0x41 -or $c1 -gt 0x5A) { return $false }
    $code = [string][char]$c0 + [string][char]$c1
    return $script:MarcoIso3166Alpha2Set.Contains($code)
}

function Get-MarcoMccCodeTableClass([uint32]$Raw32) {
    if ($Raw32 -gt 0xFFFF) { return 'NonAlpha2OrOutOfRange' }
    if ($Raw32 -eq 0x3030) { return 'WorldDefault00' }
    if ($Raw32 -eq 0x5A5A) { return 'UnknownPlaceholderZZ' }
    $c0 = ($Raw32 -shr 8) -band 0xFF
    $c1 = $Raw32 -band 0xFF
    if ($c0 -lt 0x41 -or $c0 -gt 0x5A -or $c1 -lt 0x41 -or $c1 -gt 0x5A) {
        return 'NonAlpha2OrOutOfRange'
    }
    $code = [string][char]$c0 + [string][char]$c1
    if ($script:MarcoIso3166Alpha2Set.Contains($code)) {
        return 'OfficiallyAssignedIso3166Alpha2'
    }
    return 'UnassignedOrReservedAlpha2'
}

function Test-MarcoBiosWrddSourceTrusted([uint32]$Raw32) {
    # Conservative BIOS WRDD source policy mirroring Linux v6.12 iwlwifi
    # fw/acpi.c (iwl_acpi_get_mcc) & fw/uefi.c (iwl_uefi_get_wrdd): accept ONLY 'CN' (0x434E).
    return (Test-MarcoIso3166OfficiallyAssignedAlpha2 $Raw32) -and ($Raw32 -eq 0x434E)
}

function Resolve-MarcoBiosWrddMccEvaluation([uint32]$Raw32) {
    $text = Format-MarcoPrintableMccText $Raw32
    $cls = Get-MarcoMccCodeTableClass $Raw32
    $official = ($cls -ceq 'OfficiallyAssignedIso3166Alpha2')
    $trusted = Test-MarcoBiosWrddSourceTrusted $Raw32
    $biosCandOk = ($official -and $trusted)
    $biosCandDom = if ($biosCandOk) { $text } else { $null }
    $reason = if ($biosCandOk) {
        $null
    } elseif ($Raw32 -gt 0xFFFF) {
        "High16BitsNonZero(0x{0:X8})" -f $Raw32
    } elseif ($official -and (-not $trusted)) {
        "BiosWrddSourcePolicyOnlyTrustsCN($text)"
    } elseif ($cls -ceq 'UnassignedOrReservedAlpha2') {
        "NotOfficiallyAssignedIso3166Alpha2($text)"
    } elseif ($cls -ceq 'WorldDefault00') {
        'WorldDefault00NotSingleCountry'
    } elseif ($cls -ceq 'UnknownPlaceholderZZ') {
        'UnknownPlaceholderZZ'
    } else {
        "NonAlpha2OrOutOfRange(0x{0:X8})" -f $Raw32
    }
    return [pscustomobject]@{
        RawMccU32 = [uint32]$Raw32
        RawMccHex = ('0x{0:X8}' -f $Raw32)
        MccRaw16Hex = if ($Raw32 -le 0xFFFF) { '0x{0:X4}' -f $Raw32 } else { '0x{0:X8}' -f $Raw32 }
        RawMccText = $text
        CodeTableId = $script:MarcoIso3166Alpha2TableId
        CodeTableClass = $cls
        IsOfficiallyAssignedIso3166Alpha2 = $official
        SourcePolicyId = $script:MarcoBiosWrddSourcePolicyId
        SourceTrusted = $trusted
        SourceRejectionReason = $reason
        # Separate BIOS WRDD source candidate from the device's current effective runtime domain:
        # a single BIOS WRDD record can at most yield an accepted BIOS candidate ('CN'), never
        # independently prove the device's current active regulatory domain.
        BiosCandidateAccepted = $biosCandOk
        BiosCandidateDomain = $biosCandDom
        DeviceEffectiveRegulatoryDomainResolved = $false
        DeviceEffectiveRegulatoryDomain = $null
        DeviceEffectiveRegulatoryDomainStatus = 'PendingRuntimeVerification'
        SingleRegulatoryDomainResolved = $false
        EffectiveRegulatoryDomain = $null
        CanAuthorizeTx = $false
    }
}
