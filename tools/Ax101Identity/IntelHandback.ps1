# SPDX-License-Identifier: GPL-3.0-only
# Default: verify the installed Intel candidate without changing anything.
# -SaveBaseline FILE saves a new baseline while the Intel driver owns the card.
# -BaselineFile FILE validates that baseline; add -Apply only for an intended
# handback from a signed MarcoDrop package. Never initiates elevation or reboot.
[CmdletBinding(DefaultParameterSetName='Preflight')]
param(
    [Parameter(Mandatory, ParameterSetName='Capture')][string]$SaveBaseline,
    [Parameter(Mandatory, ParameterSetName='Saved')][string]$BaselineFile,
    [Parameter(ParameterSetName='Saved')][switch]$Apply,
    [switch]$Json
)
$outputAsJson = $Json
. (Join-Path $PSScriptRoot 'Watch-RoundTrip.ps1')
. (Join-Path $PSScriptRoot '../Ax101UserRadio/Read-Probe.ps1')

function Get-HandbackDevice {
    $devices = @(Get-PnpDevice -PresentOnly -InstanceId ($Ax101HardwareId + '\*') -ErrorAction Stop)
    if ($devices.Count -ne 1) { throw 'Exactly one matching AX101 must be present.' }
    $instance = $devices[0].InstanceId
    $props = Read-Ax101Properties $instance
    if (@($props['DEVPKEY_Device_HardwareIds'].Data)[0] -ne $Ax101HardwareId -or
        !$instance.StartsWith($Ax101HardwareId + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The physical AX101 identity does not match.'
    }
    $package = Read-Ax101BoundPackage $instance
    $escaped = $instance.Replace('\','\\').Replace("'","\'")
    $signatures = @(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='$escaped'" -OperationTimeoutSec 30 -ErrorAction Stop)
    if ($signatures.Count -ne 1 -or $signatures[0].DeviceID -ne $instance -or
        $signatures[0].IsSigned -ne $true -or !$signatures[0].Signer -or
        $signatures[0].DriverProviderName -ne $package.Provider -or $signatures[0].InfName -ne $package.Inf -or
        $signatures[0].DriverVersion -ne $package.Version) { throw 'Bound package signature or ownership is unverified.' }
    $detail = @{}
    $keys = 'DEVPKEY_Device_DriverInfSection','DEVPKEY_Device_MatchingDeviceId'
    foreach ($item in (Get-PnpDeviceProperty -InstanceId $instance -KeyName $keys -ErrorAction Stop)) {
        if ($item.InstanceId -ne $instance -or $detail.ContainsKey($item.KeyName)) { throw 'Ambiguous PnP installation details.' }
        $detail[$item.KeyName] = $item.Data
    }
    $after = Read-Ax101BoundPackage $instance
    foreach ($key in 'Service','Provider','Inf','Version') {
        if (!$package.$key -or $package.$key -ne $after.$key) { throw 'Binding changed during inspection.' }
    }
    $original = Get-ProbeOriginalInf $package.Inf
    $node = $props['DEVPKEY_Device_DevNodeStatus'].Data
    $code = $props['DEVPKEY_Device_ProblemCode'].Data
    $owner = if ($package.Service -match '^Netwtw[0-9]+$' -and $package.Provider -in 'Intel','Intel Corporation' -and
        $original -match '^netwtw\w*\.inf$') { 'Intel' }
        elseif (($package.Service -eq 'MarcoDropAx101' -and $package.Provider -eq 'MarcoDrop contributors' -and
                 $original -eq 'MarcoDropAx101.inf') -or
                ($package.Service -eq 'WUDFRd' -and $package.Provider -eq $ProbeProvider -and $original -in @($ProbeInfName, $FirmwareInfName, $AcpiA1ProbeInfName))) { 'MarcoDrop' }
        else { 'Other' }
    [pscustomobject]@{ Owner=$owner; InstanceId=$instance; HardwareId=$Ax101HardwareId; Service=$package.Service
        Provider=$package.Provider; Inf=$package.Inf; OriginalInf=$original; Version=$package.Version
        Signer=$signatures[0].Signer; Section=$detail['DEVPKEY_Device_DriverInfSection']; Model=$detail['DEVPKEY_Device_MatchingDeviceId']
        Healthy=($null -ne $node -and $null -ne $code -and ($node -band 8) -ne 0 -and $code -eq 0) }
}

function Get-HandbackFingerprint([string]$Inf) {
    if ($Inf -notmatch '^oem[0-9]+\.inf$') { throw 'Expected a published Windows INF name.' }
    $path = Join-Path ([Environment]::GetFolderPath('Windows')) ("INF/" + $Inf)
    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
    if ($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Catalog' -or !$sig.SignerCertificate) {
        throw 'Windows did not validate the installed INF against a signed catalog.'
    }
    $original = Get-ProbeOriginalInf $Inf
    $location = [Text.StringBuilder]::new(260)
    [uint32]$needed = 0
    if (![MarcoDrop.ProbeSetupApi]::SetupGetInfDriverStoreLocationW($Inf, [IntPtr]::Zero, [IntPtr]::Zero,
            $location, $location.Capacity, [ref]$needed)) { throw 'Could not locate the installed package.' }
    $catalogs = @(Get-ChildItem -LiteralPath (Split-Path -LiteralPath $location.ToString()) -Filter '*.cat' -File -ErrorAction Stop)
    if ($catalogs.Count -ne 1) { throw 'The installed Intel package must contain a single unambiguous catalog.' }
    $catalog = $catalogs[0]
    $catalogSignature = Get-AuthenticodeSignature -LiteralPath $catalog.FullName -ErrorAction Stop
    if ($catalogSignature.Status -ne 'Valid' -or $catalogSignature.SignerCertificate.Thumbprint -ne $sig.SignerCertificate.Thumbprint) {
        throw 'The stored catalog signer does not match the validated Intel INF.'
    }
    [pscustomobject]@{ InfSha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
        Catalog=$catalog.Name; CatalogSha256=(Get-FileHash -LiteralPath $catalog.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
        Certificate=$sig.SignerCertificate.Thumbprint; OriginalInf=$original }
}

function New-HandbackBaseline($Device) {
    if ($Device.Owner -ne 'Intel' -or !$Device.Healthy) { throw 'Baseline capture requires a healthy Intel binding.' }
    $fp = Get-HandbackFingerprint $Device.Inf
    [pscustomobject]@{ Schema=1; InstanceId=$Device.InstanceId; HardwareId=$Device.HardwareId
        Service=$Device.Service; Provider=$Device.Provider; Inf=$Device.Inf; OriginalInf=$Device.OriginalInf
        Version=$Device.Version; Signer=$Device.Signer; Section=$Device.Section; Model=$Device.Model
        InfSha256=$fp.InfSha256; Catalog=$fp.Catalog; CatalogSha256=$fp.CatalogSha256; Certificate=$fp.Certificate }
}

function Test-HandbackBaseline($Baseline, $Device) {
    if ($Baseline.Schema -ne 1 -or $Baseline.InstanceId -ne $Device.InstanceId -or
        $Baseline.HardwareId -ne $Ax101HardwareId -or $Baseline.Provider -notin 'Intel','Intel Corporation' -or
        $Baseline.Service -notmatch '^Netwtw[0-9]+$' -or $Baseline.OriginalInf -notmatch '^netwtw\w*\.inf$' -or
        $Baseline.Model -notin @($Ax101HardwareId, ($Ax101HardwareId -replace '&REV_11$','')) -or
        !$Baseline.Section -or !$Baseline.Signer -or $Baseline.InfSha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
        $Baseline.Certificate -notmatch '^[A-Fa-f0-9]{40}$') { throw 'Baseline does not identify this card and an Intel package.' }
    $fp = Get-HandbackFingerprint $Baseline.Inf
    foreach ($key in 'InfSha256','Catalog','CatalogSha256','Certificate','OriginalInf') {
        if ($Baseline.$key -ne $fp.$key) { throw "Stored Intel package differs from the baseline ($key)." }
    }
    if ($Device.Owner -eq 'Intel') {
        if (!$Device.Healthy) { throw 'Intel is bound but Windows does not report a healthy started device.' }
        foreach ($key in 'Service','Provider','Inf','OriginalInf','Version','Signer','Section','Model') {
            if ($Device.$key -ne $Baseline.$key) { throw "Active Intel binding differs from the baseline ($key)." }
        }
    }
}

function Invoke-IntelHandback {
    $device = Get-HandbackDevice
    if ($BaselineFile) {
        $baseline = Get-Content -LiteralPath $BaselineFile -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } else { $baseline = New-HandbackBaseline $device }
    Test-HandbackBaseline $baseline $device
    if ($device.Owner -notin 'Intel','MarcoDrop') { throw 'The adapter is owned by an unexpected driver.' }
    if (-not ('MarcoDrop.IntelHandback' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'IntelHandback.cs') -ErrorAction Stop }
    $applying = $Apply -and $device.Owner -eq 'MarcoDrop'
    if ($applying -and $device.OriginalInf -eq $AcpiA1ProbeInfName) {
        throw 'Candidate A-1 (MarcoDropAx101AcpiProbe) is restricted to read-only inspection in IntelHandback.ps1; use Invoke-AcpiA1WrddProbe.ps1 or Invoke-AwdlRadioSession.ps1 -RecoverPriorSessionOnly so canonical arrival-A and A-1 in-flight/drain evidence are enforced.'
    }
    if ($applying -and !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Applying requires an already elevated PowerShell session.' }
    $recheck = [Func[bool]]{
        $current = Get-HandbackDevice
        Test-HandbackBaseline $baseline $current
        foreach ($key in 'Owner','InstanceId','Service','Provider','Inf','OriginalInf','Version','Signer') {
            if ($device.$key -ne $current.$key) { return $false }
        }
        return $current.Owner -eq 'MarcoDrop'
    }
    $native = [MarcoDrop.IntelHandback]::SelectIntel($device.InstanceId,$baseline.Inf,$baseline.Provider,$baseline.Version,
        $baseline.Section,$baseline.Model,$applying,$recheck)
    if ($native -eq 'RebootRequired') { $state = 'RebootRequired' }
    elseif ($native -eq 'InstalledPendingVerification') {
        $state = 'HandbackUnverified'
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            try {
                $current = Get-HandbackDevice
                if ($current.Owner -eq 'Intel') {
                    Test-HandbackBaseline $baseline $current
                    $state = 'IntelBindingRestored'
                    break
                }
            } catch { $verificationError = $_.Exception.Message }
            Start-Sleep -Milliseconds 500
        } while ($timer.Elapsed.TotalSeconds -lt 20)
    } else {
        $current = Get-HandbackDevice
        Test-HandbackBaseline $baseline $current
        if ($device.Owner -ne $current.Owner -or $device.Inf -ne $current.Inf) { throw 'Binding changed during preflight.' }
        $state = if ($current.Owner -eq 'Intel') { 'AlreadyIntelNoHandoff' } else { 'CandidateVerified' }
    }
    if ($SaveBaseline) {
        $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SaveBaseline)
        $bytes = [Text.Encoding]::UTF8.GetBytes(($baseline | ConvertTo-Json))
        $stream = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
    }
    [pscustomobject]@{ State=$state; InstanceId=$device.InstanceId; IntelService=$baseline.Service
        IntelInf=$baseline.Inf; IntelVersion=$baseline.Version; CandidateVerified=$true
        ResultDetail=$verificationError }
}

if ($MyInvocation.InvocationName -ne '.') {
    try { $result = Invoke-IntelHandback } catch { $result = [pscustomobject]@{ State='Unverified'; Reason=$_.Exception.GetBaseException().Message } }
    if ($outputAsJson) { $result | ConvertTo-Json } else { $result }
    if ($result.State -in 'AlreadyIntelNoHandoff','CandidateVerified','IntelBindingRestored') { exit 0 }
    exit 1
}
