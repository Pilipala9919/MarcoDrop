# SPDX-License-Identifier: GPL-3.0-only
# Requires Windows PowerShell 5.1+ or PowerShell 7 x64, WDK DevCon and a pinned control bundle.
[CmdletBinding(DefaultParameterSetName='GuestPreflight')]
param(
    [Parameter(Mandatory)][string]$BundleDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$ExpectedManifestSha256,
    [string]$ReportFile,
    [Parameter(Mandatory,ParameterSetName='GuestRun')][switch]$RunInGuest,
    [Parameter(Mandatory,ParameterSetName='HostPreflight')][switch]$PreflightOnBuildMachine,
    [Parameter(Mandatory,ParameterSetName='HostRun')][switch]$RunOnBuildMachine
)
$ErrorActionPreference = 'Stop'
$apply = [bool]($RunInGuest -or $RunOnBuildMachine)
$hostMode = [bool]($PreflightOnBuildMachine -or $RunOnBuildMachine)
$locks = [Collections.Generic.List[IO.FileStream]]::new()
$addedTrust = [Collections.Generic.List[string]]::new()
$proof = [Collections.Generic.List[object]]::new()
$writer = $null
$cert = $null
$mutex = $null
$locked = $false
$markerKey = '{d957174a-48eb-4dbf-b713-65fe052fa1cb} 2'

function Write-Record($Event,$Details) {
    $line = [ordered]@{Utc=[datetime]::UtcNow.ToString('o'); Event=$Event; Details=$Details} | ConvertTo-Json -Depth 9 -Compress
    $writer.WriteLine($line)
    $writer.Flush()
}

function Open-PinnedFile([string]$Path,[string]$Sha256) {
    $item = Get-Item -LiteralPath $Path
    if ($item -isnot [IO.FileInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $Sha256 -notmatch '\A[0-9a-fA-F]{64}\z') { throw "Invalid pinned file: $Path" }
    $stream = [IO.File]::Open($item.FullName,'Open','Read','Read')
    $locks.Add($stream)
    if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $Sha256) { throw "Pinned hash mismatch: $Path" }
}

function Confirm-Location($Manifest) {
    if (![Environment]::Is64BitProcess -or ![Environment]::Is64BitOperatingSystem) { throw 'The controls require a 64-bit Windows process.' }
    if (!$Manifest.hostComputer -or $Manifest.hostBuild -notmatch '\A\d+\.\d+\z') { throw 'Manifest build identity is missing.' }
    $win = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if (("$($win.CurrentBuildNumber).$($win.UBR)") -cne $Manifest.hostBuild) { throw 'Windows build and update revision differ from the manifest.' }
    $sameMachine = [string]::Equals([Environment]::MachineName,[string]$Manifest.hostComputer,[StringComparison]::OrdinalIgnoreCase)
    if ($hostMode) {
        if (!$sameMachine) { throw 'Build-machine mode requires the machine named in the pinned manifest.' }
    } else {
        if ($sameMachine) { throw 'Guest mode refuses the build machine.' }
        $system = Get-CimInstance Win32_ComputerSystem -Property Manufacturer,Model -OperationTimeoutSec 12
        $guest = switch ([string]$system.Manufacturer) {
            'Microsoft Corporation' { $system.Model -eq 'Virtual Machine' }
            'VMware, Inc.' { $system.Model -like 'VMware Virtual Platform' -or $system.Model -like 'VMware[0-9]*' }
            'innotek GmbH' { $system.Model -eq 'VirtualBox' }
            'Oracle Corporation' { $system.Model -eq 'VirtualBox' }
            default { $false }
        }
        if (!$guest) { throw 'Guest mode requires recognized virtual machine firmware manufacturer and model.' }
    }
    if ($apply -and !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Applying controls requires an elevated shell in the selected machine.' }
}

function Confirm-Variant($Variant) {
    $minor = [int]$Variant.minor
    $name = [MarcoDrop.LoadControl.Packages]::BaseName($minor)
    $dir = Get-Item -LiteralPath (Join-Path $bundle $minor)
    if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected control package directory.' }
    $entries = @(Get-ChildItem -LiteralPath $dir.FullName -Force)
    if ($entries.Count -ne 3) { throw 'A control package must contain exactly its INF, DLL and catalog.' }
    foreach ($ext in 'inf','dll','cat') {
        $file = Join-Path $dir.FullName "$name.$ext"
        if ($entries.Name -notcontains "$name.$ext") { throw "Unexpected control filename: $file" }
        Open-PinnedFile $file $Variant.files.$ext
    }
    # Independently reproduced from the two root-only INFs. Identical bytes
    # rule out a substituted PCI/network target or an added install directive.
    $rootInfPins = @{
        33='C6EF38DE11BC39E22F30BB7CF09B4A90330851ACC9FC51194E4BA3E09838DD29'
        35='6F6C866C30549FDB7D9E4A83EC212D77F5EB59FD0A633A2476220488BCE4E317'
    }
    if ($Variant.files.inf -ne $rootInfPins[$minor]) { throw 'The software root INF does not match the reviewed source.' }
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode([IO.File]::ReadAllBytes((Join-Path $dir.FullName "$name.cat")))
    if ($cms.ContentInfo.ContentType.Value -ne '1.3.6.1.4.1.311.10.1' -or $cms.SignerInfos.Count -ne 1 -or
        $cms.SignerInfos[0].DigestAlgorithm.Value -ne '2.16.840.1.101.3.4.2.1' -or
        [Convert]::ToBase64String($cms.SignerInfos[0].Certificate.RawData) -cne [Convert]::ToBase64String($cert.RawData)) { throw 'Unexpected catalog identity.' }
    $cms.CheckSignature($true)
    [MarcoDrop.LoadControl.Packages]::CheckMembers($dir.FullName,$minor)
}

function Set-ScopedTrust($StoreName,[bool]$Add) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($StoreName,'LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadWrite, OpenExistingOnly')
        $matches = @($store.Certificates.Find('FindByThumbprint',$cert.Thumbprint,$false))
        foreach ($current in $matches) {
            if ([Convert]::ToBase64String($current.RawData) -cne [Convert]::ToBase64String($cert.RawData)) { throw 'Certificate lookup collision.' }
        }
        if ($Add -and !$matches.Count) { $store.Add($cert); $addedTrust.Add($StoreName) }
        elseif (!$Add -and $matches.Count) { $store.Remove($cert) }
        if (($store.Certificates.Find('FindByThumbprint',$cert.Thumbprint,$false).Count -gt 0) -ne $Add) { throw "Unexpected certificate store result: $StoreName" }
    } finally { $store.Dispose() }
}

function Get-ControlState([string]$InstanceId) {
    $keys = @('DEVPKEY_Device_HardwareIds','DEVPKEY_Device_DevNodeStatus','DEVPKEY_Device_ProblemCode','DEVPKEY_Device_ProblemStatus',
        'DEVPKEY_Device_Service','DEVPKEY_Device_DriverInfPath',$markerKey)
    $values = @{}
    foreach ($p in (Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $keys -ErrorAction Stop)) {
        if ($p.InstanceId -ne $InstanceId -or $values.ContainsKey($p.KeyName)) { throw 'Ambiguous root device properties.' }
        $values[$p.KeyName] = $p
    }
    [pscustomobject]@{InstanceId=$InstanceId; HardwareIds=$values.DEVPKEY_Device_HardwareIds.Data; NodeStatus=$values.DEVPKEY_Device_DevNodeStatus.Data
        ProblemCode=$values.DEVPKEY_Device_ProblemCode.Data; ProblemStatus=$values.DEVPKEY_Device_ProblemStatus.Data; Service=$values.DEVPKEY_Device_Service.Data
        PublishedInf=$values.DEVPKEY_Device_DriverInfPath.Data; MarkerType=[string]$values[$markerKey].Type; Marker=$values[$markerKey].Data }
}

function Read-ControlEvents([datetime]$From,[datetime]$Until,[string]$Name,[string]$InstanceId) {
    $provider = 'Microsoft-Windows-DriverFrameworks-UserMode'
    $time = "TimeCreated[@SystemTime >= '$($From.ToUniversalTime().ToString('o'))' and @SystemTime <= '$($Until.ToUniversalTime().ToString('o'))']"
    $filter = "*[System[Provider[@Name='$provider'] and (EventID=10117 or EventID=10121 or EventID=10115 or EventID=10116) and $time]]"
    try { $events = @(Get-WinEvent -LogName System -FilterXPath $filter -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }; $events = @() }
    foreach ($e in $events) {
        $xml = [xml]$e.ToXml()
        $data = [ordered]@{}
        foreach ($f in $xml.Event.EventData.Data) { $data[$f.GetAttribute('Name')] = $f.InnerText }
        foreach ($f in $xml.SelectNodes('/*[local-name()="Event"]/*[local-name()="UserData"]/*/*')) { $data[$f.LocalName] = $f.InnerText }
        if ($data.ServiceName -eq $Name -or $data.Driver -eq "$Name.dll" -or ($InstanceId -and $data.InstanceId -eq $InstanceId)) {
            [pscustomobject]@{EventId=$e.Id; RecordId=$e.RecordId; Utc=$e.TimeCreated.ToUniversalTime().ToString('o'); Fields=$data}
        }
    }
}

function Confirm-StagedControl($Variant,[string]$Published) {
    $minor = [int]$Variant.minor
    $name = [MarcoDrop.LoadControl.Packages]::BaseName($minor)
    $store = [MarcoDrop.LoadControl.Packages]::StoreDirectory($Published,$minor)
    foreach ($ext in 'inf','dll','cat') {
        if ((Get-FileHash -LiteralPath (Join-Path $store "$name.$ext")).Hash -ne $Variant.files.$ext) { throw 'Staged control differs from the pinned package.' }
    }
}

function Invoke-ControlUtility([string]$Exe,[string[]]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Exe
    # Arguments are fixed switches, validated IDs, or absolute Windows file
    # paths. Quotes/newlines and trailing slashes are not valid inputs here.
    $quoted = foreach ($arg in $Arguments) {
        if (!$arg -or $arg -match '["\r\n]' -or $arg.EndsWith('\')) { throw 'Invalid control tool argument.' }
        '"' + $arg + '"'
    }
    $start.Arguments = $quoted -join ' '
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        [pscustomobject]@{ReturnCode=$proc.ExitCode; Output=$stdout.GetAwaiter().GetResult(); ErrorOutput=$stderr.GetAwaiter().GetResult()}
    } finally { $proc.Dispose() }
}

function Invoke-Control($Variant) {
    $minor = [int]$Variant.minor
    $name = [MarcoDrop.LoadControl.Packages]::BaseName($minor)
    $hw = 'ROOT\' + $name.ToUpperInvariant()
    $dir = Join-Path $bundle $minor
    $prior = [MarcoDrop.LoadControl.Packages]::RootInventory($minor)
    if ($prior.Matching.Length) { throw "A root node for $hw already exists." }
    $published = $null
    $added = $false
    $attempted = $false
    $instance = $null
    $state = $null
    $d0 = $false
    $started = [datetime]::UtcNow
    try {
        $published = [MarcoDrop.LoadControl.Packages]::Stage($dir,$minor,[ref]$added)
        Write-Record 'PackageStaged' @{Minor=$minor; Published=$published; Added=$added}
        Confirm-StagedControl $Variant $published
        if (([MarcoDrop.LoadControl.Packages]::RootInventory($minor)).Matching.Length) { throw 'Root ownership changed before DevCon.' }
        $attempted = $true
        $command = Invoke-ControlUtility $devcon @('install',(Join-Path $dir "$name.inf"),$hw)
        $rc = $command.ReturnCode
        Write-Record 'DevconInstall' @{Minor=$minor; Command=$command}
        $watch = [Diagnostics.Stopwatch]::StartNew()
        do {
            $new = [MarcoDrop.LoadControl.Packages]::RootInventory($minor)
            if ($new.Matching.Length -gt 1) { throw 'Multiple control nodes appeared.' }
            if ($new.Matching.Length) {
                $instance = $new.Matching[0]
                if ($prior.AllIds -contains $instance) { throw 'A pre-existing root node changed ownership.' }
                $state = Get-ControlState $instance
                if (@($state.HardwareIds).Count -ne 1 -or $state.HardwareIds -notcontains $hw) { throw 'Control hardware changed during sampling.' }
                if ($state.PublishedInf -and $state.PublishedInf -ne $published) { throw 'Unexpected root package owner.' }
                $d0 = $state.PublishedInf -eq $published -and $state.Service -eq 'WUDFRd' -and
                    ($state.NodeStatus -band 8) -and $null -ne $state.ProblemCode -and $state.ProblemCode -eq 0 -and
                    $state.MarkerType -eq 'UInt32' -and $state.Marker -eq (200+$minor)
                if (($d0 -and $rc -eq 0) -or $state.ProblemCode -or $rc -ne 0) { break }
            } elseif ($rc -ne 0) { break }
            Start-Sleep -Milliseconds 400
        } while ($watch.Elapsed.TotalSeconds -lt 15)
        $outcome = if ($rc -ne 0) { 'InstallCommandFailed' } elseif ($d0) { 'D0Observed' }
            elseif ($state.ProblemCode) { 'DeviceStartFailed' } else { 'NoD0Evidence' }
        $result = [pscustomobject]@{Minor=$minor; Outcome=$outcome; HardwareId=$hw; State=$state}
        $proof.Add($result)
        Write-Record 'ControlResult' $result
    } finally {
        $end = [datetime]::UtcNow
        if ($attempted) {
            # DevCon may return an error after it creates ROOT\SYSTEM\nnnn.
            # Identify the new device by its exact HardwareIDs, even on that path.
            $after = [MarcoDrop.LoadControl.Packages]::RootInventory($minor)
            if ($after.Matching.Length -gt 1) { throw 'Ambiguous root cleanup. See the journal.' }
            if ($after.Matching.Length) {
                $instance = $after.Matching[0]
                if ($prior.AllIds -contains $instance) { throw 'Refusing to remove a pre-existing device.' }
                $owner = Get-ControlState $instance
                if (@($owner.HardwareIds).Count -ne 1 -or $owner.HardwareIds -notcontains $hw -or
                    ($owner.PublishedInf -and $owner.PublishedInf -ne $published)) { throw 'Root device owner changed before cleanup.' }
                $command = Invoke-ControlUtility $devcon @('remove',("@" + $instance))
                $rc = $command.ReturnCode
                Write-Record 'DevconRemove' @{Minor=$minor; Instance=$instance; Command=$command}
                if ($rc -ne 0 -or ([MarcoDrop.LoadControl.Packages]::RootInventory($minor)).Matching.Length) { throw 'Root removal could not be verified.' }
            }
        }
        if ($added) {
            Confirm-StagedControl $Variant $published
            $command = Invoke-ControlUtility "$env:SystemRoot/System32/pnputil.exe" @('/delete-driver',$published)
            $rc = $command.ReturnCode
            Write-Record 'PackageCleanup' @{Minor=$minor; Published=$published; Command=$command}
            if ($rc -ne 0 -or (Test-Path -LiteralPath (Join-Path "$env:SystemRoot/INF" $published))) { throw 'Package removal could not be verified.' }
        }
        if ($attempted) {
            try { $events = @(Read-ControlEvents $started $end $name $instance); Write-Record 'FrameworkEvents' @{Minor=$minor; Events=$events} }
            catch { Write-Record 'FrameworkEventsUnavailable' @{Minor=$minor; Reason=$_.Exception.Message} }
        }
    }
}

try {
    $bundleItem = Get-Item -LiteralPath $BundleDirectory
    if (!$bundleItem.PSIsContainer -or ($bundleItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected a local bundle directory.' }
    $bundle = $bundleItem.FullName
    $manifestPath = Join-Path $bundle 'manifest.json'
    Open-PinnedFile $manifestPath $ExpectedManifestSha256
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.schemaVersion -ne 1 -or @($manifest.variants).Count -ne 2 -or
        (@($manifest.variants.minor | Sort-Object) -join ',') -cne '33,35') { throw 'Unexpected control manifest.' }
    Confirm-Location $manifest
    Open-PinnedFile $PSCommandPath $manifest.toolSha256.'Invoke-GuestComparison.ps1'
    $helper = Join-Path $PSScriptRoot 'GuestPackages.cs'
    Open-PinnedFile $helper $manifest.toolSha256.'GuestPackages.cs'
    if (!('MarcoDrop.LoadControl.Packages' -as [type])) { Add-Type -Path $helper }
    $devcon = Join-Path $bundle 'devcon.exe'
    Open-PinnedFile $devcon $manifest.devconSha256
    $sig = Get-AuthenticodeSignature -LiteralPath $devcon
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
        throw 'The pinned DevCon is not signed by Microsoft.'
    }
    $certPath = Join-Path $bundle 'ControlSigner.cer'
    Open-PinnedFile $certPath $manifest.certificateSha256
    $der = [IO.File]::ReadAllBytes($certPath)
    if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($der) -ne 'Cert') { throw 'Expected a public DER certificate.' }
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
    $usage = $cert.Extensions['2.5.29.37']
    $constraints = $cert.Extensions['2.5.29.19']
    if ([Convert]::ToBase64String($cert.RawData) -cne [Convert]::ToBase64String($der) -or $cert.HasPrivateKey -or
        $cert.NotBefore.ToUniversalTime() -gt [datetime]::UtcNow -or $cert.NotAfter.ToUniversalTime() -lt [datetime]::UtcNow -or
        !$usage -or @($usage.EnhancedKeyUsages | ForEach-Object Value) -notcontains '1.3.6.1.5.5.7.3.3' -or
        ($constraints -and $constraints.CertificateAuthority)) { throw 'Expected a current code-signing leaf certificate.' }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    else { Add-Type -AssemblyName System.Security.Cryptography.Pkcs }
    foreach ($v in $manifest.variants) { Confirm-Variant $v }
    foreach ($minor in 33,35) {
        if (([MarcoDrop.LoadControl.Packages]::RootInventory($minor)).Matching.Length) { throw 'Existing control device detected. It will not be changed.' }
    }
    if (!$ReportFile) { $ReportFile = Join-Path ([IO.Path]::GetTempPath()) ("MarcoDrop-load-" + [guid]::NewGuid().ToString('N') + '.jsonl') }
    $report = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportFile)
    $writer = [IO.StreamWriter]::new([IO.File]::Open($report,'CreateNew','Write','Read'),[Text.UTF8Encoding]::new($false))
    Write-Record 'PreflightVerified' @{Applying=$apply; Mode=$PSCmdlet.ParameterSetName; Machine=[Environment]::MachineName; Build=$manifest.hostBuild; ManifestSha256=$ExpectedManifestSha256}
    if ($apply) {
        $mutex = [Threading.Mutex]::new($false,'Global\MarcoDropUmdfLoadControlComparison')
        $locked = $mutex.WaitOne(0)
        if (!$locked) { throw 'A control comparison is already running.' }
        foreach ($store in 'Root','TrustedPublisher') { Set-ScopedTrust $store $true; Write-Record 'CertificateAvailable' @{Store=$store; Added=$addedTrust.Contains($store)} }
        foreach ($v in ($manifest.variants | Sort-Object minor)) {
            $cat = Join-Path (Join-Path $bundle $v.minor) ("MarcoDropLoadControl" + $v.minor + '.cat')
            if ((Get-AuthenticodeSignature -LiteralPath $cat).Status -ne 'Valid') { throw 'Catalog is not trusted by this Windows installation.' }
            Invoke-Control $v
        }
    }
} catch {
    if ($writer) { Write-Record 'Error' @{Message=$_.Exception.GetBaseException().Message; Location=$_.ScriptStackTrace} }
    throw
} finally {
    $errors = [Collections.Generic.List[string]]::new()
    foreach ($store in 'TrustedPublisher','Root') {
        if ($addedTrust.Contains($store)) {
            try { Set-ScopedTrust $store $false; Write-Record 'CertificateRemoved' @{Store=$store} }
            catch { $errors.Add($_.Exception.Message) }
        }
    }
    if ($locked) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
    if ($writer) {
        try { Write-Record 'Finished' @{Observations=$proof.ToArray(); TrustCleanupErrors=$errors.ToArray()} }
        finally { $writer.Dispose() }
    }
    foreach ($stream in $locks) { $stream.Dispose() }
    if ($cert) { $cert.Dispose() }
    if ($errors.Count) { throw ($errors -join ' / ') }
}
[pscustomobject]@{Mode=$PSCmdlet.ParameterSetName; Report=$report; Observations=$proof.ToArray()}
