[CmdletBinding()]
param(
    [string]$WdkRoot,
    [string]$FirmwareFile,
    [switch]$AttestationCab,
    [switch]$ReplayModel,
    [switch]$UmdfIdentity,
    [switch]$UmdfColdClock,
    [switch]$UmdfBufferCapability,
    [switch]$UmdfFirmwareStaging,
    [switch]$UmdfAliveBoot,
    [switch]$UmdfAwdlRadio,
    [switch]$UmdfAcpiA1Probe,
    [ValidateSet('Default','AllowNullAndUnknown')][string]$A1PolicyMode = 'AllowNullAndUnknown',
    [switch]$ResetDiagnostics,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '../../artifacts/ax101-driver'),
    [switch]$LocalSign,
    [switch]$AliveOnly
)

# Device installation and machine certificate trust are separate from building.
$ErrorActionPreference = 'Stop'
if ($ResetDiagnostics -and !$UmdfColdClock) {
    throw '-ResetDiagnostics requires -UmdfColdClock.'
}
if (([int][bool]$UmdfColdClock + [int][bool]$UmdfIdentity + [int][bool]$UmdfBufferCapability + [int][bool]$UmdfFirmwareStaging + [int][bool]$UmdfAliveBoot + [int][bool]$UmdfAwdlRadio + [int][bool]$UmdfAcpiA1Probe) -gt 1) {
    throw 'Choose a single UMDF build target.'
}
$umdf = $UmdfIdentity -or $UmdfColdClock -or $UmdfBufferCapability -or $UmdfFirmwareStaging -or $UmdfAliveBoot -or $UmdfAwdlRadio -or $UmdfAcpiA1Probe
$umdfFirmware = $UmdfFirmwareStaging -or $UmdfAliveBoot -or $UmdfAwdlRadio
if ($LocalSign -and !$umdf) {
    throw '-LocalSign is available only for the UMDF probes.'
}
if ($umdfFirmware -and !$FirmwareFile) { throw 'UMDF firmware targets require the pinned firmware file.' }
if ($umdf -and (($FirmwareFile -and !$umdfFirmware) -or $AttestationCab -or $ReplayModel -or $AliveOnly)) {
    throw 'Build the UMDF probes separately from firmware and KMDF packages.'
}
if ($AliveOnly -and !$FirmwareFile) { throw 'The ALIVE-only boot probe requires its pinned firmware and license.' }
$kit = '10.0.26100.0'
$packageVersion = '10.0.26100.6584'
$wdkDigest = 'C393D03DFB640B5C92F546B32F6770EF68CD3AAF691956E7D66D8E2C28A1B55E'
$framework = '1.33'
$out = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
$firmwareName = 'iwlwifi-so-a0-hr-b0-89.ucode'
$licenseName = 'LICENCE.iwlwifi_firmware'
if ($AttestationCab -and -not $FirmwareFile) { throw 'The AX101 boot submission requires the pinned firmware and Intel license.' }
$build = [IO.Directory]::CreateDirectory((Join-Path $out ('build-' + [guid]::NewGuid().ToString('N')))).FullName
$package = [IO.Directory]::CreateDirectory((Join-Path $build 'package')).FullName
$packagedFirmware = $null
if ($FirmwareFile) {
    $sourceFirmware = (Resolve-Path -LiteralPath $FirmwareFile).Path
    $sourceLicense = Join-Path (Split-Path $sourceFirmware -Parent) $licenseName
    $packagedFirmware = Join-Path $package $firmwareName
    $packagedLicense = Join-Path $package $licenseName
    function Assert-PinnedPackageInputs {
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $packagedFirmware).Hash -ne 'AC8744414535EDA690ADEC05EA812DE15DEAAEB9AED575506A9268419A0E0158' -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $packagedLicense).Hash -ne '16D5040C7CF851FC693B7542E20870935B99802533EA1BFD231C377A2305E5C5') {
            throw 'The supplied firmware and accompanying Intel license must match the pinned release.'
        }
    }
    # Stage once. Firmware tests and WDK tools consume these exact package members.
    try {
        [IO.File]::Copy($sourceFirmware, $packagedFirmware)
        [IO.File]::Copy($sourceLicense, $packagedLicense)
        Assert-PinnedPackageInputs
    } catch {
        foreach ($member in $packagedFirmware,$packagedLicense) {
            if (Test-Path -LiteralPath $member -PathType Leaf) { Remove-Item -LiteralPath $member -Force }
        }
        throw
    }
}

function Invoke-BuildTool([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Build tool failed ($LASTEXITCODE): $Exe" }
}

if (-not $WdkRoot) {
    $cacheParent = (Get-Item -LiteralPath (Split-Path $out -Parent)).FullName
    $cacheLeaf = "wdk-$packageVersion"
    $cache = Join-Path $cacheParent $cacheLeaf
    $WdkRoot = Join-Path $cache 'c'
    if (-not (Test-Path -LiteralPath $WdkRoot)) {
        $staging = [IO.Directory]::CreateDirectory("$cache-$([guid]::NewGuid().ToString('N')).partial").FullName
        $name = "microsoft.windows.wdk.x64.$packageVersion.nupkg"
        $nupkg = Join-Path $staging $name
        $url = "https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/$packageVersion/$name"
        Invoke-WebRequest -UseBasicParsing $url -OutFile $nupkg
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $nupkg).Hash -ne $wdkDigest) {
            throw 'WDK package hash mismatch.'
        }
        Invoke-BuildTool 'dotnet' @('nuget','verify',$nupkg,'--all','--verbosity','quiet')
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($nupkg, $staging)
        Remove-Item -LiteralPath $nupkg
        $stagePath = [IO.Path]::GetFullPath($staging)
        if ((Split-Path $stagePath -Parent) -ne $cacheParent -or
            (Split-Path $stagePath -Leaf) -notmatch ('^' + [regex]::Escape($cacheLeaf) + '-[0-9a-f]{32}\.partial$') -or
            [IO.Path]::GetFullPath($cache) -ne (Join-Path $cacheParent $cacheLeaf)) {
            throw 'Unexpected WDK cache location.'
        }
        try { [IO.Directory]::Move($stagePath, $cache) }
        catch [IO.IOException] {
            if (-not (Test-Path -LiteralPath (Join-Path $WdkRoot "Include/$kit/km/ntddk.h"))) { throw }
            Remove-Item -LiteralPath $stagePath -Recurse -Force
        }
    }
}
$WdkRoot = (Resolve-Path -LiteralPath $WdkRoot).Path
$programFiles86 = [Environment]::GetFolderPath('ProgramFilesX86')
$vswhere = Join-Path $programFiles86 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'Visual C++ x64 build tools are required.' }
$toolset = (Get-Content -LiteralPath (Join-Path $vs 'VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt') -Raw).Trim()
$vc = Join-Path $vs "VC/Tools/MSVC/$toolset"
$compiler = Join-Path $vc 'bin/Hostx64/x64'
$sdk = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots').KitsRoot10
$sdkInclude = Join-Path $sdk "Include/$kit"
$wdkInclude = Join-Path $WdkRoot "Include/$kit"
$kernelLib = Join-Path $WdkRoot "Lib/$kit/km/x64"
$frameworkLib = Join-Path $WdkRoot "Lib/wdf/kmdf/x64/$framework"

if ($umdf) {
    if ($UmdfAcpiA1Probe) {
        # Dedicated standalone zero-TX Candidate A-1 (single-method WRDD) UMDF 2.33 package.
        # Completely isolated from drivers/ax101-umdf radio/AWE/firmware sources.
        $a1CheckExe = Join-Path $build 'umdf_acpi_a1_probe_checks.exe'
        $a1CheckOpts = @('/nologo','/TC','/std:c11','/W4','/WX','/O2','/MT',
            '/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000B',
            "/external:I$vc/include","/external:I$wdkInclude/shared","/external:I$sdkInclude/shared",
            "/external:I$sdkInclude/um","/external:I$sdkInclude/ucrt",'/external:W0',
            "/Fo$build/umdf_acpi_a1_probe_checks.obj","/Fe$a1CheckExe",
            (Join-Path $PSScriptRoot '../../tests/Ax101Profile/umdf_acpi_a1_probe_checks.c'),
            '/link',"/LIBPATH:$vc/lib/x64","/LIBPATH:$sdk/Lib/$kit/ucrt/x64","/LIBPATH:$sdk/Lib/$kit/um/x64",'bcrypt.lib')
        Invoke-BuildTool (Join-Path $compiler 'cl.exe') $a1CheckOpts
        Invoke-BuildTool $a1CheckExe @()

        $a1SrcDir = Join-Path $PSScriptRoot '../ax101-acpi-probe'
        $a1Name = 'MarcoDropAx101AcpiProbe'
        $a1Dll = Join-Path $package "$a1Name.dll"
        $a1Inf = Join-Path $package "$a1Name.inf"
        $a1Obj = Join-Path $build 'acpi_a1_probe.obj'
        $a1Map = Join-Path $build "$a1Name.map"
        $a1Pre = Join-Path $build 'acpi_a1_probe.i'
        $a1PolicyNum = if ($A1PolicyMode -eq 'AllowNullAndUnknown') { 1 } else { 0 }

        # Execute the ACTUAL production WDF callbacks of acpi_a1_probe.c under a controllable
        # offline WDF runtime double (with strict WDFDEVICE timer-parent-chain enforcement!)
        # compiled for the exact policy mode being built (AllowNullAndUnknown=1 or Default=0).
        $a1CbExe = Join-Path $build 'umdf_acpi_a1_wdf_callback_checks.exe'
        $a1CbOpts = @('/nologo','/TC','/std:c11','/W4','/WX','/O2','/MT',
            '/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000B',
            "/DMARCO_A1_COMPILED_POLICY_MODE=$a1PolicyNum",
            "/external:I$vc/include","/external:I$wdkInclude/shared","/external:I$sdkInclude/shared",
            "/external:I$sdkInclude/um","/external:I$sdkInclude/ucrt",'/external:W0',
            "/Fo$build/umdf_acpi_a1_wdf_callback_checks.obj","/Fe$a1CbExe",
            (Join-Path $PSScriptRoot '../../tests/Ax101Profile/umdf_acpi_a1_wdf_callback_checks.c'),
            '/link',"/LIBPATH:$vc/lib/x64","/LIBPATH:$sdk/Lib/$kit/ucrt/x64","/LIBPATH:$sdk/Lib/$kit/um/x64")
        Invoke-BuildTool (Join-Path $compiler 'cl.exe') $a1CbOpts
        Invoke-BuildTool $a1CbExe @()

        $a1CompileOpts = @('/nologo','/TC','/std:c11','/c','/MT','/W4','/WX','/O2','/GS','/guard:cf',
            '/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000B',
            '/DUMDF_VERSION_MAJOR=2','/DUMDF_VERSION_MINOR=33','/DUMDF_MINIMUM_VERSION_REQUIRED=33',
            '/DUMDF_USING_NTSTATUS','/DUNICODE','/D_UNICODE',
            "/DMARCO_A1_COMPILED_POLICY_MODE=$a1PolicyNum",
            "/external:I$vc/include","/external:I$wdkInclude/shared","/external:I$sdkInclude/shared","/external:I$sdkInclude/um",
            "/external:I$sdkInclude/ucrt","/external:I$WdkRoot/Include/wdf/umdf/2.33",'/external:W0')

        # 1) Compile with /showIncludes to capture exact transitive include tree
        $incLines = & (Join-Path $compiler 'cl.exe') ($a1CompileOpts + @('/showIncludes', "/Fo$a1Obj", (Join-Path $a1SrcDir 'acpi_a1_probe.c'))) 2>&1
        if ($LASTEXITCODE -ne 0) { throw "A-1 compile failed: $($incLines -join "`n")" }
        $incFile = Join-Path $build 'a1-showincludes.txt'
        ($incLines | ForEach-Object { "$_" }) | Set-Content -LiteralPath $incFile -Encoding UTF8

        # 2) Emit preprocessed TU (/P) for exact symbolic WDF function-table audit
        Invoke-BuildTool (Join-Path $compiler 'cl.exe') ($a1CompileOpts + @('/P', "/Fi$a1Pre", (Join-Path $a1SrcDir 'acpi_a1_probe.c')))

        # 3) Link standalone DLL with /MAP and /Brepro (ONLY WdfDriverStubUm.lib + ntdll.lib + mincore.lib)
        Invoke-BuildTool (Join-Path $compiler 'link.exe') @('/nologo','/WX','/DLL','/MACHINE:X64',
            '/SUBSYSTEM:WINDOWS','/EXPORT:FxDriverEntryUm','/DYNAMICBASE','/NXCOMPAT','/CETCOMPAT','/GUARD:CF',
            '/OPT:REF','/OPT:ICF','/Brepro',"/MAP:$a1Map","/OUT:$a1Dll","/IMPLIB:$build/$a1Name.lib",$a1Obj,
            "/LIBPATH:$vc/lib/x64","/LIBPATH:$sdk/Lib/$kit/ucrt/x64","/LIBPATH:$sdk/Lib/$kit/um/x64",
            "$WdkRoot/Lib/wdf/umdf/x64/2.33/WdfDriverStubUm.lib",'ntdll.lib','mincore.lib')

        # 4) Generate INF, run InfVerif (/w and /h), Inf2Cat, and strict catalog member check
        $a1InfText = [IO.File]::ReadAllText((Join-Path $a1SrcDir "$a1Name.inf.in")).Replace("`r`n", "`n")
        if ($A1PolicyMode -eq 'AllowNullAndUnknown') {
            $a1InfText = $a1InfText.
                Replace('@A1_FILE_OBJECT_POLICY@', 'UmdfFileObjectPolicy=AllowNullAndUnknownFileObjects').
                Replace('@A1_DEVICE_DESC@', 'MarcoDrop AX101 A-1 read-only ACPI WRDD probe (AllowNullAndUnknown)')
        } else {
            $a1InfText = $a1InfText.
                Replace("@A1_FILE_OBJECT_POLICY@`n", '').
                Replace('@A1_DEVICE_DESC@', 'MarcoDrop AX101 A-1 read-only ACPI WRDD probe (DefaultPolicy)')
        }
        [IO.File]::WriteAllText($a1Inf, $a1InfText.Replace("`n", "`r`n"), [Text.Encoding]::Unicode)
        $validator = Join-Path $WdkRoot "tools/$kit/x64/InfVerif.exe"
        Invoke-BuildTool $validator @('/w', $a1Inf)
        Invoke-BuildTool $validator @('/h', $a1Inf)
        Invoke-BuildTool (Join-Path $WdkRoot "bin/$kit/x86/Inf2Cat.exe") @("/driver:$package", '/os:10_GE_X64')
        if (!('MarcoDrop.IdentityCatalog' -as [type])) {
            Add-Type -Path (Join-Path $PSScriptRoot '../../tools/Ax101UserRadio/PackageCatalog.cs')
        }
        [MarcoDrop.IdentityCatalog]::CheckAcpiA1ProbeFiles((Join-Path $package "$a1Name.cat"), $package)

        # 5) Deep static zero-TX isolation audit (include chain + map + WDF function table + disasm + imports + INF/CAT)
        $dumpbin = Join-Path $compiler 'dumpbin.exe'
        $importsOut = & $dumpbin /nologo /imports $a1Dll 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'dumpbin /imports failed on A-1 DLL.' }
        $importsFile = Join-Path $build 'a1-dll-imports.txt'
        ($importsOut | ForEach-Object { "$_" }) | Set-Content -LiteralPath $importsFile -Encoding UTF8

        $disasmOut = & $dumpbin /nologo /disasm $a1Obj 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'dumpbin /disasm failed on A-1 OBJ.' }
        $disasmFile = Join-Path $build 'a1-obj-disasm.txt'
        ($disasmOut | ForEach-Object { "$_" }) | Set-Content -LiteralPath $disasmFile -Encoding UTF8

        # Parse wdffuncenum.h to build exact index <-> name map
        $wdfEnumPath = Join-Path $WdkRoot 'Include/wdf/umdf/2.33/wdffuncenum.h'
        $wdfIdxToName = @{}
        $wdfNameToIdx = @{}
        foreach ($el in [IO.File]::ReadAllLines($wdfEnumPath)) {
            if ($el -match '^\s*(Wdf[A-Za-z0-9_]+TableIndex)\s*=\s*(\d+)\s*,?') {
                $idxVal = [int]$Matches[2]
                $wdfIdxToName[$idxVal] = $Matches[1]
                $wdfNameToIdx[$Matches[1]] = $idxVal
            }
        }
        # Extract WDF DDI call sites from preprocessed acpi_a1_probe.c body AND resolve exact WdfFunctions[index*8]
        # indirect calls in acpi_a1_probe.obj disassembly against wdffuncenum.h.
        $preLines = [IO.File]::ReadAllLines($a1Pre)
        $inOwnSrc = $false
        $wdfTableCallsPre = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($pl in $preLines) {
            if ($pl -match '^#line\s+\d+\s+"([^"]+)"') {
                $inOwnSrc = ($Matches[1] -like '*acpi_a1_probe.c')
                continue
            }
            if ($inOwnSrc) {
                foreach ($m in [regex]::Matches($pl, '\b(Wdf[A-Z][A-Za-z0-9_]+)\s*\(')) {
                    $tblKey = $m.Groups[1].Value + 'TableIndex'
                    if ($wdfNameToIdx.ContainsKey($tblKey)) { [void]$wdfTableCallsPre.Add($tblKey) }
                }
            }
        }
        $disasmLines = @($disasmOut | ForEach-Object { "$_" })
        $wdfTableCallsObj = [System.Collections.Generic.HashSet[string]]::new()
        $wdfReg = $null
        $volatileRegs = @('rax','rcx','rdx','r8','r9','r10','r11')
        foreach ($dl in $disasmLines) {
            if ($dl -match '^[A-Za-z_][A-Za-z0-9_]*:' -or $dl -match '^\s*[0-9A-Fa-f]+:\s+C3\s+ret') {
                $wdfReg = $null
                continue
            }
            if ($dl -match 'mov\s+(r[a-z0-9]+),qword ptr \[WdfFunctions(?:_\d+)?\]') {
                $wdfReg = $Matches[1]
                continue
            }
            if ($null -ne $wdfReg) {
                $esc = [regex]::Escape($wdfReg)
                if ($dl -match ("call\s+qword ptr \[$esc(?:\+([0-9A-Fa-f]+)h)?\]")) {
                    $byteOff = if ($Matches[1]) { [Convert]::ToInt32($Matches[1], 16) } else { 0 }
                    if (($byteOff % 8) -eq 0) {
                        $slotIdx = [int]($byteOff / 8)
                        if ($wdfIdxToName.ContainsKey($slotIdx)) { [void]$wdfTableCallsObj.Add($wdfIdxToName[$slotIdx]) }
                    }
                    if ($wdfReg -in $volatileRegs) { $wdfReg = $null }
                } elseif ($dl -match ("mov\s+(r[a-z0-9]+),qword ptr \[$esc(?:\+([0-9A-Fa-f]+)h)?\]")) {
                    $dstReg = $Matches[1]
                    $byteOff = if ($Matches[2]) { [Convert]::ToInt32($Matches[2], 16) } else { 0 }
                    if (($byteOff % 8) -eq 0) {
                        $slotIdx = [int]($byteOff / 8)
                        if ($wdfIdxToName.ContainsKey($slotIdx)) { [void]$wdfTableCallsObj.Add($wdfIdxToName[$slotIdx]) }
                    }
                    if ($dstReg -eq $wdfReg) { $wdfReg = $null }
                } elseif ($dl -match '\bcall\b' -and $wdfReg -in $volatileRegs) {
                    $wdfReg = $null
                } elseif ($dl -match ("\b(?:mov|lea|xor|pop)\s+$esc\b")) {
                    $wdfReg = $null
                }
            }
        }
        if ($wdfTableCallsPre.Count -eq 0 -or $wdfTableCallsObj.Count -eq 0) {
            throw "WDF function table audit found empty call set (pre=$($wdfTableCallsPre.Count), obj=$($wdfTableCallsObj.Count))."
        }

        $includedHeaders = @($incLines | ForEach-Object { "$_" } | Where-Object { $_ -match '^[^:]+:\s*[^:]+:\s+([A-Za-z]:[\\/].+)$' } | ForEach-Object { $Matches[1].Trim() } | Sort-Object -Unique)
        if ($includedHeaders.Count -eq 0) {
            throw "Failed to parse any transitive include lines from cl /showIncludes ($incFile)."
        }
        $forbiddenIncludePatterns = @('umdf_alive_boot','umdf_awe_alive','umdf_radio_runtime','umdf_radio_wdf','umdf_platform','firmware_file','firmware_staging','firmware_rx','firmware_interrupts','cold_clock','buffer_capability','ax101\\profile\.h','bcrypt\.h')
        $forbiddenIncludeHits = @()
        foreach ($h in $includedHeaders) {
            foreach ($pat in $forbiddenIncludePatterns) {
                if ($h -match $pat) { $forbiddenIncludeHits += "$h ($pat)" }
            }
        }
        $forbiddenWdfIndices = @(
            'WdfInterruptCreateTableIndex','WdfDeviceMapIoSpaceTableIndex','WdfDeviceUnmapIoSpaceTableIndex',
            'WdfDmaEnablerCreateTableIndex','WdfCommonBufferCreateTableIndex','WdfIoTargetOpenTableIndex',
            'WdfDeviceReadFromHardwareTableIndex','WdfDeviceWriteToHardwareTableIndex'
        )
        $forbiddenWdfHits = @()
        foreach ($fi in $forbiddenWdfIndices) {
            if ($wdfTableCallsPre.Contains($fi) -or $wdfTableCallsObj.Contains($fi)) { $forbiddenWdfHits += $fi }
        }
        $importsText = ($importsOut -join "`n")
        $forbiddenImports = @('AllocateUserPhysicalPages','FreeUserPhysicalPages','MapUserPhysicalPages','BCryptHash','AdjustTokenPrivileges','LookupPrivilegeValueW','OpenThreadToken','GetFirmwareEnvironmentVariableW','CreateThread','RegGetValueW','RegOpenKeyExW')
        $forbiddenImportHits = @($forbiddenImports | Where-Object { $importsText -match ("\b" + [regex]::Escape($_) + "\b") })
        $forbiddenInfDirectives = @('UmdfDirectHardwareAccess','UmdfRegisterAccessMode','MSISupported','DMA Management','iwlwifi')
        $forbiddenInfHits = @($forbiddenInfDirectives | Where-Object { $a1InfText -match [regex]::Escape($_) })
        $pkgFiles = @(Get-ChildItem -LiteralPath $package -File | Sort-Object Name | ForEach-Object { $_.Name })
        $expectedPkgFiles = @('MarcoDropAx101AcpiProbe.cat','MarcoDropAx101AcpiProbe.dll','MarcoDropAx101AcpiProbe.inf')
        $pkgExact = (($pkgFiles -join ',') -ieq ($expectedPkgFiles -join ','))

        $preSorted = @($wdfTableCallsPre | Sort-Object)
        $objSorted = @($wdfTableCallsObj | Sort-Object)
        $wdfPreEqualsObj = (($preSorted -join ',') -ceq ($objSorted -join ','))
        $wdkRootNorm = [IO.Path]::GetFullPath($WdkRoot)
        $repoSrcRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
        $repoLocalIncludes = @($includedHeaders | Where-Object {
            $normH = $_.Replace('/', '\')
            $normH.StartsWith($repoSrcRoot, [StringComparison]::OrdinalIgnoreCase) -and
            (-not $normH.StartsWith($wdkRootNorm, [StringComparison]::OrdinalIgnoreCase))
        })

        $requiredAsyncWdfIndices = @(
            'WdfTimerCreateTableIndex','WdfTimerStartTableIndex','WdfTimerStopTableIndex',
            'WdfMemoryCreateTableIndex','WdfMemoryGetBufferTableIndex',
            'WdfRequestSetCompletionRoutineTableIndex','WdfRequestMarkCancelableExTableIndex',
            'WdfRequestUnmarkCancelableTableIndex','WdfRequestCancelSentRequestTableIndex'
        )
        $missingAsyncWdf = @($requiredAsyncWdfIndices | Where-Object { -not ($wdfTableCallsPre.Contains($_) -and $wdfTableCallsObj.Contains($_)) })

        $auditObj = [ordered]@{
            Target = 'MarcoDropAx101AcpiProbe'
            DriverVersion = '0.2.0.18'
            PolicyModeName = $A1PolicyMode
            PolicyModeValue = $a1PolicyNum
            PackageMembers = $pkgFiles
            PackageMembersExactOnly3 = $pkgExact
            TransitiveIncludeCount = $includedHeaders.Count
            RepoLocalIncludes = $repoLocalIncludes
            ForbiddenIncludeHits = $forbiddenIncludeHits
            LinkedMarcoDropObjects = @('acpi_a1_probe.obj')
            MapFile = $a1Map
            WdfTableCallsPreprocessed = $preSorted
            WdfTableCallsObjDisasm = $objSorted
            WdfTableCallsPreMatchesObjDisasm = $wdfPreEqualsObj
            MissingRequiredAsyncWdfHits = $missingAsyncWdf
            ForbiddenWdfTableHits = $forbiddenWdfHits
            ForbiddenPeImportHits = $forbiddenImportHits
            ForbiddenInfDirectiveHits = $forbiddenInfHits
            StaticZeroTxAuditPassed = (
                $pkgExact -and
                $wdfPreEqualsObj -and
                ($missingAsyncWdf.Count -eq 0) -and
                ($repoLocalIncludes.Count -eq 1) -and
                ($repoLocalIncludes[0] -like '*\drivers\ax101-acpi-probe\acpi_a1_wrdd_contract.h') -and
                $forbiddenIncludeHits.Count -eq 0 -and
                $forbiddenWdfHits.Count -eq 0 -and
                $forbiddenImportHits.Count -eq 0 -and
                $forbiddenInfHits.Count -eq 0
            )
        }
        $auditPath = Join-Path $build 'a1-static-isolation-audit.json'
        $auditObj | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $auditPath -Encoding UTF8
        if (-not $auditObj.StaticZeroTxAuditPassed) {
            throw "A-1 static zero-TX isolation audit FAILED! See $auditPath"
        }

        if ($LocalSign) {
            $certificateFile = Join-Path $build "$a1Name.cer"
            $certificateOptions = @{
                Subject = 'CN=MarcoDrop AX101 UMDF development'
                CertStoreLocation = 'Cert:\CurrentUser\My'
                Type = 'CodeSigningCert'
                Provider = 'Microsoft Software Key Storage Provider'
                KeyAlgorithm = 'RSA'
                KeyLength = 3072
                HashAlgorithm = 'SHA256'
                KeyExportPolicy = 'NonExportable'
                NotAfter = (Get-Date).AddMonths(3)
            }
            $certificate = New-SelfSignedCertificate @certificateOptions
            $keyPath = Join-Path 'Cert:\CurrentUser\My' $certificate.Thumbprint
            try {
                [IO.File]::WriteAllBytes($certificateFile, $certificate.RawData)
                $catalog = Join-Path $package "$a1Name.cat"
                Invoke-BuildTool (Join-Path $sdk "bin/$kit/x64/signtool.exe") @(
                    'sign','/fd','SHA256','/s','My','/sha1',$certificate.Thumbprint,$catalog
                )
            } finally {
                Remove-Item -LiteralPath $keyPath -DeleteKey -Force -ErrorAction Stop
            }
            $pin = (Get-FileHash -Algorithm SHA256 -LiteralPath $certificateFile).Hash
            $verify = Join-Path $PSScriptRoot '../../tools/Ax101UserRadio/Verify-Package.ps1'
            & $verify -PackageDirectory $package -CertificateFile $certificateFile -ExpectedCertificateSha256 $pin -AcpiA1Probe
            if ($LASTEXITCODE -ne 0) { throw 'Signed A-1 probe package failed integrity verification.' }
            Write-Output "Locally signed UMDF A-1 WRDD probe ($A1PolicyMode): $package"
            Write-Output "Public certificate: $certificateFile (SHA-256 $pin)"
            Write-Output "Static zero-TX audit: $auditPath"
            return
        }
        Get-ChildItem -LiteralPath $package -File | Get-FileHash -Algorithm SHA256
        Write-Output "Unsigned UMDF A-1 WRDD probe ($A1PolicyMode): $package"
        Write-Output "Static zero-TX audit: $auditPath"
        return
    }
    $checks = @('umdf_readiness_checks')
    if ($UmdfColdClock) { $checks += 'umdf_cold_clock_checks' }
    if ($UmdfBufferCapability) { $checks += 'umdf_buffer_checks' }
    if ($UmdfFirmwareStaging) { $checks += 'umdf_firmware_staging_checks', 'umdf_interrupt_resource_checks' }
    if ($UmdfAliveBoot) { $checks += 'umdf_awe_alive_checks' }
    if ($UmdfAwdlRadio) { $checks += 'umdf_awe_alive_checks', 'umdf_acpi_wdk_abi_checks', 'umdf_radio_runtime_checks', 'umdf_radio_runtime_lar_checks', 'umdf_radio_runtime_5ghz_checks' }
    foreach ($check in $checks) {
        $testExe = Join-Path $build "$check.exe"
        $testOptions = @('/nologo','/TC','/std:c11','/W4','/WX','/O2','/MT',
            "/external:I$vc/include","/external:I$sdkInclude/ucrt",'/external:W0',"/Fo$build/$check.obj",
            "/Fe$testExe")
        if ($check -eq 'umdf_acpi_wdk_abi_checks') {
            $testOptions += '/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000B',
                "/external:I$wdkInclude/shared","/external:I$sdkInclude/shared","/external:I$sdkInclude/um"
        }
        if ($check -eq 'umdf_radio_runtime_checks') { $testOptions += '/DMARCO_TX_REGULATORY_POLICY=0' }
        if ($check -eq 'umdf_radio_runtime_lar_checks') { $testOptions += '/DMARCO_TX_REGULATORY_POLICY=1' }
        if ($ResetDiagnostics -and $check -eq 'umdf_cold_clock_checks') { $testOptions += '/DMARCO_UMDF_RESET_DIAGNOSTICS=1' }
        Invoke-BuildTool (Join-Path $compiler 'cl.exe') ($testOptions + @((Join-Path $PSScriptRoot "../../tests/Ax101Profile/$check.c"),
            '/link',"/LIBPATH:$vc/lib/x64","/LIBPATH:$sdk/Lib/$kit/ucrt/x64","/LIBPATH:$sdk/Lib/$kit/um/x64"))
        if ($check -in 'umdf_firmware_staging_checks','umdf_awe_alive_checks','umdf_radio_runtime_checks','umdf_radio_runtime_lar_checks','umdf_radio_runtime_5ghz_checks') { Invoke-BuildTool $testExe @($packagedFirmware) }
        else { Invoke-BuildTool $testExe @() }
    }
    $probe = Join-Path $PSScriptRoot '../ax101-umdf'
    $name = if ($umdfFirmware) { 'MarcoDropAx101Firmware' } else { 'MarcoDropAx101Identity' }
    $dll = Join-Path $package "$name.dll"
    $inf = Join-Path $package "$name.inf"
    $umdfMinor = if ($UmdfBufferCapability -or $UmdfFirmwareStaging) { 35 } elseif ($UmdfAliveBoot -or $UmdfAwdlRadio) { 33 } else { 31 }
    # The 25H2 kit targets WIN11_GE or later for UMDF 2.35.
    $umdfNtddi = if ($umdfMinor -eq 35) { '0x0A000010' } else { '0x0A00000B' }
    $options = @('/nologo','/TC','/std:c11','/c','/MT','/W4','/WX','/O2','/GS','/guard:cf',
        '/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00',"/DNTDDI_VERSION=$umdfNtddi",
        '/DUMDF_VERSION_MAJOR=2',"/DUMDF_VERSION_MINOR=$umdfMinor",'/DUMDF_USING_NTSTATUS','/DUNICODE','/D_UNICODE',
        "/external:I$vc/include","/external:I$wdkInclude/shared","/external:I$sdkInclude/shared","/external:I$sdkInclude/um",
        "/external:I$sdkInclude/ucrt","/external:I$WdkRoot/Include/wdf/umdf/2.$umdfMinor",'/external:W0')
    if ($UmdfColdClock) { $options += '/DMARCO_UMDF_COLD_CLOCK=1' }
    if ($UmdfBufferCapability) { $options += '/DMARCO_UMDF_BUFFER_CAPABILITY=1','/DUMDF_MINIMUM_VERSION_REQUIRED=33' }
    $extraLibs = @()
    if ($UmdfFirmwareStaging) {
        $options += '/DMARCO_UMDF_FIRMWARE_STAGING=1','/DUMDF_MINIMUM_VERSION_REQUIRED=35'
        $extraLibs += 'bcrypt.lib'
    }
    if ($UmdfAliveBoot) {
        $options += '/DMARCO_UMDF_ALIVE_BOOT=1','/DUMDF_MINIMUM_VERSION_REQUIRED=33'
        $extraLibs += 'bcrypt.lib','kernel32.lib','advapi32.lib'
    }
    if ($UmdfAwdlRadio) {
        $options += '/DMARCO_UMDF_AWDL_RADIO=1','/DUMDF_MINIMUM_VERSION_REQUIRED=33'
        $extraLibs += 'bcrypt.lib','kernel32.lib','advapi32.lib'
    }
    if ($ResetDiagnostics) { $options += '/DMARCO_UMDF_RESET_DIAGNOSTICS=1' }
    $obj = Join-Path $build 'identity.obj'
    Invoke-BuildTool (Join-Path $compiler 'cl.exe') ($options + @("/Fo$obj",(Join-Path $probe 'identity.c')))
    Invoke-BuildTool (Join-Path $compiler 'link.exe') ($extraLibs + @('/nologo','/WX','/DLL','/MACHINE:X64',
        '/SUBSYSTEM:WINDOWS','/EXPORT:FxDriverEntryUm','/DYNAMICBASE','/NXCOMPAT','/CETCOMPAT','/GUARD:CF',
        '/OPT:REF','/OPT:ICF','/Brepro',"/OUT:$dll","/IMPLIB:$build/$name.lib",$obj,
        "/LIBPATH:$vc/lib/x64","/LIBPATH:$sdk/Lib/$kit/ucrt/x64","/LIBPATH:$sdk/Lib/$kit/um/x64",
        "$WdkRoot/Lib/wdf/umdf/x64/2.$umdfMinor/WdfDriverStubUm.lib",'ntdll.lib','mincore.lib'))
    $infText = [IO.File]::ReadAllText((Join-Path $probe "$name.inf.in"))
    $probeType = 'read-only identity'
    if ($UmdfFirmwareStaging) { $probeType = 'firmware staging' }
    if ($UmdfAliveBoot) {
        $probeType = 'UMDF 2.33 AWE ALIVE boot'
        $hwReplacement = @'
AddReg=MessageInterrupts,FirmwareAccess

[FirmwareAccess]
HKR,,Security,,"D:P(A;;GA;;;SY)"

[MessageInterrupts]
HKR,"Interrupt Management\MessageSignaledInterruptProperties",MSISupported,0x00010001,1
HKR,"Interrupt Management\MessageSignaledInterruptProperties",MessageNumberLimit,0x00010001,2
'@
        $infText = $infText.Replace("`r`n", "`n").
            Replace('DriverVer=11/23/2026,0.1.0.9', 'DriverVer=11/24/2026,0.1.0.13').
            Replace('NTamd64.10.0...26100', 'NTamd64.10.0...22000').
            Replace("AddReg=Remapping`n`n[Remapping]`nHKR,`"DMA Management`",`"RemappingSupported`",0x00010001,1", $hwReplacement.Replace("`r`n", "`n").TrimEnd()).
            Replace('UmdfRegisterAccessMode=RegisterAccessUsingSystemCall', "UmdfRegisterAccessMode=RegisterAccessUsingSystemCall`nUmdfImpersonationLevel=Impersonation").
            Replace('UmdfLibraryVersion=2.35.0', 'UmdfLibraryVersion=2.33.0').
            Replace('Device="MarcoDrop AX101 firmware staging"', 'Device="MarcoDrop AX101 UMDF 2.33 ALIVE boot"').
            Replace("`n", "`r`n")
    }
    if ($UmdfAwdlRadio) {
        $probeType = 'UMDF 2.33 AWE AWDL radio'
        $hwReplacement = @'
AddReg=MessageInterrupts,FirmwareAccess

[FirmwareAccess]
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

[MessageInterrupts]
HKR,"Interrupt Management\MessageSignaledInterruptProperties",MSISupported,0x00010001,1
HKR,"Interrupt Management\MessageSignaledInterruptProperties",MessageNumberLimit,0x00010001,2
'@
        $infText = $infText.Replace("`r`n", "`n").
            Replace('DriverVer=11/23/2026,0.1.0.9', 'DriverVer=12/03/2026,0.1.0.67').
            Replace('NTamd64.10.0...26100', 'NTamd64.10.0...22000').
            Replace("AddReg=Remapping`n`n[Remapping]`nHKR,`"DMA Management`",`"RemappingSupported`",0x00010001,1", $hwReplacement.Replace("`r`n", "`n").TrimEnd()).
            Replace('UmdfRegisterAccessMode=RegisterAccessUsingSystemCall', "UmdfRegisterAccessMode=RegisterAccessUsingSystemCall`nUmdfImpersonationLevel=Impersonation").
            Replace('UmdfLibraryVersion=2.35.0', 'UmdfLibraryVersion=2.33.0').
            Replace('Device="MarcoDrop AX101 firmware staging"', 'Device="MarcoDrop AX101 UMDF 2.33 AWDL radio"').
            Replace("`n", "`r`n")
    }
    if ($UmdfColdClock) {
        $probeType = 'cold-clock'
        $targetVersion = if ($ResetDiagnostics) { '0.1.0.6' } else { '0.1.0.5' }
        $infText = $infText.Replace('0.1.0.4',$targetVersion).Replace('read-only hardware identity','cold-clock trial')
    }
    if ($UmdfBufferCapability) {
        $probeType = 'device buffer capability'
        $infText = $infText.Replace('0.1.0.4','0.1.0.8').Replace('read-only hardware identity',$probeType).
            Replace('UmdfLibraryVersion=2.31.0','UmdfLibraryVersion=2.35.0')
    }
    [IO.File]::WriteAllText($inf, $infText, [Text.Encoding]::Unicode)
    $validator = Join-Path $WdkRoot "tools/$kit/x64/InfVerif.exe"
    Invoke-BuildTool $validator @('/w',$inf)
    Invoke-BuildTool $validator @('/h',$inf)
    Invoke-BuildTool (Join-Path $WdkRoot "bin/$kit/x86/Inf2Cat.exe") @("/driver:$package",'/os:10_GE_X64')
    if ($umdfFirmware) {
        Assert-PinnedPackageInputs
        if (!('MarcoDrop.IdentityCatalog' -as [type])) {
            Add-Type -Path (Join-Path $PSScriptRoot '../../tools/Ax101UserRadio/PackageCatalog.cs')
        }
        [MarcoDrop.IdentityCatalog]::CheckFirmwareFiles((Join-Path $package "$name.cat"), $package)
    }
    if ($LocalSign) {
        # The key belongs only to this build. Never use a key already on the PC.
        $certificateFile = Join-Path $build "$name.cer"
        $certificateOptions = @{
            Subject = 'CN=MarcoDrop AX101 UMDF development'
            CertStoreLocation = 'Cert:\CurrentUser\My'
            Type = 'CodeSigningCert'
            Provider = 'Microsoft Software Key Storage Provider'
            KeyAlgorithm = 'RSA'
            KeyLength = 3072
            HashAlgorithm = 'SHA256'
            KeyExportPolicy = 'NonExportable'
            NotAfter = (Get-Date).AddMonths(3)
        }
        $certificate = New-SelfSignedCertificate @certificateOptions
        $keyPath = Join-Path 'Cert:\CurrentUser\My' $certificate.Thumbprint
        try {
            [IO.File]::WriteAllBytes($certificateFile, $certificate.RawData)
            $catalog = Join-Path $package "$name.cat"
            Invoke-BuildTool (Join-Path $sdk "bin/$kit/x64/signtool.exe") @(
                'sign','/fd','SHA256','/s','My','/sha1',$certificate.Thumbprint,$catalog
            )
        } finally {
            # Delete this invocation's non-exportable private key with its certificate.
            Remove-Item -LiteralPath $keyPath -DeleteKey -Force -ErrorAction Stop
        }
        $pin = (Get-FileHash -Algorithm SHA256 -LiteralPath $certificateFile).Hash
        $verify = Join-Path $PSScriptRoot '../../tools/Ax101UserRadio/Verify-Package.ps1'
        & $verify -PackageDirectory $package -CertificateFile $certificateFile -ExpectedCertificateSha256 $pin -FirmwareStaging:$umdfFirmware
        if ($LASTEXITCODE -ne 0) { throw 'Signed UMDF package failed integrity verification.' }
        Write-Output "Locally signed UMDF $probeType probe: $package"
        Write-Output "Public certificate: $certificateFile (SHA-256 $pin)"
        return
    }
    Get-ChildItem -LiteralPath $package -File | Get-FileHash -Algorithm SHA256
    Write-Output "Unsigned UMDF $probeType probe: $package"
    return
}
$sys = Join-Path $package 'MarcoDropAx101.sys'
$inf = Join-Path $package 'MarcoDropAx101.inf'

$checkRoot = Join-Path $PSScriptRoot '../../tests/Ax101Profile'
foreach ($check in 'profile_checks','firmware_checks','alive_checks','alive_only_boot_checks','full_boot_wait_checks','rx_boot_drain_checks','boot_buffer_checks','gen3_scratch_checks',
    'common_buffer_checks','pci_state_checks','gen3_boot_checks','irq_checks','kmdf_interrupt_pair_checks','rx_queue_checks','runtime_init_checks',
    'runtime_rx_checks','awdl_phy_checks','awdl_tx_checks','awdl_peer_checks','awdl_ring_checks','awdl_discovery_checks',
    'gen3_q0_checks','board_policy_checks','awdl_mac_checks','power_runtime_checks','radio_runtime_checks','discovery_radio_checks','peer_port_checks','peer_port_lease_checks') {
    $testExe = Join-Path $build "$check.exe"
    $nativeTestOptions = @()
    if ($check -in 'common_buffer_checks','alive_only_boot_checks','full_boot_wait_checks','rx_boot_drain_checks','kmdf_interrupt_pair_checks','radio_runtime_checks','discovery_radio_checks','peer_port_lease_checks') {
        # Compile the actual KMDF state and control loop; the host fixture supplies I/O.
        $nativeTestOptions = @('/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000B',
            "/external:I$wdkInclude/km","/external:I$wdkInclude/shared","/external:I$WdkRoot/Include/wdf/kmdf/$framework",
            "/external:I$sdkInclude/shared")
    }
    Invoke-BuildTool (Join-Path $compiler 'cl.exe') ($nativeTestOptions + @(
        '/nologo','/TC','/std:c11','/W4','/WX','/O2','/MT',"/external:I$vc/include","/external:I$sdkInclude/ucrt",
        '/external:W0',"/Fo$build/$check.obj","/Fe$testExe","$checkRoot/$check.c",'/link',
        "/LIBPATH:$vc/lib/x64","/LIBPATH:$sdk/Lib/$kit/ucrt/x64","/LIBPATH:$sdk/Lib/$kit/um/x64"
    ))
    if ($packagedFirmware -and $check -in 'firmware_checks','alive_checks','boot_buffer_checks','awdl_phy_checks','awdl_tx_checks','awdl_peer_checks','awdl_mac_checks','power_runtime_checks','radio_runtime_checks','discovery_radio_checks') { Invoke-BuildTool $testExe @($packagedFirmware) }
    else { Invoke-BuildTool $testExe @() }
}
if ($ReplayModel) {
    $model = Join-Path $build 'MarcoDropAx101Replay.dll'
    Invoke-BuildTool (Join-Path $compiler 'cl.exe') @(
        '/nologo','/TC','/std:c11','/W4','/WX','/O2','/MT','/LD',"/external:I$vc/include","/external:I$sdkInclude/ucrt",
        '/external:W0',"/Fo$build/","/Fe$model","$checkRoot/awdl_link_probe.c","$checkRoot/awdl_discovery_probe.c","$checkRoot/peer_port_probe.c",'/link',
        "/IMPLIB:$build/awdl_link_probe.lib","/LIBPATH:$vc/lib/x64","/LIBPATH:$sdk/Lib/$kit/ucrt/x64","/LIBPATH:$sdk/Lib/$kit/um/x64"
    )
    Write-Output "Offline user-mode replay DLL: $model"
}
$includes = @("$vc/include", "$wdkInclude/km", "$wdkInclude/shared", "$WdkRoot/Include/wdf/kmdf/$framework",
              "$sdkInclude/shared", "$sdkInclude/ucrt")
$options = @('/nologo','/c','/TC','/kernel','/W4','/WX','/GS','/guard:cf','/O2','/Oi','/Zp8',
             '/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000B',
             '/DKMDF_VERSION_MAJOR=1','/DKMDF_VERSION_MINOR=33','/external:W0')
foreach ($inc in $includes) { $options += "/external:I$inc" }
if ($AliveOnly) { $options += '/DMARCO_AX101_ALIVE_ONLY=1' }
if ($AttestationCab) { $options += '/Z7' }
$objects = foreach ($source in 'driver','firmware','boot_buffers','radio_boot','gen3_boot','ax_interrupt','rx_queue','awdl_peer_buffers','board_platform','radio_runtime','discovery_control','discovery_radio') {
    $obj = Join-Path $build "$source.obj"
    Invoke-BuildTool (Join-Path $compiler 'cl.exe') ($options + @("/Fo$obj", (Join-Path $PSScriptRoot "$source.c"))) | Out-Host
    $obj
}
$linkArguments = @(
    '/nologo','/WX','/DRIVER','/SUBSYSTEM:NATIVE,10.00','/MACHINE:X64','/ENTRY:FxDriverEntry','/NODEFAULTLIB',
    '/INTEGRITYCHECK','/DYNAMICBASE','/NXCOMPAT','/GUARD:CF','/CETCOMPAT','/OPT:REF','/OPT:ICF','/Brepro',
    "/OUT:$sys"
) + $objects + @(
    "$kernelLib/ntoskrnl.lib","$kernelLib/hal.lib","$kernelLib/wmilib.lib","$kernelLib/cng.lib",
    "$kernelLib/BufferOverflowFastFailK.lib","$frameworkLib/WdfLdr.lib","$frameworkLib/WdfDriverEntry.lib"
)
$symbols = Join-Path $build 'MarcoDropAx101.pdb'
if ($AttestationCab) {
    $linkArguments += @('/DEBUG:FULL','/INCREMENTAL:NO',"/PDB:$symbols",'/PDBALTPATH:%_PDB%')
}
Invoke-BuildTool (Join-Path $compiler 'link.exe') $linkArguments
$template = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'MarcoDropAx101.inf.in') -Raw
$label = 'MarcoDrop AX101 development driver'
$driverVersion = '0.1.0.15'
$access = 'D:P(D;;GA;;;NU)(D;;GA;;;S-1-5-14)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)'
if ($AliveOnly) {
    $label = 'MarcoDrop AX101 firmware ALIVE probe'
    $driverVersion = '0.1.0.16'
    $access = 'D:P(D;;GA;;;NU)(D;;GA;;;S-1-5-14)(A;;GA;;;SY)(A;;GA;;;BA)'
}
$template = $template.Replace('@AX101_LABEL@',$label).Replace('@AX101_VERSION@',$driverVersion).Replace('@AX101_ACCESS@',$access)
if ($packagedFirmware) {
    Assert-PinnedPackageInputs
    # DIRID 13 stores data beside the SYS. Include both files in the catalog.
    $template = $template.Replace('[DriverFiles]',"[DriverFiles]`r`n$firmwareName`r`n$licenseName").
                          Replace('[SourceDisksFiles]',"[SourceDisksFiles]`r`n$firmwareName=1`r`n$licenseName=1")
}
[IO.File]::WriteAllText($inf, $template, [Text.Encoding]::Unicode)
Invoke-BuildTool (Join-Path $WdkRoot "tools/$kit/x64/InfVerif.exe") @('/w',$inf)
Invoke-BuildTool (Join-Path $WdkRoot "bin/$kit/x86/Inf2Cat.exe") @("/driver:$package",'/os:10_GE_X64')
Get-ChildItem -LiteralPath $package -File | Get-FileHash -Algorithm SHA256
Write-Output "Unsigned development package: $package"
if ($AttestationCab) {
    # Use relative names so MakeCab's legacy DDF parser can also work under
    # non-ASCII source paths. The PDB belongs to this exact SYS link.
    $cabName = 'MarcoDropAx101-unsigned.cab'
    if ($AliveOnly) { $cabName = 'MarcoDropAx101-alive-only-unsigned.cab' }
    $members = @('MarcoDropAx101.sys','MarcoDropAx101.inf','MarcoDropAx101.cat',$firmwareName,$licenseName)
    $ddf = @('.OPTION EXPLICIT',".Set CabinetNameTemplate=$cabName",'.Set DiskDirectoryTemplate=cab',
        '.Set Cabinet=ON','.Set Compress=ON','.Set CompressionType=MSZIP','.Set MaxDiskSize=0',
        '.Set DestinationDir=MarcoDropAx101')
    foreach ($leaf in $members) { $ddf += ('"package\{0}" "{0}"' -f $leaf) }
    $ddf += '"MarcoDropAx101.pdb" "MarcoDropAx101.pdb"'
    [IO.File]::WriteAllLines((Join-Path $build 'attestation.ddf'), [string[]]$ddf, [Text.Encoding]::ASCII)
    Push-Location -LiteralPath $build
    try {
        Invoke-BuildTool (Join-Path $env:SystemRoot 'System32/makecab.exe') @('/V1','/F','attestation.ddf')
        $cab = Join-Path $build "cab/$cabName"
        $expanded = [IO.Directory]::CreateDirectory((Join-Path $build 'cab-check')).FullName
        Invoke-BuildTool (Join-Path $env:SystemRoot 'System32/expand.exe') @($cab,'-F:*',$expanded)
        $expandedFiles = @(Get-ChildItem $expanded -File -Recurse)
        if ($expandedFiles.Count -ne $members.Count + 1) { throw 'Unexpected CAB contents.' }
        foreach ($leaf in ($members + 'MarcoDropAx101.pdb')) {
            $original = if ($leaf -eq 'MarcoDropAx101.pdb') { $symbols } else { Join-Path $package $leaf }
            $unpacked = Join-Path $expanded "MarcoDropAx101/$leaf"
            if ((Get-FileHash -LiteralPath $original).Hash -ne (Get-FileHash -LiteralPath $unpacked).Hash) {
                throw "CAB member verification failed: $leaf"
            }
        }
        Write-Output "Verified unsigned CAB for attestation: $cab"
    } finally { Pop-Location }
}
