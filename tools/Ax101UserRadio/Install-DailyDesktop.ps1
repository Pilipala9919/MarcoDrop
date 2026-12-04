# SPDX-License-Identifier: GPL-3.0-only
# This helper is loaded only from the hash-checked source ZIP.
function Assert-DailyInstallItem([IO.FileSystemInfo]$Item) {
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "拒绝使用重解析点：$($Item.FullName)" }
    $acl = Get-Acl -LiteralPath $Item.FullName
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
    if ($null -eq $raw.DiscretionaryAcl) { throw "安装文件缺少访问控制列表：$($Item.FullName)" }
    $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw "安装文件的所有者未通过检查：$($Item.FullName)" }
    $mutations = [int][Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership' -bor 0x50000000
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq 'Allow' -and !($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            ([int]$ace.FileSystemRights -band $mutations) -and
            $ace.IdentityReference.Value -notin $trusted) { throw "安装文件允许非管理员修改：$($Item.FullName)" }
    }
}

function New-DailyInstallDirectory([string]$Path) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $admin = [Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $security.SetOwner($admin)
    $security.SetAccessRuleProtection($true,$false)
    foreach ($sid in 'S-1-5-18','S-1-5-32-544','S-1-5-32-545') {
        $rights = if ($sid -eq 'S-1-5-32-545') { 'ReadAndExecute' } else { 'FullControl' }
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]$sid, $rights, 'ContainerInherit, ObjectInherit','None','Allow'))
    }
    $directory = [IO.DirectoryInfo]::new($Path)
    if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::Create($directory,$security) }
    else { $directory.Create($security) }
    Assert-DailyInstallItem (Get-Item -LiteralPath $Path -Force)
}

function Get-DailyInstallTree([string]$Root) {
    # Check a directory before traversing it, including the trust boundary at the app root.
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($Root)
    while ($pending.Count) {
        $directory = $pending.Pop()
        Assert-DailyInstallItem (Get-Item -LiteralPath $directory -Force)
        foreach ($item in Get-ChildItem -Force -LiteralPath $directory) {
            Assert-DailyInstallItem $item
            if ($item.PSIsContainer) { $pending.Push($item.FullName) } else { $item }
        }
    }
}

function Install-DailyDesktop([string]$BundleRoot, [string]$Launcher, $Digests, [string]$Version, [string]$Edition = 'Full') {
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    Assert-DailyInstallItem (Get-Item -LiteralPath $programFiles -Force)
    $product = Join-Path $programFiles 'MarcoDrop'
    if (!(Test-Path -LiteralPath $product)) { New-DailyInstallDirectory $product }
    Assert-DailyInstallItem (Get-Item -LiteralPath $product -Force)
    $destination = Join-Path $product "$Version-$($Digests.DesktopWinX64.Expected)"
    $entryName = 'Run-MarcoDrop.ps1'
    $app = Join-Path $destination 'app'
    if (!(Test-Path -LiteralPath $destination)) {
        $stage = Join-Path $product ('.install-' + [guid]::NewGuid().ToString('N'))
        New-DailyInstallDirectory $stage
        try {
            foreach ($key in $Digests.Keys) {
                $member = $Digests[$key]
                $relative = $member.Path.Substring($BundleRoot.TrimEnd('\').Length + 1)
                $copy = Join-Path $stage $relative
                [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($copy))
                [IO.File]::Copy($member.Path,$copy)
                if ((Get-FileHash -LiteralPath $copy).Hash -cne $member.Expected) { throw "安装校验失败：$relative" }
            }
            # Regenerate the installed launch script from the pinned source, never copy a loose script as administrator.
            $sourceZip = [IO.Compression.ZipFile]::OpenRead((Join-Path $stage ([IO.Path]::GetFileName($Digests.SourceZip.Path))))
            try {
                $template = $sourceZip.Entries | Where-Object { $_.FullName.Replace('\','/') -ceq 'tools/Ax101UserRadio/Run-Preview78-LiveAirDrop.ps1' }
                $reader = [IO.StreamReader]::new($template.Open())
                try { $code = $reader.ReadToEnd() } finally { $reader.Dispose() }
            } finally { $sourceZip.Dispose() }
            $code = $code.Replace('0.1.0-preview.78',$Version).Replace('-preview78.json',"-$Version.json").Replace('__DISTRIBUTION_EDITION__',$Edition).
                Replace('6C733F87D941A489A0B3C83066FA2A4112C2B69DCDCECE48A341518142BFA3CB',$Digests.SourceZip.Expected).
                Replace('FE10E44ADBFC6A86E591DC2A004FDF07F50AE8FD35B41C50B686E0294D973F8D',$Digests.DesktopWinX64.Expected)
            if ($code -cne [IO.File]::ReadAllText($Launcher)) { throw '安装启动器与已校验源码中的模板不匹配。' }
            [IO.File]::WriteAllText((Join-Path $stage $entryName),$code,[Text.UTF8Encoding]::new($true))
            [IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $stage ([IO.Path]::GetFileName($Digests.DesktopWinX64.Path))),(Join-Path $stage 'app'))
            foreach ($item in Get-ChildItem -LiteralPath $stage -Force -Recurse) {
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw '包中包含重解析点。' }
                $acl = Get-Acl -LiteralPath $item.FullName
                $acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
                Set-Acl -LiteralPath $item.FullName -AclObject $acl
            }
            try { [IO.Directory]::Move($stage,$destination) }
            catch { if (!(Test-Path -LiteralPath $destination -PathType Container)) { throw } }
        } finally {
            if ((Test-Path -LiteralPath $stage) -and [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stage)) -ieq $product -and
                [IO.Path]::GetFileName($stage) -match '^\.install-[a-f0-9]{32}$') { Remove-Item -LiteralPath $stage -Recurse -Force }
        }
    }
    Assert-DailyInstallItem (Get-Item -LiteralPath $destination -Force)
    $installedEntry = Get-Item -LiteralPath (Join-Path $destination $entryName) -Force
    Assert-DailyInstallItem $installedEntry
    if ((Get-FileHash -LiteralPath $installedEntry.FullName).Hash -cne (Get-FileHash -LiteralPath $Launcher).Hash) {
        throw '安装的启动器与完整包不匹配。'
    }
    # Compare every installed executable, dependency and resource with its pinned ZIP, rejecting extra files.
    $files = @{}
    foreach ($file in Get-DailyInstallTree $app) { $files[$file.FullName.Substring($app.Length+1).Replace('\','/')] = $file }
    $zip = [IO.Compression.ZipFile]::OpenRead($Digests.DesktopWinX64.Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($entry in $zip.Entries) {
            if (!$entry.Name) { continue }
            $key = $entry.FullName.Replace('\','/')
            if (!$files.ContainsKey($key) -or $files[$key].Length -ne $entry.Length) { throw "安装缺少或改变了文件：$key" }
            $stream = $entry.Open()
            try { $expected = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') } finally { $stream.Dispose() }
            if ((Get-FileHash -LiteralPath $files[$key].FullName).Hash -cne $expected) { throw "安装文件摘要不符：$key" }
            $files.Remove($key)
        }
        if ($files.Count) { throw '桌面程序安装目录包含额外文件。' }
    } finally { $zip.Dispose(); $sha.Dispose() }
    return $destination
}
