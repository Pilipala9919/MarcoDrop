# Run with Windows PowerShell 5.1 or PowerShell on Windows.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Archive, [switch]$LoopbackOnly, [switch]$SenderOnly)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$expected = [IO.Path]::GetFullPath($Archive)
$temp = [IO.Path]::GetTempPath()
$name = 'marcodrop-ui-' + [guid]::NewGuid().ToString('N')
$folder = [IO.Directory]::CreateDirectory((Join-Path $temp $name)).FullName
$process = $null

function Wait-Control($Parent, $Property, $Value) {
    $condition = [System.Windows.Automation.PropertyCondition]::new($Property, $Value)
    $deadline = [DateTime]::UtcNow.AddSeconds(12)
    do {
        $element = $Parent.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)
        if ($null -ne $element) { return $element }
        Start-Sleep -Milliseconds 80
    } until ([DateTime]::UtcNow -gt $deadline)
    throw "Could not find control $Value"
}

function Invoke-Button($Parent, $Id) {
    $element = Wait-Control $Parent ([System.Windows.Automation.AutomationElement]::AutomationIdProperty) $Id
    $pattern = $element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
    $pattern.Invoke()
}

function Wait-Text($Control, $Value) {
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    while ($Control.Current.Name -ne $Value) {
        if ([DateTime]::UtcNow -gt $deadline) { throw "Expected $Value, got $($Control.Current.Name)" }
        Start-Sleep -Milliseconds 80
    }
}

function Main-Condition($AppProcess) {
    return [System.Windows.Automation.AndCondition]::new(
        [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $AppProcess.Id),
        [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::NameProperty, 'MarcoDrop · 文件投送'))
}

function Reopen-Panel($Exe, $Condition) {
    $relay = Start-Process -FilePath $Exe -ArgumentList '--portable' -PassThru
    try {
        if (-not $relay.WaitForExit(8000) -or $relay.ExitCode -ne 0) { throw 'Second launch did not hand off' }
    } finally {
        if (-not $relay.HasExited) { $relay.Kill(); $relay.WaitForExit() }
        $relay.Dispose()
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    do {
        $panel = [System.Windows.Automation.AutomationElement]::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $Condition)
        if ($null -ne $panel) { return $panel }
        Start-Sleep -Milliseconds 80
    } until ([DateTime]::UtcNow -gt $deadline)
    throw 'Panel did not reopen in the original process'
}

try {
    Expand-Archive -LiteralPath $expected -DestinationPath $folder
    $exe = Join-Path $folder 'MarcoDrop.exe'
    $process = Start-Process -FilePath $exe -ArgumentList '--portable' -PassThru
    $id = [System.Windows.Automation.AutomationElement]::AutomationIdProperty
    $toggleCondition = [System.Windows.Automation.PropertyCondition]::new($id, 'ToggleReceiver')
    $deadline = [DateTime]::UtcNow.AddSeconds(12)
    # The panel is a tool window (no taskbar button), so Process.MainWindowHandle
    # is not reliable; find it through UI Automation by process and title.
    $ownMain = Main-Condition $process
    do {
        $process.Refresh()
        if ($process.HasExited) { throw 'Desktop application exited during startup' }
        $main = [System.Windows.Automation.AutomationElement]::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $ownMain)
        if ($null -ne $main) {
            $toggle = $main.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $toggleCondition)
            if ($null -ne $toggle) { break }
        }
        Start-Sleep -Milliseconds 90
    } until ([DateTime]::UtcNow -gt $deadline)
    if ($null -eq $toggle) { throw 'Desktop receiver controls did not become available' }
    $desktop = [System.Windows.Automation.AutomationElement]::RootElement
    $pidProperty = [System.Windows.Automation.AutomationElement]::ProcessIdProperty
    $nameProperty = [System.Windows.Automation.AutomationElement]::NameProperty
    Invoke-Button $main 'OpenSend'
    $ownSend = [System.Windows.Automation.AndCondition]::new(
        [System.Windows.Automation.PropertyCondition]::new($pidProperty, $process.Id),
        [System.Windows.Automation.PropertyCondition]::new($nameProperty, 'MarcoDrop · 发送文件'))
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    do {
        $send = $desktop.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $ownSend)
        if ($null -ne $send) { break }
        Start-Sleep -Milliseconds 80
    } until ([DateTime]::UtcNow -gt $deadline)
    if ($null -eq $send) { throw 'Sender window did not open' }
    if ((Wait-Control $send $id 'SendAction').Current.IsEnabled) { throw 'Send enabled without file and recipient' }
    Wait-Text (Wait-Control $send $id 'SendStatus') '选择文件，然后查找附近的 iPhone。'
    # Exercise precisely the per-file argument handoff used by Explorer. Only
    # clicking Find starts active discovery or BLE; this smoke never does so.
    $fixture = Join-Path $folder '右键 示例.txt'
    [IO.File]::WriteAllText($fixture, 'MarcoDrop UI handoff')
    $relay = Start-Process -FilePath (Join-Path $folder 'MarcoDrop.exe') -ArgumentList @('--portable','--send',('"' + $fixture + '"')) -PassThru -WindowStyle Hidden
    try { if (!$relay.WaitForExit(8000) -or $relay.ExitCode -ne 0) { throw 'Explorer handoff process failed' } }
    finally { if (!$relay.HasExited) { $relay.Kill(); $relay.WaitForExit() }; $relay.Dispose() }
    Wait-Text (Wait-Control $send $id 'FileTitle') '待发送文件 · 1'
    Wait-Text (Wait-Control $send $id 'SendStatus') '文件已选好。点「查找设备」搜索附近的 iPhone。'
    if ((Wait-Control $send $id 'SendAction').Current.IsEnabled) { throw 'Send enabled without recipient' }
    $send.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close()
    Write-Output 'PASS sender window, Explorer file handoff to existing process, no automatic discovery or transfer'
    if ($SenderOnly) {
        # Closing the panel only hides it to the tray; quit explicitly.
        Invoke-Button $main 'OpenSettings'
        Invoke-Button $main 'QuitApp'
        if (-not $process.WaitForExit(8000)) { throw 'Application did not quit' }
        return
    }
    if (-not $LoopbackOnly) {
        Invoke-Button $main 'OpenSettings'
        Invoke-Button $main 'RadioDetails'
        $ownRadio = [System.Windows.Automation.AndCondition]::new(
            [System.Windows.Automation.PropertyCondition]::new($pidProperty, $process.Id),
            [System.Windows.Automation.PropertyCondition]::new($nameProperty, 'MarcoDrop · 无线连接'))
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        do {
            $radio = $desktop.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $ownRadio)
            if ($null -ne $radio) { break }
            Start-Sleep -Milliseconds 80
        } until ([DateTime]::UtcNow -gt $deadline)
        if ($null -eq $radio) { throw 'Wireless diagnostics window did not open' }
        $hardware = Wait-Control $radio $id 'AdapterDetails'
        while ($hardware.Current.Name -eq '正在读取…') {
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Wireless query timed out' }
            Start-Sleep -Milliseconds 80
        }
        if (-not $hardware.Current.Name -or $hardware.Current.Name.StartsWith('读取网卡信息失败')) {
            throw "Unexpected inventory result: $($hardware.Current.Name)"
        }
        Wait-Text (Wait-Control $radio $id 'WatchState') '尚未检测'
        Write-Output ("PASS wireless diagnostics, passive listener defaults to idle: " + $hardware.Current.Name)
        $radio.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close()
        Invoke-Button $main 'NavBack'
    }
    Wait-Text $toggle '启动本机测试'
    if (-not $LoopbackOnly) {
        Invoke-Button $main 'WaitForAx101'
        Wait-Text $toggle '停止等待'
        Wait-Text (Wait-Control $main $id 'ListenTitle') '正在等待 AX101 链路'
        Invoke-Button $main 'ToggleReceiver'
        Wait-Text $toggle '启动本机测试'
    }
    Invoke-Button $main 'ToggleReceiver'
    Wait-Text $toggle '停止本机测试'

    # Both prompts belong to this isolated test process. Never invoke other windows.
    $ownRequest = [System.Windows.Automation.AndCondition]::new(
        [System.Windows.Automation.PropertyCondition]::new($pidProperty, $process.Id),
        [System.Windows.Automation.PropertyCondition]::new($nameProperty, 'MarcoDrop · 接收请求'))
    foreach ($choice in 'Decline','AcceptOffer') {
        Invoke-Button $main 'SendTestNote'
        $deadline = [DateTime]::UtcNow.AddSeconds(8)
        do {
            $prompt = $desktop.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $ownRequest)
            if ($null -ne $prompt) { break }
            Start-Sleep -Milliseconds 80
        } until ([DateTime]::UtcNow -gt $deadline)
        if ($null -eq $prompt) { throw 'Missing consent window' }
        Invoke-Button $prompt $choice
        $noteButton = Wait-Control $main $id 'SendTestNote'
        $deadline = [DateTime]::UtcNow.AddSeconds(8)
        while (-not $noteButton.Current.IsEnabled) {
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Sample transfer did not finish' }
            Start-Sleep -Milliseconds 80
        }
        $receipts = @(Get-ChildItem -LiteralPath (Join-Path $folder 'inbox') -Filter '*.txt' -File -ErrorAction SilentlyContinue)
        if ($choice -eq 'Decline' -and $receipts.Count -ne 0) { throw 'Declined upload left a file' }
        if ($choice -eq 'AcceptOffer' -and ($receipts.Count -ne 1 -or $receipts[0].Length -le 0)) { throw 'Expected one delivered note' }
    }
    Wait-Text (Wait-Control $main $id 'HistoryCount') '1 项记录'
    if (-not (Test-Path -LiteralPath (Join-Path $folder 'data/workspace.json'))) { throw 'Portable history missing' }
    Invoke-Button $main 'ToggleReceiver'
    Wait-Text $toggle '启动本机测试'
    # Closing the panel window must keep MarcoDrop running in the tray.
    $main.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close()
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    while ($null -ne $desktop.FindFirst([System.Windows.Automation.TreeScope]::Children, $ownMain)) {
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Closing the panel left it visible' }
        Start-Sleep -Milliseconds 80
    }
    if ($process.HasExited) { throw 'Closing the panel exited the application' }
    $main = Reopen-Panel $exe $ownMain
    Invoke-Button $main 'OpenSettings'
    Invoke-Button $main 'QuitApp'
    if (-not $process.WaitForExit(8000) -or $process.ExitCode -ne 0) { throw 'Application did not quit cleanly' }
    Write-Output 'PASS desktop startup, start/stop, manual decline/accept, saved note, portable history, close-to-tray, quit'

    $process.Dispose()
    $process = $null
    $process = Start-Process -FilePath $exe -ArgumentList '--portable','--background' -PassThru
    if (-not $process.WaitForInputIdle(8000)) { throw 'Background startup did not become idle' }
    $ownMain = Main-Condition $process
    $deadline = [DateTime]::UtcNow.AddSeconds(1)
    do {
        if ($process.HasExited) { throw 'Background process exited early' }
        if ($null -ne $desktop.FindFirst([System.Windows.Automation.TreeScope]::Children, $ownMain)) {
            throw 'Background startup displayed a panel'
        }
        Start-Sleep -Milliseconds 80
    } until ([DateTime]::UtcNow -gt $deadline)
    $main = Reopen-Panel $exe $ownMain
    Invoke-Button $main 'OpenSettings'
    Invoke-Button $main 'QuitApp'
    if (-not $process.WaitForExit(8000) -or $process.ExitCode -ne 0) { throw 'Background process did not quit cleanly' }
    Write-Output 'PASS silent background startup, no visible panel, same-process activation, quit'

    # Exercise the same host shutdown used after a real radio run, with no
    # --wait-ax101 so this window/handoff check cannot start a radio session.
    $process.Dispose()
    $process = $null
    $process = Start-Process -FilePath $exe -ArgumentList @('--portable','--session-id','desktop-smoke','--send',('"' + $fixture + '"')) -PassThru
    $sendCondition = [System.Windows.Automation.AndCondition]::new(
        [System.Windows.Automation.PropertyCondition]::new($pidProperty, $process.Id),
        [System.Windows.Automation.PropertyCondition]::new($nameProperty, 'MarcoDrop · 发送文件'))
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    do {
        $send = $desktop.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $sendCondition)
        if ($null -ne $send) { break }
        Start-Sleep -Milliseconds 80
    } until ([DateTime]::UtcNow -gt $deadline)
    if ($null -eq $send) { throw 'Managed sender sheet did not open' }
    Wait-Text (Wait-Control $send $id 'FileTitle') '待发送文件 · 1'
    $process.Refresh()
    if ($process.MainWindowTitle -ne 'MarcoDrop · 文件投送' -or !$process.CloseMainWindow()) {
        throw 'Managed host could not close the main panel with the sender open'
    }
    if (!$process.WaitForExit(3000) -or $process.ExitCode -ne 0) { throw 'Managed host deadline elapsed before clean shutdown' }
    Write-Output 'PASS managed main-window shutdown within host deadline with sender open'
}
finally {
    if ($process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    $resolved = [IO.Path]::GetFullPath($folder)
    if ((Split-Path -Parent $resolved) -eq $temp.TrimEnd('\') -and
        (Split-Path -Leaf $resolved) -match '^marcodrop-ui-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolved -Force -Recurse
    }
}
