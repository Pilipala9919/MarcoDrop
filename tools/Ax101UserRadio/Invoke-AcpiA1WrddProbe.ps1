# SPDX-License-Identifier: GPL-3.0-only
# Standalone Candidate A-1 (single-instance, single-shot read-only WRDD) host
# orchestrator for MarcoDropAx101AcpiProbe (UMDF 2.33, v0.2.0.18).
#
# Omit -RunHardwareTest for read-only preflight verification (zero driver,
# registry, certificate, or device mutation). Dot-source this script in offline
# tests to exercise Invoke-AcpiA1WrddProbeSession with complete hermetic seams.
[CmdletBinding()]
param(
    [string]$PackageDirectory = '',
    [string]$CertificateFile = '',
    [string]$ExpectedCertificateSha256 = '',
    [string]$ExpectedCatalogSha256 = '',
    [string]$IntelBaseline = '',
    [string]$RunDirectory = '',
    [ValidateSet('AllowNullAndUnknown', 'Default')][string]$ExpectedPolicyMode = 'AllowNullAndUnknown',
    [ValidateRange(1, 15)][int]$OuterSessionDeadlineSeconds = 6,
    [switch]$RunHardwareTest,
    [switch]$ConfirmLegacyDeviceOwnership
)

$ErrorActionPreference = 'Stop'

# P1-2: Snapshot ALL caller CLI parameters BEFORE dot-sourcing Invoke-AwdlRadioSession.ps1
# so its top-level param(...) block can NEVER clobber caller arguments or switches!
$script:A1CliParams = [ordered]@{
    PackageDirectory = $PackageDirectory
    CertificateFile = $CertificateFile
    ExpectedCertificateSha256 = $ExpectedCertificateSha256
    ExpectedCatalogSha256 = $ExpectedCatalogSha256
    IntelBaseline = $IntelBaseline
    RunDirectory = $RunDirectory
    ExpectedPolicyMode = $ExpectedPolicyMode
    OuterSessionDeadlineSeconds = $OuterSessionDeadlineSeconds
    RunHardwareTest = [bool]$RunHardwareTest
    ConfirmLegacyDeviceOwnership = [bool]$ConfirmLegacyDeviceOwnership
}
. (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1')
. (Join-Path $PSScriptRoot 'RegulatoryMccPolicy.ps1')
$PackageDirectory = $script:A1CliParams.PackageDirectory
$CertificateFile = $script:A1CliParams.CertificateFile
$ExpectedCertificateSha256 = $script:A1CliParams.ExpectedCertificateSha256
$ExpectedCatalogSha256 = $script:A1CliParams.ExpectedCatalogSha256
$IntelBaseline = $script:A1CliParams.IntelBaseline
$RunDirectory = $script:A1CliParams.RunDirectory
$ExpectedPolicyMode = $script:A1CliParams.ExpectedPolicyMode
$OuterSessionDeadlineSeconds = $script:A1CliParams.OuterSessionDeadlineSeconds
$RunHardwareTest = [switch]$script:A1CliParams.RunHardwareTest
$ConfirmLegacyDeviceOwnership = [switch]$script:A1CliParams.ConfirmLegacyDeviceOwnership

$script:A1SupportedDriverVersions = @('0.2.0.1', '0.2.0.2', '0.2.0.3', '0.2.0.4', '0.2.0.5', '0.2.0.6', '0.2.0.7', '0.2.0.8', '0.2.0.9', '0.2.0.10', '0.2.0.11', '0.2.0.12', '0.2.0.13', '0.2.0.14', '0.2.0.15', '0.2.0.16', '0.2.0.17', '0.2.0.18')
$script:A1InfFileName = 'MarcoDropAx101AcpiProbe.inf'
$script:A1CatFileName = 'MarcoDropAx101AcpiProbe.cat'
$script:A1DllFileName = 'MarcoDropAx101AcpiProbe.dll'
$script:A1InterfaceGuid = '7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101'
$script:A1Magic = [uint32]0x3141444D
$script:A1ContractVersion = [uint32]2
$script:A1MethodWrdd = [uint32]1
$script:A1IoctlEvalWrdd = [uint32]0x0022E404
$script:A1IoctlQueryIdentity = [uint32]0x0022E408
$script:A1IdentityResponseBytes = 160
$script:A1WrddRequestBytes = 136
$script:A1MaxRawBytes = 16384
$script:A1RecordTotalBytes = 16608
$script:A1DefaultSeamPnpEpoch = [uint32]1
$script:A1DefaultSeamDeviceToken = [uint64]0xA1000001L
$script:A1DefaultSeamArrivalToken = [uint64]0xA1E00001L
$script:A1AcpiOutputSigV1 = [uint32]0x426F6541
$script:A1AcpiArgInteger = [uint16]0
$script:A1AcpiArgPackage = [uint16]3
$script:A1AcpiWifiDomain = [uint32]7

function Assert-CompleteHermeticA1TestSeams {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$TestSeams,
        [bool]$RunHardwareTest = $false
    )
    if (-not $TestSeams.ContainsKey('StateDirectory') -or [string]::IsNullOrWhiteSpace([string]$TestSeams['StateDirectory'])) {
        throw 'Hermetic A-1 test seams require an explicit isolated StateDirectory.'
    }
    $sandboxDir = [IO.Path]::GetFullPath([string]$TestSeams['StateDirectory']).TrimEnd('\', '/')
    if (Test-IsForbiddenHermeticSandboxRoot $sandboxDir) {
        throw "Hermetic A-1 test seams forbid production or system StateDirectory '$sandboxDir'."
    }
    $preflightKeys = @(
        'AclInspectorFn', 'GetEnvironmentFn', 'GetHandbackDeviceFn',
        'TestHandbackBaselineFn', 'VerifyIntelCandidateFn', 'GetWirelessStatusFn'
    )
    $hardwareKeys = @(
        'ReadDevicePropsFn', 'InspectStoreInfFn', 'CertStoreAdapter', 'IsPidAliveFn',
        'StagePackageFn', 'RemovePackageFn', 'SelectIdentityFn', 'WaitInterfaceReadyFn',
        'InvokeIoctlFn', 'AuthorizeHandbackFn', 'SelectIntelAfterProbeFn',
        'FinishIdentityTrialFn', 'DiagnosticAuditFn'
    )
    $requiredKeys = if ($RunHardwareTest) { $preflightKeys + $hardwareKeys } else { $preflightKeys }
    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $requiredKeys) {
        if (-not $TestSeams.ContainsKey($k) -or $null -eq $TestSeams[$k]) {
            $missing.Add($k)
        } elseif ($k -ne 'CertStoreAdapter' -and ($TestSeams[$k] -isnot [scriptblock])) {
            $missing.Add("$k(not-scriptblock)")
        }
    }
    if ($RunHardwareTest) {
        # P1-2: Enforce ALL required CertStoreAdapter sub-callbacks BEFORE lease/state creation!
        $certObj = if ($TestSeams.ContainsKey('CertStoreAdapter')) { $TestSeams['CertStoreAdapter'] } else { $null }
        foreach ($subName in @('Contains', 'Add', 'RemoveByThumbprint')) {
            $subFn = if ($null -eq $certObj) {
                $null
            } elseif ($certObj -is [System.Collections.IDictionary]) {
                if ($certObj.Contains($subName)) { $certObj[$subName] } else { $null }
            } elseif ($null -ne $certObj.PSObject.Properties[$subName]) {
                $certObj.$subName
            } else { $null }
            if ($subFn -isnot [scriptblock]) {
                $missing.Add("CertStoreAdapter.$subName")
            }
        }
        foreach ($optFnKey in @('BeforePreSubmitPersistFn', 'AfterPreSubmitPersistFn', 'OpenBoundHandleFn', 'RequeryBoundHandleIdentityFn', 'CloseBoundHandleFn', 'BeforeIdentityQueryFn')) {
            if ($TestSeams.ContainsKey($optFnKey) -and $null -ne $TestSeams[$optFnKey] -and ($TestSeams[$optFnKey] -isnot [scriptblock])) {
                $missing.Add("$optFnKey(not-scriptblock)")
            }
        }
        if ($TestSeams.ContainsKey('AcpiA1NativeTransport') -and $null -ne $TestSeams['AcpiA1NativeTransport']) {
            if (-not ($TestSeams['AcpiA1NativeTransport'] -is [MarcoDrop.IAcpiA1NativeTransport])) {
                $missing.Add('AcpiA1NativeTransport(not-IAcpiA1NativeTransport)')
            }
        }
    }
    if ($missing.Count -gt 0) {
        throw ('Incomplete hermetic A-1 test seams (missing/invalid: ' + ($missing -join ', ') + '); refusing partial system fallback.')
    }
    return $sandboxDir
}

function Initialize-AcpiA1Client {
    if ($script:HermeticTestBackendActive) {
        throw 'Hermetic test mode forbids initializing native AcpiA1Client.'
    }
    if ('MarcoDrop.AcpiA1Client' -as [type]) { return }
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace MarcoDrop {
    public sealed class AcpiA1IdentityQueryRawResult {
        public bool IoSubmitted;
        public bool IoCompleted;
        public bool CancelAttempted;
        public bool CancelSucceeded;
        public bool CancelCompleted;
        public bool UnknownInFlight;
        public uint BytesReturned;
        public int Win32Error;
    }

    public sealed class AcpiA1IdentityInfo {
        public bool Succeeded;
        public bool HeaderAndSizeValid;
        public bool QuerySubmitted;
        public bool QueryCompleted;
        public bool CancelAttempted;
        public bool CancelSucceeded;
        public bool CancelCompleted;
        public bool UnknownInFlight;
        public bool FormatInvalid;
        public bool TxAuthorizedFlag;
        public bool FirmwareLoadedFlag;
        public bool DmaExposedFlag;
        public bool ZeroTxInvariantViolated;
        public string FailureReason;
        public int Win32Error;
        public uint BytesReturned;
        public string InterfacePath;
        public uint PolicyMode;
        public uint PnpEpoch;
        public bool TargetHardwareIdVerified;
        public bool PdoNameVerified;
        public bool ProbeExecuted;
        public bool Removed;
        public ulong DeviceInstanceToken;
        public ulong ArrivalEpochToken;
        public long PrepareHardwareUtc100ns;
        public string PdoNameAscii;
    }

    public sealed class AcpiA1OpenHandleOutcome {
        public bool InterfaceFound;
        public string InterfacePath;
        public bool HandleOpened;
        public bool Opened;
        public bool QuerySubmitted;
        public bool QueryCompleted;
        public bool QueryCancelAttempted;
        public bool QueryCancelSucceeded;
        public bool QueryCancelCompleted;
        public bool QueryUnknownInFlight;
        public bool QueryFormatInvalid;
        public uint QueryBytesReturned;
        public string FailureReason;
        public int Win32Error;
        public AcpiA1IdentityInfo Identity;
        public AcpiA1BoundHandle BoundHandle;
    }

    public sealed class AcpiA1InFlightIoLease {
        private static long NextId = 0;
        private readonly object _gate = new object();
        private readonly SafeFileHandle _devHandle;
        private ManualResetEvent _event;
        private GCHandle _inPin;
        private GCHandle _outPin;
        private IntPtr _ovlMem;
        private byte[] _outBuf;
        private readonly Win32GetOverlappedResultHook _getOvlHook;
        private readonly Win32GetLastErrorHook _getErrHook;
        private RegisteredWaitHandle _regWait;
        private Timer _retryTimer;
        private bool _released;
        private bool _lateCompletionObserved;
        private bool _lateResultAvailable;
        private bool _lateResultUnavailableHandleClosed;
        private string _lateResultStatus = "Pending";
        private uint _lateBytesReturned;
        private int _lateWin32Error;
        private uint? _lateBytesReturnedKnown;
        private int? _lateWin32ErrorKnown;
        private byte[] _lateRawRecordBytes;
        private int _lateReclaimRetryCount;
        private int _lateIoIncomplete996Count;
        private bool _foregroundIoIncomplete996Observed;
        private int _foregroundIoIncomplete996Count;
        private bool _lateReclaimRetriesExhausted;
        private bool _handleClosedAfter996;
        private int _reclaimReleaseCount;

        public int MaxLateReclaimRetries = 8;
        public int LateReclaimBaseDelayMs = 25;

        public long LeaseId { get; private set; }
        public string InterfacePath { get; private set; }
        public IntPtr OverlappedPtr { get { return _ovlMem; } }
        public IntPtr InBufferPtr { get { return _inPin.IsAllocated ? _inPin.AddrOfPinnedObject() : IntPtr.Zero; } }
        public IntPtr OutBufferPtr { get { return _outPin.IsAllocated ? _outPin.AddrOfPinnedObject() : IntPtr.Zero; } }
        public IntPtr EventHandlePtr { get { return _event != null ? _event.SafeWaitHandle.DangerousGetHandle() : IntPtr.Zero; } }
        public bool IsReleased { get { lock (_gate) { return _released; } } }
        public bool PinnedBuffersHeld { get { lock (_gate) { return !_released && _ovlMem != IntPtr.Zero; } } }
        public bool EventHandleStillOpen { get { lock (_gate) { return !_released && _event != null && !_event.SafeWaitHandle.IsClosed; } } }
        public bool LateCompletionObserved { get { lock (_gate) { return _lateCompletionObserved; } } }
        public bool LateResultAvailable { get { lock (_gate) { return _lateResultAvailable; } } }
        public bool LateResultUnavailableHandleClosed { get { lock (_gate) { return _lateResultUnavailableHandleClosed; } } }
        public bool LateHandleClosedAfter996Retained { get { lock (_gate) { return _handleClosedAfter996; } } }
        public bool ForegroundIoIncomplete996Observed { get { lock (_gate) { return _foregroundIoIncomplete996Observed; } } }
        public int ForegroundIoIncomplete996Count { get { lock (_gate) { return _foregroundIoIncomplete996Count; } } }
        public bool AnyIoIncomplete996Observed { get { lock (_gate) { return _foregroundIoIncomplete996Observed || _lateIoIncomplete996Count > 0; } } }
        public int ReclaimReleaseCount { get { lock (_gate) { return _reclaimReleaseCount; } } }
        public string LateResultStatus { get { lock (_gate) { return _lateResultStatus; } } }
        public uint LateBytesReturned { get { lock (_gate) { return _lateBytesReturned; } } }
        public int LateWin32Error { get { lock (_gate) { return _lateWin32Error; } } }
        public uint? LateBytesReturnedKnown { get { lock (_gate) { return _lateBytesReturnedKnown; } } }
        public int? LateWin32ErrorKnown { get { lock (_gate) { return _lateWin32ErrorKnown; } } }
        public byte[] LateRawRecordBytes { get { lock (_gate) { return _lateRawRecordBytes; } } }
        public int LateReclaimRetryCount { get { lock (_gate) { return _lateReclaimRetryCount; } } }
        public int LateIoIncomplete996Count { get { lock (_gate) { return _lateIoIncomplete996Count; } } }
        public bool LateReclaimRetriesExhausted { get { lock (_gate) { return _lateReclaimRetriesExhausted; } } }

        internal AcpiA1InFlightIoLease(
            SafeFileHandle devHandle, string interfacePath, byte[] inBuf, byte[] outBuf,
            Win32GetOverlappedResultHook getOvlHook, Win32GetLastErrorHook getErrHook, int ovlStructSize) {
            LeaseId = Interlocked.Increment(ref NextId);
            _devHandle = devHandle;
            InterfacePath = interfacePath;
            _outBuf = outBuf;
            _getOvlHook = getOvlHook;
            _getErrHook = getErrHook;
            _event = new ManualResetEvent(false);
            try {
                if (inBuf != null) { _inPin = GCHandle.Alloc(inBuf, GCHandleType.Pinned); }
                _outPin = GCHandle.Alloc(outBuf, GCHandleType.Pinned);
                _ovlMem = Marshal.AllocHGlobal(ovlStructSize);
            } catch {
                ReleaseNow();
                throw;
            }
        }

        internal void RecordForegroundIoIncomplete996() {
            lock (_gate) {
                if (_released) return;
                _foregroundIoIncomplete996Observed = true;
                _foregroundIoIncomplete996Count++;
                if (_lateResultStatus == "Pending") {
                    _lateResultStatus = "StillInFlight996";
                }
            }
        }

        public bool TryReclaimCompleted() {
            lock (_gate) {
                if (_released) return true;
                if (_getOvlHook == null) {
                    if (_event == null || _event.SafeWaitHandle.IsClosed || !_event.WaitOne(0)) {
                        return false;
                    }
                }
                if (_devHandle == null || _devHandle.IsInvalid || _devHandle.IsClosed) {
                    /* R35 & R36 P1: If EITHER foreground OR background ALREADY observed 996 (ERROR_IO_INCOMPLETE / StillInFlight996)
                       for this same request/signal, closing the original handle CANNOT upgrade that refuted signal into a completion proof!
                       Stop the retry timer and RETAIN lease, pinned buffers, OVERLAPPED memory, and event handle
                       until an attributable terminal state is obtained (or explicit ReleaseNow() teardown). */
                    if (_foregroundIoIncomplete996Observed || _lateIoIncomplete996Count > 0) {
                        _handleClosedAfter996 = true;
                        _lateCompletionObserved = false;
                        _lateResultAvailable = false;
                        _lateResultUnavailableHandleClosed = true;
                        _lateResultStatus = "StillInFlight996HandleClosedRetained";
                        _lateBytesReturnedKnown = null;
                        _lateWin32ErrorKnown = null;
                        _lateBytesReturned = 0u;
                        _lateWin32Error = 6;
                        _lateRawRecordBytes = null;
                        Timer tStop = _retryTimer;
                        _retryTimer = null;
                        if (tStop != null) {
                            try { tStop.Dispose(); } catch { }
                        }
                        return false;
                    }
                    /* R34 P2-2 (Case 4): First late signal arrived AFTER the original device handle was already
                       closed/invalid (never contradicted by 996). Never fabricate 0/0 success: explicitly record
                       ResultUnknownHandleClosed with nullable known fields = null, and reclaim safely. */
                    _lateCompletionObserved = true;
                    _lateResultAvailable = false;
                    _lateResultUnavailableHandleClosed = true;
                    _lateResultStatus = "ResultUnknownHandleClosed";
                    _lateBytesReturnedKnown = null;
                    _lateWin32ErrorKnown = null;
                    _lateBytesReturned = 0u;
                    _lateWin32Error = 6;
                    _lateRawRecordBytes = null;
                    ReleaseLocked();
                    return true;
                }
                uint ret = 0;
                int err = 0;
                bool ok = false;
                if (_getOvlHook != null) {
                    uint[] retBox = new uint[1];
                    ok = _getOvlHook(_devHandle, _ovlMem, retBox, false);
                    ret = retBox[0];
                    err = ok ? 0 : (_getErrHook != null ? _getErrHook() : Marshal.GetLastWin32Error());
                } else {
                    ok = Win32AcpiA1NativeTransport.TryNativeGetOverlappedResult(_devHandle, _ovlMem, out ret, false, out err);
                }
                if (!ok && err == 996) {
                    _lateIoIncomplete996Count++;
                    _lateResultStatus = "StillInFlight996";
                    return false;
                }
                _lateCompletionObserved = true;
                _lateResultAvailable = true;
                _lateResultUnavailableHandleClosed = false;
                _lateBytesReturned = ret;
                _lateWin32Error = ok ? 0 : err;
                _lateBytesReturnedKnown = ret;
                _lateWin32ErrorKnown = ok ? 0 : err;
                _lateResultStatus = ok ? "CompletedOk" : "CompletedWin32Error";
                if (ok && ret > 0u && _outBuf != null) {
                    int copyLen = (int)Math.Min((long)ret, (long)_outBuf.Length);
                    _lateRawRecordBytes = new byte[copyLen];
                    Buffer.BlockCopy(_outBuf, 0, _lateRawRecordBytes, 0, copyLen);
                }
                ReleaseLocked();
                return true;
            }
        }

        private void HandleWatcherSignaled() {
            if (TryReclaimCompleted()) {
                return;
            }
            ScheduleNextBoundedRetry();
        }

        private void OnRetryTimerTick(object state) {
            try {
                if (!TryReclaimCompleted()) {
                    ScheduleNextBoundedRetry();
                }
            } catch { }
        }

        private void ScheduleNextBoundedRetry() {
            lock (_gate) {
                if (_released || _handleClosedAfter996) return;
                int maxR = MaxLateReclaimRetries > 0 ? MaxLateReclaimRetries : 0;
                if (_lateReclaimRetryCount >= maxR) {
                    _lateReclaimRetriesExhausted = true;
                    Timer tDone = _retryTimer;
                    _retryTimer = null;
                    if (tDone != null) {
                        try { tDone.Dispose(); } catch { }
                    }
                    return;
                }
                _lateReclaimRetryCount++;
                int mult = _lateReclaimRetryCount <= 2 ? 1 : (_lateReclaimRetryCount <= 4 ? 2 : (_lateReclaimRetryCount <= 6 ? 4 : 8));
                int baseMs = LateReclaimBaseDelayMs > 0 ? LateReclaimBaseDelayMs : 25;
                int delayMs = Math.Max(5, baseMs * mult);
                if (_retryTimer == null) {
                    _retryTimer = new Timer(OnRetryTimerTick, null, delayMs, Timeout.Infinite);
                } else {
                    try { _retryTimer.Change(delayMs, Timeout.Infinite); } catch { }
                }
            }
        }

        public void ReleaseNow() {
            lock (_gate) {
                ReleaseLocked();
            }
        }

        private void ReleaseLocked() {
            if (_released) return;
            _released = true;
            _reclaimReleaseCount++;
            Timer rt = _retryTimer;
            _retryTimer = null;
            if (rt != null) {
                try { rt.Dispose(); } catch { }
            }
            RegisteredWaitHandle rw = _regWait;
            _regWait = null;
            if (rw != null) {
                try { rw.Unregister(null); } catch { }
            }
            if (_ovlMem != IntPtr.Zero) {
                Marshal.FreeHGlobal(_ovlMem);
                _ovlMem = IntPtr.Zero;
            }
            if (_outPin.IsAllocated) { _outPin.Free(); }
            if (_inPin.IsAllocated) { _inPin.Free(); }
            ManualResetEvent ev = _event;
            _event = null;
            if (ev != null) {
                try { ev.Dispose(); } catch { }
            }
            Win32AcpiA1NativeTransport.UnregisterActiveLease(this);
        }

        internal void ArmLateReclaimWatcher() {
            Win32AcpiA1NativeTransport.RegisterActiveLease(this);
            lock (_gate) {
                if (_released || _event == null || _regWait != null) return;
                _regWait = ThreadPool.RegisterWaitForSingleObject(
                    _event,
                    delegate(object state, bool timedOut) {
                        try { HandleWatcherSignaled(); } catch { }
                    },
                    null,
                    -1,
                    true);
            }
        }
    }

    public sealed class AcpiA1IoctlResult {
        public bool InterfaceFound;
        public string InterfacePath;
        public bool TransportMethodEntered;
        public bool WrddUpperIoctlSent;
        public bool DispatchPermitGranted;
        public string DispatchDecisionOrder;
        public long DispatchDecisionElapsedMs;
        public bool Completed;
        public bool OuterRequestCompleted;
        public bool OuterDeadlineReached;
        public bool OuterBudgetExpiredBeforeDispatch;
        public long OuterBudgetElapsedBeforeDispatchMs;
        public int OuterBudgetRemainingBeforeDispatchMs;
        public int EffectiveOuterTimeoutMs;
        public int FirstWaitTimeoutMs;
        public bool FirstWaitSkippedExpiredAfterSubmit;
        public uint FirstWaitResult;
        public bool FirstWaitFailed;
        public int FirstWaitWin32Error;
        public long SubmitDurationMs;
        public bool DeadlineMonitorArmed;
        public bool DeadlineMonitorTriggered;
        public long DeadlineMonitorElapsedMs;
        public long DeadlineMonitorUtc100ns;
        public bool CancelInitiatedDuringSubmit;
        public int CancelIoExAttempts;
        public int CancelIoExWin32Error;
        public string CancelOutcome;
        public string OuterRequestOutcome;
        public bool LateSynchronousCompletionAfterDeadline;
        public bool OuterIoIncomplete996;
        public long CancelTriggerElapsedMs;
        public uint CancelWaitResult;
        public bool PinnedResourcesHeldInFlight;
        public bool EventHandleRetainedInFlight;
        public long InFlightLeaseId;
        public AcpiA1InFlightIoLease InFlightIoLease;
        public bool BlockingGetOverlappedWaitUsed;
        public bool CancelIoExAttempted;
        public bool CancelIoExSucceeded;
        public bool OuterCancelCompleted;
        public bool IdentityReverifyFailed;
        public bool IdentityQueryUnknownInFlight;
        public bool IdentityQueryFormatInvalid;
        public bool TargetEpochConflict;
        public bool PolicyModeMismatch;
        public bool ZeroTxInvariantViolated;
        public uint ExpectedPolicyMode;
        public uint ObservedPolicyMode;
        public bool PreTransportCommitFailed;
        public string PreTransportCommitError;
        public string ConflictReason;
        public AcpiA1IdentityInfo PreDispatchIdentityResult;
        public int Win32Error;
        public uint BytesReturned;
        public long HostSendStartUtc100ns;
        public long HostCancelObservedUtc100ns;
        public long HostReturnUtc100ns;
        public byte[] RawRecordBytes;
    }

    public sealed class InterfaceQueryOutcome {
        public string Status;
        public int ConfigRet;
        public int InterfaceCount;
        public string[] Paths;
    }

    public interface IAcpiA1NativeTransport {
        InterfaceQueryOutcome QueryInterfaceForInstance(string deviceInstanceId);
        object OpenDeviceHandle(string interfacePath, out int win32Error);
        void CloseDeviceHandle(object handle);
        bool QueryIdentityOnHandle(object handle, byte[] outBuf, out uint bytesReturned, out int win32Error);
        AcpiA1IoctlResult EvalWrddOverlappedOnHandle(object handle, string interfacePath, byte[] reqBytes, int outerTimeoutMs);
    }

    public interface IAcpiA1DetailedIdentityTransport {
        AcpiA1IdentityQueryRawResult QueryIdentityDetailedOnHandle(object handle, byte[] outBuf);
    }

    public interface IAcpiA1MonotonicDeadlineTransport {
        AcpiA1IoctlResult EvalWrddOverlappedOnHandle(
            object handle, string interfacePath, byte[] reqBytes,
            Stopwatch sessionBudgetStopwatch, int outerTotalBudgetMs);
    }

    public delegate bool Win32DeviceIoControlHook(SafeFileHandle dev, uint code, IntPtr inBuf, uint inLen, IntPtr outBuf, uint outLen, uint[] retBox, IntPtr ovl);
    public delegate uint Win32WaitForSingleObjectHook(IntPtr handle, uint ms);
    public delegate bool Win32CancelIoExHook(SafeFileHandle dev, IntPtr ovl);
    public delegate bool Win32GetOverlappedResultHook(SafeFileHandle dev, IntPtr ovl, uint[] retBox, bool wait);
    public delegate int Win32GetLastErrorHook();

    public delegate InterfaceQueryOutcome A1QueryInterfaceDelegate(string deviceInstanceId);
    public delegate object[] A1OpenHandleDelegate(string interfacePath);
    public delegate void A1CloseHandleDelegate(object handle);
    public delegate object[] A1QueryIdentityDelegate(object handle, byte[] outBuf);
    public delegate AcpiA1IdentityQueryRawResult A1QueryIdentityDetailedDelegate(object handle, byte[] outBuf);
    public delegate AcpiA1IoctlResult A1EvalWrddDelegate(object handle, string interfacePath, byte[] reqBytes, int outerTimeoutMs);
    public delegate AcpiA1IoctlResult A1EvalWrddDeadlineDelegate(object handle, string interfacePath, byte[] reqBytes, Stopwatch sessionBudgetStopwatch, int outerTotalBudgetMs);

    public sealed class DelegateAcpiA1NativeTransport : IAcpiA1NativeTransport, IAcpiA1DetailedIdentityTransport, IAcpiA1MonotonicDeadlineTransport {
        public A1QueryInterfaceDelegate QueryInterfaceFn;
        public A1OpenHandleDelegate OpenDeviceHandleFn;
        public A1CloseHandleDelegate CloseDeviceHandleFn;
        public A1QueryIdentityDelegate QueryIdentityOnHandleFn;
        public A1QueryIdentityDetailedDelegate QueryIdentityDetailedOnHandleFn;
        public A1EvalWrddDelegate EvalWrddOnHandleFn;
        public A1EvalWrddDeadlineDelegate EvalWrddWithDeadlineOnHandleFn;

        public InterfaceQueryOutcome QueryInterfaceForInstance(string deviceInstanceId) {
            return QueryInterfaceFn != null ? QueryInterfaceFn(deviceInstanceId)
                : new InterfaceQueryOutcome { Status = "Absent", ConfigRet = 0, InterfaceCount = 0, Paths = new string[0] };
        }
        public object OpenDeviceHandle(string interfacePath, out int win32Error) {
            win32Error = 0;
            if (OpenDeviceHandleFn == null) { win32Error = 2; return null; }
            object[] r = OpenDeviceHandleFn(interfacePath);
            if (r == null || r.Length == 0) { win32Error = 2; return null; }
            if (r.Length > 1 && r[1] != null) win32Error = Convert.ToInt32(r[1]);
            return r[0];
        }
        public void CloseDeviceHandle(object handle) {
            if (CloseDeviceHandleFn != null) CloseDeviceHandleFn(handle);
        }
        public bool QueryIdentityOnHandle(object handle, byte[] outBuf, out uint bytesReturned, out int win32Error) {
            var d = QueryIdentityDetailedOnHandle(handle, outBuf);
            bytesReturned = d.BytesReturned;
            win32Error = d.Win32Error;
            return d.IoCompleted && d.Win32Error == 0;
        }
        public AcpiA1IdentityQueryRawResult QueryIdentityDetailedOnHandle(object handle, byte[] outBuf) {
            if (QueryIdentityDetailedOnHandleFn != null) {
                var r = QueryIdentityDetailedOnHandleFn(handle, outBuf);
                return r ?? new AcpiA1IdentityQueryRawResult { IoSubmitted = false, IoCompleted = true, Win32Error = 1617 };
            }
            var raw = new AcpiA1IdentityQueryRawResult { IoSubmitted = true };
            if (QueryIdentityOnHandleFn == null) {
                raw.IoSubmitted = false; raw.IoCompleted = true; raw.Win32Error = 1617;
                return raw;
            }
            object[] arr = QueryIdentityOnHandleFn(handle, outBuf);
            if (arr == null || arr.Length < 3) {
                raw.IoCompleted = true; raw.Win32Error = 1617;
                return raw;
            }
            bool ok = Convert.ToBoolean(arr[0]);
            raw.BytesReturned = Convert.ToUInt32(arr[1]);
            raw.Win32Error = Convert.ToInt32(arr[2]);
            if (!ok && raw.Win32Error == 1460) {
                raw.IoCompleted = false;
                raw.CancelAttempted = true;
                raw.CancelSucceeded = false;
                raw.CancelCompleted = false;
                raw.UnknownInFlight = true;
            } else {
                raw.IoCompleted = true;
                raw.UnknownInFlight = false;
            }
            return raw;
        }
        public AcpiA1IoctlResult EvalWrddOverlappedOnHandle(object handle, string interfacePath, byte[] reqBytes, int outerTimeoutMs) {
            if (EvalWrddOnHandleFn != null) {
                var r = EvalWrddOnHandleFn(handle, interfacePath, reqBytes, outerTimeoutMs);
                if (r != null) { r.TransportMethodEntered = true; }
                return r;
            }
            return new AcpiA1IoctlResult { InterfaceFound = true, InterfacePath = interfacePath, TransportMethodEntered = true, WrddUpperIoctlSent = false, Completed = false, Win32Error = 1 };
        }
        public AcpiA1IoctlResult EvalWrddOverlappedOnHandle(object handle, string interfacePath, byte[] reqBytes, Stopwatch sessionBudgetStopwatch, int outerTotalBudgetMs) {
            if (EvalWrddWithDeadlineOnHandleFn != null) {
                var r = EvalWrddWithDeadlineOnHandleFn(handle, interfacePath, reqBytes, sessionBudgetStopwatch, outerTotalBudgetMs);
                if (r != null) { r.TransportMethodEntered = true; }
                return r;
            }
            int remMs = outerTotalBudgetMs;
            if (sessionBudgetStopwatch != null && outerTotalBudgetMs > 0) {
                long rem = (long)outerTotalBudgetMs - sessionBudgetStopwatch.ElapsedMilliseconds;
                remMs = rem > 0L ? (rem > int.MaxValue ? int.MaxValue : (int)rem) : 0;
            }
            return EvalWrddOverlappedOnHandle(handle, interfacePath, reqBytes, remMs);
        }
    }

    public sealed class AcpiA1BoundHandle : IDisposable {
        internal readonly IAcpiA1NativeTransport Transport;
        internal object TransportHandle;
        public string DeviceInstanceId { get; private set; }
        public string InterfacePath { get; private set; }
        public AcpiA1IdentityInfo InitialIdentity { get; private set; }
        public bool IsClosed { get; private set; }

        internal AcpiA1BoundHandle(IAcpiA1NativeTransport transport, object transportHandle,
            string deviceInstanceId, string interfacePath, AcpiA1IdentityInfo initialIdentity) {
            Transport = transport;
            TransportHandle = transportHandle;
            DeviceInstanceId = deviceInstanceId;
            InterfacePath = interfacePath;
            InitialIdentity = initialIdentity;
            IsClosed = false;
        }

        public void Dispose() {
            if (IsClosed) return;
            IsClosed = true;
            object h = TransportHandle;
            TransportHandle = null;
            if (h != null && Transport != null) {
                try { Transport.CloseDeviceHandle(h); } catch { }
            }
        }
    }

    public sealed class Win32AcpiA1NativeTransport : IAcpiA1NativeTransport, IAcpiA1DetailedIdentityTransport, IAcpiA1MonotonicDeadlineTransport {
        private static Guid InterfaceGuid = new Guid("7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101");
        private const uint IOCTL_MARCO_A1_EVAL_WRDD = 0x0022E404u;
        private const uint IOCTL_MARCO_A1_QUERY_IDENTITY = 0x0022E408u;
        private const uint GENERIC_READ = 0x80000000u;
        private const uint GENERIC_WRITE = 0x40000000u;
        private const uint FILE_SHARE_READ = 1u;
        private const uint FILE_SHARE_WRITE = 2u;
        private const uint OPEN_EXISTING = 3u;
        private const uint FILE_FLAG_OVERLAPPED = 0x40000000u;
        private const int ERROR_IO_PENDING = 997;
        private const int ERROR_IO_INCOMPLETE = 996;
        private const int ERROR_OPERATION_ABORTED = 995;
        private const uint WAIT_OBJECT_0 = 0u;
        private const uint WAIT_TIMEOUT = 258u;
        private const uint WAIT_FAILED = 0xFFFFFFFFu;
        private const int RECORD_BYTES = 16608;

        private static readonly object ActiveLeasesGate = new object();
        private static readonly List<AcpiA1InFlightIoLease> ActiveLeases = new List<AcpiA1InFlightIoLease>();

        internal static void RegisterActiveLease(AcpiA1InFlightIoLease lease) {
            if (lease == null) return;
            lock (ActiveLeasesGate) {
                if (!ActiveLeases.Contains(lease)) ActiveLeases.Add(lease);
            }
        }

        internal static void UnregisterActiveLease(AcpiA1InFlightIoLease lease) {
            if (lease == null) return;
            lock (ActiveLeasesGate) {
                ActiveLeases.Remove(lease);
            }
        }

        public static AcpiA1InFlightIoLease[] GetActiveInFlightLeases() {
            lock (ActiveLeasesGate) {
                return ActiveLeases.ToArray();
            }
        }

        public static int TryReclaimAllInFlightLeases() {
            AcpiA1InFlightIoLease[] snapshot = GetActiveInFlightLeases();
            int reclaimed = 0;
            for (int i = 0; i < snapshot.Length; i++) {
                if (snapshot[i].TryReclaimCompleted()) reclaimed++;
            }
            return reclaimed;
        }

        internal static bool TryNativeGetOverlappedResult(SafeFileHandle dev, IntPtr ovl, out uint ret, bool wait, out int win32Err) {
            bool nativeOk = GetOverlappedResult(dev, ovl, out ret, wait);
            win32Err = nativeOk ? 0 : Marshal.GetLastWin32Error();
            return nativeOk;
        }

        /* Optional test-only syscall boundary hooks (null in production, preserving exact raw P/Invoke). */
        public Win32DeviceIoControlHook DeviceIoControlHook;
        public Win32WaitForSingleObjectHook WaitForSingleObjectHook;
        public Win32CancelIoExHook CancelIoExHook;
        public Win32GetOverlappedResultHook GetOverlappedResultHook;
        public Win32GetLastErrorHook GetLastWin32ErrorHook;
        public Action BeforeDispatchPermitCheckHook;

        private bool InvokeDeviceIoControl(SafeFileHandle dev, uint code, IntPtr inBuf, uint inLen, IntPtr outBuf, uint outLen, out uint ret, IntPtr ovl, out int win32Err) {
            if (DeviceIoControlHook != null) {
                uint[] retBox = new uint[1];
                bool ok = DeviceIoControlHook(dev, code, inBuf, inLen, outBuf, outLen, retBox, ovl);
                ret = retBox[0];
                win32Err = ok ? 0 : (GetLastWin32ErrorHook != null ? GetLastWin32ErrorHook() : Marshal.GetLastWin32Error());
                return ok;
            }
            bool nativeOk = DeviceIoControl(dev, code, inBuf, inLen, outBuf, outLen, out ret, ovl);
            win32Err = nativeOk ? 0 : Marshal.GetLastWin32Error();
            return nativeOk;
        }

        private uint InvokeWaitForSingleObject(IntPtr handle, uint ms, out int win32Err) {
            if (WaitForSingleObjectHook != null) {
                uint rc = WaitForSingleObjectHook(handle, ms);
                win32Err = (rc == WAIT_OBJECT_0 || rc == WAIT_TIMEOUT) ? 0 : (GetLastWin32ErrorHook != null ? GetLastWin32ErrorHook() : Marshal.GetLastWin32Error());
                return rc;
            }
            uint nativeRc = WaitForSingleObject(handle, ms);
            win32Err = (nativeRc == WAIT_OBJECT_0 || nativeRc == WAIT_TIMEOUT) ? 0 : Marshal.GetLastWin32Error();
            return nativeRc;
        }

        private bool InvokeCancelIoEx(SafeFileHandle dev, IntPtr ovl, out int win32Err) {
            if (CancelIoExHook != null) {
                bool ok = CancelIoExHook(dev, ovl);
                win32Err = ok ? 0 : (GetLastWin32ErrorHook != null ? GetLastWin32ErrorHook() : Marshal.GetLastWin32Error());
                return ok;
            }
            bool nativeOk = CancelIoEx(dev, ovl);
            win32Err = nativeOk ? 0 : Marshal.GetLastWin32Error();
            return nativeOk;
        }

        private bool InvokeGetOverlappedResult(SafeFileHandle dev, IntPtr ovl, out uint ret, bool wait, out int win32Err) {
            if (GetOverlappedResultHook != null) {
                uint[] retBox = new uint[1];
                bool ok = GetOverlappedResultHook(dev, ovl, retBox, wait);
                ret = retBox[0];
                win32Err = ok ? 0 : (GetLastWin32ErrorHook != null ? GetLastWin32ErrorHook() : Marshal.GetLastWin32Error());
                return ok;
            }
            bool nativeOk = GetOverlappedResult(dev, ovl, out ret, wait);
            win32Err = nativeOk ? 0 : Marshal.GetLastWin32Error();
            return nativeOk;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct OVERLAPPED_WIN32 {
            public UIntPtr Internal;
            public UIntPtr InternalHigh;
            public uint Offset;
            public uint OffsetHigh;
            public IntPtr hEvent;
        }

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Get_Device_Interface_List_SizeW(out uint len, ref Guid cls, string deviceInstanceId, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Get_Device_Interface_ListW(ref Guid cls, string deviceInstanceId, char[] buf, uint len, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr sec, uint disp, uint attr, IntPtr tpl);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle dev, uint code, IntPtr inBuf, uint inLen, IntPtr outBuf, uint outLen, out uint ret, IntPtr ovl);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CancelIoEx(SafeFileHandle dev, IntPtr ovl);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetOverlappedResult(SafeFileHandle dev, IntPtr ovl, out uint ret, bool wait);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint ms);

        public InterfaceQueryOutcome QueryInterfaceForInstance(string deviceInstanceId) {
            if (string.IsNullOrWhiteSpace(deviceInstanceId)) {
                return new InterfaceQueryOutcome { Status = "QueryFailed", ConfigRet = -1, InterfaceCount = -1, Paths = new string[0] };
            }
            for (int attempt = 0; attempt < 3; attempt++) {
                Guid g = InterfaceGuid;
                uint len = 0;
                int crSize = CM_Get_Device_Interface_List_SizeW(out len, ref g, deviceInstanceId, 0u);
                if (crSize != 0) {
                    return new InterfaceQueryOutcome { Status = "QueryFailed", ConfigRet = crSize, InterfaceCount = -1, Paths = new string[0] };
                }
                if (len <= 1u) {
                    return new InterfaceQueryOutcome { Status = "Absent", ConfigRet = 0, InterfaceCount = 0, Paths = new string[0] };
                }
                char[] chars = new char[len];
                g = InterfaceGuid;
                int crList = CM_Get_Device_Interface_ListW(ref g, deviceInstanceId, chars, len, 0u);
                if (crList == 26 && attempt < 2) continue;
                if (crList != 0) {
                    return new InterfaceQueryOutcome { Status = "QueryFailed", ConfigRet = crList, InterfaceCount = -1, Paths = new string[0] };
                }
                var list = new List<string>();
                int start = 0;
                while (start < chars.Length) {
                    int end = Array.IndexOf(chars, '\0', start);
                    if (end < 0) end = chars.Length;
                    if (end == start) break;
                    string item = new string(chars, start, end - start);
                    if (!string.IsNullOrWhiteSpace(item)) list.Add(item);
                    start = end + 1;
                }
                string status = list.Count == 0 ? "Absent" : (list.Count == 1 ? "PresentSingle" : "PresentMultiple");
                return new InterfaceQueryOutcome { Status = status, ConfigRet = 0, InterfaceCount = list.Count, Paths = list.ToArray() };
            }
            return new InterfaceQueryOutcome { Status = "QueryFailed", ConfigRet = 26, InterfaceCount = -1, Paths = new string[0] };
        }

        public object OpenDeviceHandle(string interfacePath, out int win32Error) {
            win32Error = 0;
            SafeFileHandle h = CreateFileW(interfacePath, GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, IntPtr.Zero);
            if (h.IsInvalid) {
                win32Error = Marshal.GetLastWin32Error();
                h.Dispose();
                return null;
            }
            return h;
        }

        public void CloseDeviceHandle(object handle) {
            SafeFileHandle h = handle as SafeFileHandle;
            if (h != null && !h.IsClosed) { h.Dispose(); }
        }

        public bool QueryIdentityOnHandle(object handle, byte[] outBuf, out uint bytesReturned, out int win32Error) {
            var d = QueryIdentityDetailedOnHandle(handle, outBuf);
            bytesReturned = d.BytesReturned;
            win32Error = d.Win32Error;
            return d.IoCompleted && d.Win32Error == 0;
        }

        public AcpiA1IdentityQueryRawResult QueryIdentityDetailedOnHandle(object handle, byte[] outBuf) {
            var raw = new AcpiA1IdentityQueryRawResult();
            SafeFileHandle h = handle as SafeFileHandle;
            if (h == null || h.IsInvalid || h.IsClosed) {
                raw.IoSubmitted = false;
                raw.IoCompleted = true;
                raw.Win32Error = 6;
                return raw;
            }
            ManualResetEvent ev = new ManualResetEvent(false);
            GCHandle hOut = GCHandle.Alloc(outBuf, GCHandleType.Pinned);
            IntPtr ovlMem = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(OVERLAPPED_WIN32)));
            bool ioStillInFlight = false;
            try {
                var ovl = new OVERLAPPED_WIN32 { hEvent = ev.SafeWaitHandle.DangerousGetHandle() };
                Marshal.StructureToPtr(ovl, ovlMem, false);
                uint ret = 0;
                raw.IoSubmitted = true;
                bool imm = DeviceIoControl(h, IOCTL_MARCO_A1_QUERY_IDENTITY,
                    IntPtr.Zero, 0u, hOut.AddrOfPinnedObject(), (uint)outBuf.Length, out ret, ovlMem);
                if (imm) {
                    raw.IoCompleted = true;
                    raw.BytesReturned = ret;
                    raw.Win32Error = 0;
                    return raw;
                }
                int err = Marshal.GetLastWin32Error();
                if (err != ERROR_IO_PENDING) {
                    raw.IoCompleted = true;
                    raw.Win32Error = err;
                    return raw;
                }
                ioStillInFlight = true;
                uint waitRc = WaitForSingleObject(ev.SafeWaitHandle.DangerousGetHandle(), 2000u);
                if (waitRc == WAIT_TIMEOUT) {
                    raw.CancelAttempted = true;
                    raw.CancelSucceeded = CancelIoEx(h, ovlMem);
                    uint cw = WaitForSingleObject(ev.SafeWaitHandle.DangerousGetHandle(), 2000u);
                    if (cw != WAIT_OBJECT_0) {
                        raw.IoCompleted = false;
                        raw.CancelCompleted = false;
                        raw.UnknownInFlight = true;
                        raw.Win32Error = 1460;
                        return raw;
                    }
                } else if (waitRc != WAIT_OBJECT_0) {
                    raw.IoCompleted = false;
                    raw.UnknownInFlight = true;
                    raw.Win32Error = Marshal.GetLastWin32Error();
                    if (raw.Win32Error == 0) raw.Win32Error = 1460;
                    return raw;
                }
                bool ok = GetOverlappedResult(h, ovlMem, out ret, false);
                int ovlErr = ok ? 0 : Marshal.GetLastWin32Error();
                if (!ok && ovlErr == ERROR_IO_INCOMPLETE) {
                    raw.IoCompleted = false;
                    raw.UnknownInFlight = true;
                    raw.Win32Error = 1460;
                    return raw;
                }
                ioStillInFlight = false;
                raw.IoCompleted = true;
                raw.UnknownInFlight = false;
                raw.CancelCompleted = (raw.CancelAttempted && raw.CancelSucceeded && !ok && ovlErr == ERROR_OPERATION_ABORTED);
                raw.BytesReturned = ret;
                raw.Win32Error = ok ? 0 : ovlErr;
                return raw;
            } finally {
                if (!ioStillInFlight) {
                    Marshal.FreeHGlobal(ovlMem);
                    if (hOut.IsAllocated) hOut.Free();
                    ev.Dispose();
                }
            }
        }

        public AcpiA1IoctlResult EvalWrddOverlappedOnHandle(object handle, string interfacePath, byte[] reqBytes, int outerTimeoutMs) {
            Stopwatch localSw = Stopwatch.StartNew();
            return EvalWrddOverlappedOnHandle(handle, interfacePath, reqBytes, localSw, outerTimeoutMs);
        }

        public AcpiA1IoctlResult EvalWrddOverlappedOnHandle(
            object handle, string interfacePath, byte[] reqBytes,
            Stopwatch sessionBudgetStopwatch, int outerTotalBudgetMs) {
            Stopwatch budgetSw = sessionBudgetStopwatch ?? Stopwatch.StartNew();
            long totalBudgetMs = outerTotalBudgetMs > 0 ? (long)outerTotalBudgetMs : 0L;
            long totalBudgetTicks = totalBudgetMs > 0L
                ? (long)Math.Round(((double)totalBudgetMs * (double)Stopwatch.Frequency) / 1000.0)
                : 0L;
            long elapsedBeforeCheckTicks = budgetSw.ElapsedTicks;
            long elapsedBeforeCheckMs = budgetSw.ElapsedMilliseconds;
            long remBeforeSubmitLong = totalBudgetTicks > elapsedBeforeCheckTicks
                ? (long)Math.Ceiling(((double)(totalBudgetTicks - elapsedBeforeCheckTicks) * 1000.0) / (double)Stopwatch.Frequency)
                : 0L;
            int remBeforeSubmitMs = remBeforeSubmitLong > 0L
                ? (remBeforeSubmitLong > int.MaxValue ? int.MaxValue : (int)remBeforeSubmitLong)
                : 0;
            var res = new AcpiA1IoctlResult {
                InterfaceFound = true,
                InterfacePath = interfacePath,
                TransportMethodEntered = true,
                WrddUpperIoctlSent = false,
                DispatchPermitGranted = false,
                DispatchDecisionOrder = "Pending",
                DispatchDecisionElapsedMs = elapsedBeforeCheckMs,
                OuterBudgetElapsedBeforeDispatchMs = elapsedBeforeCheckMs,
                OuterBudgetRemainingBeforeDispatchMs = remBeforeSubmitMs,
                EffectiveOuterTimeoutMs = remBeforeSubmitMs,
                FirstWaitTimeoutMs = 0,
                FirstWaitSkippedExpiredAfterSubmit = false,
                FirstWaitResult = 0u,
                FirstWaitFailed = false,
                FirstWaitWin32Error = 0,
                SubmitDurationMs = 0L,
                DeadlineMonitorArmed = false,
                DeadlineMonitorTriggered = false,
                DeadlineMonitorElapsedMs = 0L,
                DeadlineMonitorUtc100ns = 0L,
                CancelInitiatedDuringSubmit = false,
                CancelIoExAttempts = 0,
                CancelIoExWin32Error = 0,
                CancelOutcome = "NotRequested",
                OuterRequestOutcome = "NotDispatched",
                LateSynchronousCompletionAfterDeadline = false,
                OuterIoIncomplete996 = false,
                CancelTriggerElapsedMs = 0L,
                CancelWaitResult = 0u,
                PinnedResourcesHeldInFlight = false,
                EventHandleRetainedInFlight = false,
                InFlightLeaseId = 0L,
                InFlightIoLease = null,
                BlockingGetOverlappedWaitUsed = false
            };
            SafeFileHandle h = handle as SafeFileHandle;
            if (h == null || h.IsInvalid || h.IsClosed) {
                res.Win32Error = 6;
                res.OuterRequestCompleted = true;
                res.DispatchDecisionOrder = "NotDispatchedInvalidHandle";
                res.OuterRequestOutcome = "NotDispatchedInvalidHandle";
                return res;
            }
            if (remBeforeSubmitMs <= 0) {
                res.Win32Error = 1460;
                res.OuterRequestCompleted = true;
                res.OuterDeadlineReached = true;
                res.OuterBudgetExpiredBeforeDispatch = true;
                res.OuterBudgetRemainingBeforeDispatchMs = 0;
                res.EffectiveOuterTimeoutMs = 0;
                res.DispatchPermitGranted = false;
                res.DispatchDecisionOrder = "PreCheckExpiredBeforeMonitor";
                res.OuterRequestOutcome = "BudgetExpiredBeforeDispatch";
                res.CancelOutcome = "NotRequestedExpiredBeforeDispatch";
                res.ConflictReason = "OuterSessionBudgetExpiredBeforeWrddDispatch";
                return res;
            }

            byte[] outBytes = new byte[RECORD_BYTES];
            AcpiA1InFlightIoLease lease = new AcpiA1InFlightIoLease(
                h, interfacePath, reqBytes, outBytes, GetOverlappedResultHook, GetLastWin32ErrorHook,
                Marshal.SizeOf(typeof(OVERLAPPED_WIN32)));
            bool ioStillInFlight = false;
            ManualResetEventSlim monitorStop = new ManualResetEventSlim(false);
            ManualResetEventSlim monitorReady = new ManualResetEventSlim(false);
            Thread monitorThread = null;
            object cancelGate = new object();
            const int DISPATCH_PENDING = 0;
            const int DISPATCH_PERMITTED = 1;
            const int DISPATCH_EXPIRED_ABORTED = 2;
            int dispatchState = DISPATCH_PENDING;
            long dispatchDecisionElapsedMs = 0L;
            bool submitReturned = false;
            bool ioFinishedBeforeDeadline = false;
            bool abortedByMonitor = false;
            bool monitorTriggered = false;
            long monitorElapsedMs = 0L;
            long monitorUtc100ns = 0L;
            bool cancelInitiated = false;
            bool cancelInitiatedDuringSubmit = false;
            int cancelAttempts = 0;
            bool cancelCallSucceeded = false;
            int cancelLastWin32Err = 0;
            long firstCancelTriggerElapsedMs = 0L;
            long firstCancelObservedUtc100ns = 0L;

            try {
                IntPtr evHandle = lease.EventHandlePtr;
                var ovl = new OVERLAPPED_WIN32 { hEvent = evHandle };
                Marshal.StructureToPtr(ovl, lease.OverlappedPtr, false);

                /* R33 P1-2 & R34 P1: Arm independent monotonic deadline monitor thread BEFORE calling DeviceIoControl,
                   arbitrating FIRST DISPATCH PERMIT vs DEADLINE ABORT atomically under cancelGate!
                   - If deadline fires while dispatchState == DISPATCH_PENDING -> atomically set DISPATCH_EXPIRED_ABORTED
                     (no phantom CancelIoEx, submit thread sees permit denied and returns WRDD=0 / OuterBudgetExpiredBeforeDispatch=true).
                   - If submit thread wins DISPATCH_PERMITTED while elapsed < totalBudgetMs -> monitor fires CancelIoEx
                     at deadline even if DeviceIoControl blocks! */
                monitorThread = new Thread(delegate() {
                    monitorReady.Set();
                    while (true) {
                        long curTicks = budgetSw.ElapsedTicks;
                        long curElapsed = budgetSw.ElapsedMilliseconds;
                        if (curTicks >= totalBudgetTicks) {
                            bool shouldCallCancel = false;
                            lock (cancelGate) {
                                if (ioFinishedBeforeDeadline || dispatchState == DISPATCH_EXPIRED_ABORTED) {
                                    return;
                                }
                                monitorTriggered = true;
                                monitorElapsedMs = curElapsed;
                                monitorUtc100ns = DateTime.UtcNow.ToFileTimeUtc();
                                if (dispatchState == DISPATCH_PENDING) {
                                    abortedByMonitor = true;
                                    dispatchState = DISPATCH_EXPIRED_ABORTED;
                                    dispatchDecisionElapsedMs = curElapsed;
                                    return;
                                }
                                if (dispatchState == DISPATCH_PERMITTED && !cancelInitiated) {
                                    cancelInitiated = true;
                                    cancelInitiatedDuringSubmit = !submitReturned;
                                    firstCancelTriggerElapsedMs = curElapsed;
                                    firstCancelObservedUtc100ns = monitorUtc100ns;
                                    shouldCallCancel = true;
                                }
                            }
                            if (shouldCallCancel) {
                                int mCancelErr = 0;
                                bool mCancelOk = false;
                                bool psAffinityFallback = false;
                                try {
                                    mCancelOk = InvokeCancelIoEx(h, lease.OverlappedPtr, out mCancelErr);
                                } catch (Exception ex) {
                                    if (CancelIoExHook != null && ex.GetType().Name == "PSInvalidOperationException") {
                                        psAffinityFallback = true;
                                    } else {
                                        mCancelOk = false;
                                        mCancelErr = 1460;
                                    }
                                }
                                lock (cancelGate) {
                                    if (psAffinityFallback) {
                                        cancelInitiated = false;
                                        cancelInitiatedDuringSubmit = false;
                                        firstCancelTriggerElapsedMs = 0L;
                                        firstCancelObservedUtc100ns = 0L;
                                    } else {
                                        cancelAttempts++;
                                        cancelCallSucceeded = cancelCallSucceeded || mCancelOk;
                                        cancelLastWin32Err = mCancelErr;
                                    }
                                }
                            }
                            return;
                        }
                        long remMsWait = (long)Math.Ceiling(((double)(totalBudgetTicks - curTicks) * 1000.0) / (double)Stopwatch.Frequency);
                        int sliceMs = remMsWait > 25L ? 25 : (remMsWait > 1L ? (int)remMsWait : 1);
                        if (monitorStop.Wait(sliceMs)) {
                            return;
                        }
                    }
                });
                monitorThread.IsBackground = true;
                monitorThread.Name = "AcpiA1WrddDeadlineMonitor";
                monitorThread.Start();
                monitorReady.Wait();
                res.DeadlineMonitorArmed = true;

                IntPtr inPtr = lease.InBufferPtr;
                uint inLen = (uint)reqBytes.Length;
                IntPtr outPtr = lease.OutBufferPtr;
                uint outLen = (uint)outBytes.Length;
                IntPtr ovlPtr = lease.OverlappedPtr;

                if (BeforeDispatchPermitCheckHook != null) {
                    BeforeDispatchPermitCheckHook();
                }

                /* R34 P1: Atomic dispatch-permit vs deadline arbitration under cancelGate!
                   First WRDD submission is STRICTLY forbidden if deadline monitor already won OR budgetSw >= totalBudgetTicks.
                   All pre-submit telemetry and pointers are committed inside cancelGate so InvokeDeviceIoControl runs immediately after lock exit. */
                bool permitGranted = false;
                long permitCheckElapsedMs = 0L;
                long submitStartMs = 0L;
                lock (cancelGate) {
                    long permitCheckTicks = budgetSw.ElapsedTicks;
                    permitCheckElapsedMs = budgetSw.ElapsedMilliseconds;
                    if (dispatchState == DISPATCH_PENDING) {
                        if (permitCheckTicks >= totalBudgetTicks) {
                            dispatchState = DISPATCH_EXPIRED_ABORTED;
                            dispatchDecisionElapsedMs = permitCheckElapsedMs;
                        } else {
                            dispatchState = DISPATCH_PERMITTED;
                            dispatchDecisionElapsedMs = permitCheckElapsedMs;
                            submitStartMs = permitCheckElapsedMs;
                            res.DispatchPermitGranted = true;
                            res.DispatchDecisionOrder = "SubmitPermittedBeforeDeadline";
                            res.DispatchDecisionElapsedMs = dispatchDecisionElapsedMs;
                            res.HostSendStartUtc100ns = DateTime.UtcNow.ToFileTimeUtc();
                            res.WrddUpperIoctlSent = true;
                            permitGranted = true;
                        }
                    }
                }
                if (!permitGranted) {
                    monitorStop.Set();
                    monitorThread.Join();
                    monitorThread = null;
                    res.WrddUpperIoctlSent = false;
                    res.DispatchPermitGranted = false;
                    res.DispatchDecisionOrder = abortedByMonitor ? "DeadlineMonitorAbortedBeforeDispatch" : "SubmitThreadSawExpiredBeforeDispatch";
                    res.DispatchDecisionElapsedMs = dispatchDecisionElapsedMs > 0L ? dispatchDecisionElapsedMs : permitCheckElapsedMs;
                    res.DeadlineMonitorTriggered = monitorTriggered;
                    res.DeadlineMonitorElapsedMs = monitorElapsedMs;
                    res.DeadlineMonitorUtc100ns = monitorUtc100ns;
                    res.OuterBudgetElapsedBeforeDispatchMs = permitCheckElapsedMs;
                    res.OuterBudgetRemainingBeforeDispatchMs = 0;
                    res.EffectiveOuterTimeoutMs = 0;
                    res.OuterBudgetExpiredBeforeDispatch = true;
                    res.OuterDeadlineReached = true;
                    res.OuterRequestCompleted = true;
                    res.OuterRequestOutcome = "BudgetExpiredBeforeDispatch";
                    res.CancelOutcome = "NotRequestedExpiredBeforeDispatch";
                    res.Win32Error = 1460;
                    res.HostReturnUtc100ns = DateTime.UtcNow.ToFileTimeUtc();
                    res.ConflictReason = "OuterSessionBudgetExpiredBeforeWrddDispatch";
                    return res;
                }

                uint returned = 0;
                int ioErr = 0;
                bool immediate = InvokeDeviceIoControl(h, IOCTL_MARCO_A1_EVAL_WRDD,
                    inPtr, inLen,
                    outPtr, outLen,
                    out returned, ovlPtr, out ioErr);
                long submitEndMs = budgetSw.ElapsedMilliseconds;
                res.SubmitDurationMs = submitEndMs >= submitStartMs ? (submitEndMs - submitStartMs) : 0L;

                lock (cancelGate) {
                    submitReturned = true;
                    if (immediate || ioErr != ERROR_IO_PENDING) {
                        ioFinishedBeforeDeadline = true;
                    }
                }
                monitorStop.Set();
                monitorThread.Join();
                monitorThread = null;

                res.DeadlineMonitorTriggered = monitorTriggered;
                res.DeadlineMonitorElapsedMs = monitorElapsedMs;
                res.DeadlineMonitorUtc100ns = monitorUtc100ns;
                res.CancelInitiatedDuringSubmit = cancelInitiatedDuringSubmit;
                res.CancelIoExAttempts = cancelAttempts;
                res.CancelIoExAttempted = (cancelAttempts > 0);
                res.CancelIoExSucceeded = cancelCallSucceeded;
                res.CancelIoExWin32Error = cancelLastWin32Err;
                if (firstCancelTriggerElapsedMs > 0L) {
                    res.CancelTriggerElapsedMs = firstCancelTriggerElapsedMs;
                    res.HostCancelObservedUtc100ns = firstCancelObservedUtc100ns;
                }

                if (immediate) {
                    bool deadlineHit = monitorTriggered || (submitEndMs >= totalBudgetMs);
                    res.OuterDeadlineReached = deadlineHit;
                    res.LateSynchronousCompletionAfterDeadline = deadlineHit;
                    res.Completed = true;
                    res.OuterRequestCompleted = true;
                    res.OuterCancelCompleted = false;
                    res.BytesReturned = returned;
                    res.Win32Error = 0;
                    res.HostReturnUtc100ns = DateTime.UtcNow.ToFileTimeUtc();
                    res.OuterRequestOutcome = returned > 0u ? "CompletedWithPayload" : "CompletedZeroBytes";
                    res.CancelOutcome = (cancelAttempts > 0)
                        ? (cancelCallSucceeded ? "CancelRacedWithLateSynchronousCompletion" : "CancelFailedOrNotFoundLateSynchronousCompletion")
                        : (deadlineHit ? "DeadlineObservedBeforeCancelIssuedRequestCompleted" : "NotRequested");
                    res.RawRecordBytes = new byte[returned];
                    Buffer.BlockCopy(outBytes, 0, res.RawRecordBytes, 0, (int)returned);
                    return res;
                }
                if (ioErr != ERROR_IO_PENDING) {
                    bool deadlineHit = monitorTriggered || (submitEndMs >= totalBudgetMs);
                    res.OuterDeadlineReached = deadlineHit;
                    res.Completed = false;
                    res.OuterRequestCompleted = true;
                    /* R34 P2-1: NEVER claim OuterCancelCompleted=true / CancelConfirmedAborted995 unless CancelIoEx actually succeeded! */
                    res.OuterCancelCompleted = (cancelAttempts > 0 && cancelCallSucceeded && ioErr == ERROR_OPERATION_ABORTED);
                    res.Win32Error = ioErr;
                    res.HostReturnUtc100ns = DateTime.UtcNow.ToFileTimeUtc();
                    res.OuterRequestOutcome = (ioErr == ERROR_OPERATION_ABORTED) ? "Aborted995" : ("FailedWin32_" + ioErr);
                    res.CancelOutcome = (cancelAttempts > 0)
                        ? (ioErr == ERROR_OPERATION_ABORTED
                            ? (cancelCallSucceeded ? "CancelConfirmedAborted995" : ("CancelFailedWin32_" + cancelLastWin32Err + "_RequestAborted995"))
                            : (cancelCallSucceeded ? ("CancelSucceededRequestFailedWin32_" + ioErr) : ("CancelFailedWin32_" + cancelLastWin32Err + "_RequestFailedWin32_" + ioErr)))
                        : "NotRequested";
                    if (ioErr == 1617 || ioErr == 1167) {
                        res.TargetEpochConflict = true;
                        res.ConflictReason = "DriverRejectedStaleEpochOrRemovedDevice";
                    }
                    return res;
                }

                ioStillInFlight = true;
                res.PinnedResourcesHeldInFlight = true;
                res.EventHandleRetainedInFlight = true;

                /* R32 P1-1 & R33 P1-2: Re-read the SAME monotonic deadline AFTER DeviceIoControl returns ERROR_IO_PENDING.
                   If budget already expired (or monitor already triggered during submit), skip first wait immediately. */
                long elapsedAfterSubmitMs = budgetSw.ElapsedMilliseconds;
                long remAfterSubmitLong = totalBudgetMs - elapsedAfterSubmitMs;
                int waitTimeoutMs = (monitorTriggered || remAfterSubmitLong <= 0L)
                    ? 0
                    : (remAfterSubmitLong > int.MaxValue ? int.MaxValue : (int)remAfterSubmitLong);
                res.FirstWaitTimeoutMs = waitTimeoutMs;

                bool needCancel = false;
                if (waitTimeoutMs <= 0) {
                    res.FirstWaitSkippedExpiredAfterSubmit = true;
                    res.FirstWaitResult = WAIT_TIMEOUT;
                    res.OuterDeadlineReached = true;
                    needCancel = true;
                } else {
                    int waitErr = 0;
                    uint waitRc = InvokeWaitForSingleObject(evHandle, (uint)waitTimeoutMs, out waitErr);
                    res.FirstWaitResult = waitRc;
                    if (waitRc == WAIT_TIMEOUT) {
                        res.OuterDeadlineReached = true;
                        needCancel = true;
                    } else if (waitRc != WAIT_OBJECT_0) {
                        /* R32 P1-1: Handle WAIT_FAILED / unexpected wait return explicitly!
                           NEVER fall through to blocking GetOverlappedResult(..., true). */
                        res.FirstWaitFailed = true;
                        res.FirstWaitWin32Error = waitErr != 0 ? waitErr : 1460;
                        needCancel = true;
                    }
                }

                if (needCancel) {
                    if (cancelAttempts == 0 || (cancelInitiatedDuringSubmit && !cancelCallSucceeded)) {
                        int cancelErr = 0;
                        long trigMs = budgetSw.ElapsedMilliseconds;
                        long trigUtc = DateTime.UtcNow.ToFileTimeUtc();
                        bool cOk = InvokeCancelIoEx(h, lease.OverlappedPtr, out cancelErr);
                        cancelAttempts++;
                        cancelCallSucceeded = cancelCallSucceeded || cOk;
                        cancelLastWin32Err = cancelErr;
                        if (firstCancelTriggerElapsedMs == 0L) {
                            firstCancelTriggerElapsedMs = trigMs;
                            firstCancelObservedUtc100ns = trigUtc;
                        }
                    }
                    res.CancelIoExAttempted = true;
                    res.CancelIoExAttempts = cancelAttempts;
                    res.CancelIoExSucceeded = cancelCallSucceeded;
                    res.CancelIoExWin32Error = cancelLastWin32Err;
                    res.CancelTriggerElapsedMs = firstCancelTriggerElapsedMs;
                    res.HostCancelObservedUtc100ns = firstCancelObservedUtc100ns;

                    int cancelWaitErr = 0;
                    uint cancelWait = InvokeWaitForSingleObject(evHandle, 5000u, out cancelWaitErr);
                    res.CancelWaitResult = cancelWait;
                    if (cancelWait != WAIT_OBJECT_0) {
                        res.Completed = false;
                        res.OuterRequestCompleted = false;
                        res.OuterCancelCompleted = false;
                        res.PinnedResourcesHeldInFlight = true;
                        res.EventHandleRetainedInFlight = true;
                        res.InFlightLeaseId = lease.LeaseId;
                        res.InFlightIoLease = lease;
                        lease.ArmLateReclaimWatcher();
                        res.CancelOutcome = cancelCallSucceeded
                            ? "CancelSucceededWaitTimedOutStillInFlight"
                            : ("CancelFailedWin32_" + cancelLastWin32Err + "_StillInFlight");
                        res.OuterRequestOutcome = "StillInFlightUnconfirmed";
                        res.Win32Error = (res.FirstWaitFailed && res.FirstWaitWin32Error != 0) ? res.FirstWaitWin32Error : 1460;
                        res.HostReturnUtc100ns = DateTime.UtcNow.ToFileTimeUtc();
                        return res;
                    }
                }

                /* R32 P1-1 & R33 P2-2: Completion/cancel event signaled (WAIT_OBJECT_0); ALWAYS query GetOverlappedResult
                   with wait=false so this path can NEVER block unboundedly, and separate CancelOutcome vs OuterRequestOutcome! */
                uint asyncRet = 0;
                int ovlErr = 0;
                res.BlockingGetOverlappedWaitUsed = false;
                bool ok = InvokeGetOverlappedResult(h, lease.OverlappedPtr, out asyncRet, false, out ovlErr);
                if (!ok && ovlErr == ERROR_IO_INCOMPLETE) {
                    res.Completed = false;
                    res.OuterRequestCompleted = false;
                    res.OuterCancelCompleted = false;
                    res.OuterIoIncomplete996 = true;
                    res.PinnedResourcesHeldInFlight = true;
                    res.EventHandleRetainedInFlight = true;
                    res.InFlightLeaseId = lease.LeaseId;
                    res.InFlightIoLease = lease;
                    lease.RecordForegroundIoIncomplete996();
                    lease.ArmLateReclaimWatcher();
                    res.CancelOutcome = (cancelAttempts > 0)
                        ? (cancelCallSucceeded ? "CancelSucceededButIoIncomplete996" : ("CancelFailedWin32_" + cancelLastWin32Err + "_IoIncomplete996"))
                        : "NotRequested";
                    res.OuterRequestOutcome = "IoIncomplete996StillInFlight";
                    res.Win32Error = ERROR_IO_INCOMPLETE;
                    res.HostReturnUtc100ns = DateTime.UtcNow.ToFileTimeUtc();
                    return res;
                }

                ioStillInFlight = false;
                res.PinnedResourcesHeldInFlight = false;
                res.EventHandleRetainedInFlight = false;
                res.OuterRequestCompleted = true;
                res.HostReturnUtc100ns = DateTime.UtcNow.ToFileTimeUtc();
                if (ok) {
                    res.Completed = true;
                    res.OuterCancelCompleted = false;
                    res.BytesReturned = asyncRet;
                    res.Win32Error = 0;
                    res.OuterRequestOutcome = asyncRet > 0u ? "CompletedWithPayload" : "CompletedZeroBytes";
                    res.CancelOutcome = (cancelAttempts > 0)
                        ? (cancelCallSucceeded ? "CancelRacedWithNormalCompletion" : "CancelFailedOrNotFoundRequestCompleted")
                        : "NotRequested";
                    res.RawRecordBytes = new byte[asyncRet];
                    Buffer.BlockCopy(outBytes, 0, res.RawRecordBytes, 0, (int)asyncRet);
                } else {
                    res.Completed = false;
                    res.Win32Error = ovlErr;
                    res.BytesReturned = asyncRet;
                    /* R34 P2-1: Only set OuterCancelCompleted=true / CancelConfirmedAborted995 when CancelIoEx actually succeeded!
                       If CancelIoEx returned false (e.g. 1168 ERROR_NOT_FOUND) and request ended with 995 from another cause,
                       record CancelFailedWin32_<err>_RequestAborted995 and keep OuterCancelCompleted=false! */
                    res.OuterCancelCompleted = (cancelAttempts > 0 && cancelCallSucceeded && ovlErr == ERROR_OPERATION_ABORTED);
                    res.OuterRequestOutcome = (ovlErr == ERROR_OPERATION_ABORTED) ? "Aborted995" : ("FailedWin32_" + ovlErr);
                    res.CancelOutcome = (cancelAttempts > 0)
                        ? (ovlErr == ERROR_OPERATION_ABORTED
                            ? (cancelCallSucceeded ? "CancelConfirmedAborted995" : ("CancelFailedWin32_" + cancelLastWin32Err + "_RequestAborted995"))
                            : (cancelCallSucceeded ? ("CancelSucceededRequestFailedWin32_" + ovlErr) : ("CancelFailedWin32_" + cancelLastWin32Err + "_RequestFailedWin32_" + ovlErr)))
                        : "NotRequested";
                    if (res.Win32Error == 1617 || res.Win32Error == 1167) {
                        res.TargetEpochConflict = true;
                        res.ConflictReason = "DriverRejectedStaleEpochOrRemovedDevice";
                    }
                }
                return res;
            } finally {
                if (monitorThread != null) {
                    lock (cancelGate) { ioFinishedBeforeDeadline = true; }
                    monitorStop.Set();
                    try { monitorThread.Join(); } catch { }
                }
                monitorStop.Dispose();
                monitorReady.Dispose();
                if (!ioStillInFlight) {
                    lease.ReleaseNow();
                }
            }
        }
    }

    public static class AcpiA1Client {
        private static readonly Win32AcpiA1NativeTransport DefaultTransport = new Win32AcpiA1NativeTransport();
        private const uint MAGIC = 0x3141444Du;
        private const uint CONTRACT_VERSION = 2u;
        private const uint METHOD_WRDD = 1u;
        private const int IDENTITY_RESPONSE_BYTES = 160;
        private const int WRDD_REQUEST_BYTES = 136;

        public static InterfaceQueryOutcome QueryInterfaceForInstance(string deviceInstanceId, IAcpiA1NativeTransport transport = null) {
            return (transport ?? DefaultTransport).QueryInterfaceForInstance(deviceInstanceId);
        }

        public static string FindInterfacePathForInstance(string deviceInstanceId, IAcpiA1NativeTransport transport = null) {
            var q = QueryInterfaceForInstance(deviceInstanceId, transport);
            return (q != null && q.Status == "PresentSingle" && q.Paths != null && q.Paths.Length == 1) ? q.Paths[0] : null;
        }

        private static AcpiA1IdentityQueryRawResult ExecuteDetailedQuery(IAcpiA1NativeTransport tx, object handle, byte[] idBuf) {
            var detailed = tx as IAcpiA1DetailedIdentityTransport;
            if (detailed != null) {
                return detailed.QueryIdentityDetailedOnHandle(handle, idBuf);
            }
            uint ret = 0;
            int idErr = 0;
            bool ok = tx.QueryIdentityOnHandle(handle, idBuf, out ret, out idErr);
            var raw = new AcpiA1IdentityQueryRawResult {
                IoSubmitted = true, BytesReturned = ret, Win32Error = ok ? 0 : (idErr != 0 ? idErr : 1617)
            };
            if (!ok && raw.Win32Error == 1460) {
                raw.IoCompleted = false;
                raw.CancelAttempted = true;
                raw.CancelCompleted = false;
                raw.UnknownInFlight = true;
            } else {
                raw.IoCompleted = true;
                raw.UnknownInFlight = false;
            }
            return raw;
        }

        public static AcpiA1IdentityInfo ParseIdentityResponseBytes(byte[] buf, uint bytesReturned, string interfacePath) {
            var info = new AcpiA1IdentityInfo {
                InterfacePath = interfacePath,
                BytesReturned = bytesReturned,
                QuerySubmitted = true,
                QueryCompleted = true
            };
            if (buf == null || bytesReturned < IDENTITY_RESPONSE_BYTES || buf.Length < IDENTITY_RESPONSE_BYTES) {
                info.Win32Error = 13;
                info.FormatInvalid = true;
                info.FailureReason = "IdentityResponseShortOrMalformed";
                return info;
            }
            uint magic = BitConverter.ToUInt32(buf, 0);
            uint ver = BitConverter.ToUInt32(buf, 4);
            uint respBytes = BitConverter.ToUInt32(buf, 8);
            if (magic != MAGIC || ver != CONTRACT_VERSION || respBytes != IDENTITY_RESPONSE_BYTES) {
                info.Win32Error = 13;
                info.FormatInvalid = true;
                info.FailureReason = "IdentityResponseShortOrMalformed";
                return info;
            }
            /* R31 P1-3A: Valid 160B header -> decode ALL Policy, PDO, epoch, and zero-TX safety flags FIRST!
               NEVER mask explicit target/policy/safety contradictions behind FormatInvalid! */
            info.HeaderAndSizeValid = true;
            info.PolicyMode = BitConverter.ToUInt32(buf, 12);
            info.PnpEpoch = BitConverter.ToUInt32(buf, 16);
            info.TargetHardwareIdVerified = (buf[20] != 0);
            info.PdoNameVerified = (buf[21] != 0);
            info.ProbeExecuted = (buf[22] != 0);
            info.Removed = (buf[23] != 0);
            info.DeviceInstanceToken = BitConverter.ToUInt64(buf, 24);
            info.ArrivalEpochToken = BitConverter.ToUInt64(buf, 32);
            info.PrepareHardwareUtc100ns = BitConverter.ToInt64(buf, 40);
            info.TxAuthorizedFlag = (buf[48] != 0);
            info.FirmwareLoadedFlag = (buf[49] != 0);
            info.DmaExposedFlag = (buf[50] != 0);
            info.ZeroTxInvariantViolated = (info.TxAuthorizedFlag || info.FirmwareLoadedFlag || info.DmaExposedFlag);
            string pdoRaw = Encoding.ASCII.GetString(buf, 64, 96);
            int nul = pdoRaw.IndexOf('\0');
            info.PdoNameAscii = nul >= 0 ? pdoRaw.Substring(0, nul) : pdoRaw;
            if (info.ZeroTxInvariantViolated) {
                info.Win32Error = 1617;
                info.FailureReason = "IdentityResponseZeroTxInvariantViolation";
                return info;
            }
            if (!info.TargetHardwareIdVerified || !info.PdoNameVerified || info.Removed ||
                info.PnpEpoch == 0u || info.DeviceInstanceToken == 0ul || info.ArrivalEpochToken == 0ul ||
                string.IsNullOrEmpty(info.PdoNameAscii) ||
                !info.PdoNameAscii.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase) ||
                info.PdoNameAscii.Length <= 8) {
                info.Win32Error = 1617;
                info.FailureReason = "IdentityDeviceNotReadyOrInvalidState";
                return info;
            }
            info.Succeeded = true;
            info.Win32Error = 0;
            return info;
        }

        private static AcpiA1IdentityInfo BuildIdentityInfoFromRaw(byte[] idBuf, AcpiA1IdentityQueryRawResult raw, string path) {
            if (raw == null) {
                return new AcpiA1IdentityInfo {
                    Succeeded = false, QuerySubmitted = false, QueryCompleted = true,
                    Win32Error = 1617, InterfacePath = path, FailureReason = "IdentityQueryNullResult"
                };
            }
            if (raw.UnknownInFlight || !raw.IoCompleted) {
                return new AcpiA1IdentityInfo {
                    Succeeded = false,
                    QuerySubmitted = raw.IoSubmitted,
                    QueryCompleted = false,
                    CancelAttempted = raw.CancelAttempted,
                    CancelSucceeded = raw.CancelSucceeded,
                    CancelCompleted = raw.CancelCompleted,
                    UnknownInFlight = true,
                    Win32Error = raw.Win32Error != 0 ? raw.Win32Error : 1460,
                    BytesReturned = raw.BytesReturned,
                    InterfacePath = path,
                    FailureReason = "IdentityQueryCancelUnconfirmedInFlight"
                };
            }
            if (raw.Win32Error != 0) {
                return new AcpiA1IdentityInfo {
                    Succeeded = false,
                    QuerySubmitted = raw.IoSubmitted,
                    QueryCompleted = true,
                    CancelAttempted = raw.CancelAttempted,
                    CancelSucceeded = raw.CancelSucceeded,
                    CancelCompleted = raw.CancelCompleted,
                    UnknownInFlight = false,
                    Win32Error = raw.Win32Error,
                    BytesReturned = raw.BytesReturned,
                    InterfacePath = path,
                    Removed = (raw.Win32Error == 1617 || raw.Win32Error == 1167),
                    FailureReason = raw.CancelAttempted ? "IdentityQueryCancelledCompleted" : "IdentityQueryIoError"
                };
            }
            var parsed = ParseIdentityResponseBytes(idBuf, raw.BytesReturned, path);
            parsed.QuerySubmitted = raw.IoSubmitted;
            parsed.QueryCompleted = true;
            parsed.CancelAttempted = raw.CancelAttempted;
            parsed.CancelSucceeded = raw.CancelSucceeded;
            parsed.CancelCompleted = raw.CancelCompleted;
            parsed.UnknownInFlight = false;
            return parsed;
        }

        public static byte[] BuildEvalWrddRequestBytes(uint seqNo, uint expectedPnpEpoch,
            ulong expectedDeviceToken, ulong expectedArrivalToken, string expectedPdoNameAscii) {
            if (expectedPnpEpoch == 0u || expectedDeviceToken == 0ul || expectedArrivalToken == 0ul ||
                string.IsNullOrWhiteSpace(expectedPdoNameAscii) ||
                !expectedPdoNameAscii.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase) ||
                expectedPdoNameAscii.Length <= 8 || expectedPdoNameAscii.Length >= 96) {
                throw new ArgumentException("Invalid v2 WRDD target epoch or PDO name.");
            }
            byte[] req = new byte[WRDD_REQUEST_BYTES];
            Buffer.BlockCopy(BitConverter.GetBytes(MAGIC), 0, req, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(CONTRACT_VERSION), 0, req, 4, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(METHOD_WRDD), 0, req, 8, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(seqNo == 0u ? 1u : seqNo), 0, req, 12, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(expectedPnpEpoch), 0, req, 16, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(0u), 0, req, 20, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(expectedDeviceToken), 0, req, 24, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(expectedArrivalToken), 0, req, 32, 8);
            byte[] pdoBytes = Encoding.ASCII.GetBytes(expectedPdoNameAscii);
            Buffer.BlockCopy(pdoBytes, 0, req, 40, pdoBytes.Length);
            return req;
        }

        public static AcpiA1OpenHandleOutcome OpenBoundHandleForPath(string deviceInstanceId, string path, IAcpiA1NativeTransport transport = null) {
            var tx = transport ?? DefaultTransport;
            var outcome = new AcpiA1OpenHandleOutcome();
            if (string.IsNullOrEmpty(path)) {
                outcome.InterfaceFound = false;
                outcome.Win32Error = 1168;
                return outcome;
            }
            outcome.InterfaceFound = true;
            outcome.InterfacePath = path;
            int openErr = 0;
            object handle = tx.OpenDeviceHandle(path, out openErr);
            if (handle == null) {
                outcome.HandleOpened = false;
                outcome.Opened = false;
                outcome.Win32Error = openErr != 0 ? openErr : 2;
                outcome.FailureReason = "OpenDeviceHandleFailed";
                return outcome;
            }
            outcome.HandleOpened = true;
            byte[] idBuf = new byte[IDENTITY_RESPONSE_BYTES];
            AcpiA1IdentityQueryRawResult raw = ExecuteDetailedQuery(tx, handle, idBuf);
            AcpiA1IdentityInfo info = BuildIdentityInfoFromRaw(idBuf, raw, path);
            outcome.QuerySubmitted = info.QuerySubmitted;
            outcome.QueryCompleted = info.QueryCompleted;
            outcome.QueryCancelAttempted = info.CancelAttempted;
            outcome.QueryCancelSucceeded = info.CancelSucceeded;
            outcome.QueryCancelCompleted = info.CancelCompleted;
            outcome.QueryUnknownInFlight = info.UnknownInFlight;
            outcome.QueryFormatInvalid = info.FormatInvalid;
            outcome.QueryBytesReturned = info.BytesReturned;
            outcome.FailureReason = info.FailureReason;
            outcome.Identity = info;
            if (!info.Succeeded) {
                try { tx.CloseDeviceHandle(handle); } catch { }
                outcome.Opened = false;
                outcome.Win32Error = info.Win32Error != 0 ? info.Win32Error : 1617;
                return outcome;
            }
            outcome.Opened = true;
            outcome.Win32Error = 0;
            outcome.BoundHandle = new AcpiA1BoundHandle(tx, handle, deviceInstanceId, path, info);
            return outcome;
        }

        public static AcpiA1OpenHandleOutcome OpenAndQueryBoundHandle(string deviceInstanceId, IAcpiA1NativeTransport transport = null) {
            var tx = transport ?? DefaultTransport;
            string path = FindInterfacePathForInstance(deviceInstanceId, tx);
            if (string.IsNullOrEmpty(path)) {
                return new AcpiA1OpenHandleOutcome { InterfaceFound = false, Win32Error = 1168 };
            }
            return OpenBoundHandleForPath(deviceInstanceId, path, tx);
        }

        public static AcpiA1IdentityInfo RequeryIdentityOnHandle(AcpiA1BoundHandle boundHandle) {
            if (boundHandle == null || boundHandle.IsClosed || boundHandle.TransportHandle == null) {
                return new AcpiA1IdentityInfo {
                    Succeeded = false, QuerySubmitted = false, QueryCompleted = true,
                    Win32Error = 6, Removed = true, FailureReason = "BoundHandleClosedOrNull"
                };
            }
            byte[] idBuf = new byte[IDENTITY_RESPONSE_BYTES];
            AcpiA1IdentityQueryRawResult raw = ExecuteDetailedQuery(boundHandle.Transport, boundHandle.TransportHandle, idBuf);
            return BuildIdentityInfoFromRaw(idBuf, raw, boundHandle.InterfacePath);
        }

        public static AcpiA1IoctlResult InvokeEvalWrddOnBoundHandle(AcpiA1BoundHandle boundHandle, uint seqNo,
            int outerTimeoutMs, string expectedPdoName, uint expectedPnpEpoch,
            ulong expectedDeviceToken, ulong expectedArrivalToken) {
            uint expPol = (boundHandle != null && boundHandle.InitialIdentity != null) ? boundHandle.InitialIdentity.PolicyMode : 1u;
            return InvokeEvalWrddOnBoundHandle(boundHandle, seqNo, outerTimeoutMs, expectedPdoName,
                expectedPnpEpoch, expectedDeviceToken, expectedArrivalToken, expPol, null, null);
        }

        public static AcpiA1IoctlResult InvokeEvalWrddOnBoundHandle(AcpiA1BoundHandle boundHandle, uint seqNo,
            int outerTimeoutMs, string expectedPdoName, uint expectedPnpEpoch,
            ulong expectedDeviceToken, ulong expectedArrivalToken,
            Action<AcpiA1IoctlResult> onPreDispatchVerdict,
            Action<AcpiA1IdentityInfo> beforeWrddTransport) {
            uint expPol = (boundHandle != null && boundHandle.InitialIdentity != null) ? boundHandle.InitialIdentity.PolicyMode : 1u;
            return InvokeEvalWrddOnBoundHandle(boundHandle, seqNo, outerTimeoutMs, expectedPdoName,
                expectedPnpEpoch, expectedDeviceToken, expectedArrivalToken, expPol, onPreDispatchVerdict, beforeWrddTransport);
        }

        public static AcpiA1IoctlResult InvokeEvalWrddOnBoundHandle(AcpiA1BoundHandle boundHandle, uint seqNo,
            int outerTimeoutMs, string expectedPdoName, uint expectedPnpEpoch,
            ulong expectedDeviceToken, ulong expectedArrivalToken, uint expectedPolicyMode,
            Action<AcpiA1IoctlResult> onPreDispatchVerdict,
            Action<AcpiA1IdentityInfo> beforeWrddTransport) {
            return InvokeEvalWrddOnBoundHandle(boundHandle, seqNo, outerTimeoutMs, expectedPdoName,
                expectedPnpEpoch, expectedDeviceToken, expectedArrivalToken, expectedPolicyMode,
                onPreDispatchVerdict, beforeWrddTransport, null, outerTimeoutMs);
        }

        public static AcpiA1IoctlResult InvokeEvalWrddOnBoundHandle(AcpiA1BoundHandle boundHandle, uint seqNo,
            int outerTimeoutMs, string expectedPdoName, uint expectedPnpEpoch,
            ulong expectedDeviceToken, ulong expectedArrivalToken, uint expectedPolicyMode,
            Action<AcpiA1IoctlResult> onPreDispatchVerdict,
            Action<AcpiA1IdentityInfo> beforeWrddTransport,
            Stopwatch sessionBudgetStopwatch, int outerTotalBudgetMs) {
            var fail = new AcpiA1IoctlResult {
                InterfaceFound = (boundHandle != null),
                InterfacePath = boundHandle != null ? boundHandle.InterfacePath : null,
                TransportMethodEntered = false,
                WrddUpperIoctlSent = false,
                Completed = false,
                OuterRequestCompleted = true,
                ExpectedPolicyMode = expectedPolicyMode
            };
            if (boundHandle == null || boundHandle.IsClosed || boundHandle.TransportHandle == null || boundHandle.InitialIdentity == null) {
                fail.IdentityReverifyFailed = true;
                fail.TargetEpochConflict = true;
                fail.ConflictReason = "BoundHandleClosedOrNull";
                fail.Win32Error = 6;
                if (onPreDispatchVerdict != null) onPreDispatchVerdict(fail);
                return fail;
            }
            var initId = boundHandle.InitialIdentity;
            if (initId.PolicyMode != expectedPolicyMode) {
                fail.IdentityReverifyFailed = true;
                fail.TargetEpochConflict = true;
                fail.PolicyModeMismatch = true;
                fail.ObservedPolicyMode = initId.PolicyMode;
                fail.ConflictReason = "ExpectedPolicyModeDiffersFromBoundHandle";
                fail.Win32Error = 1617;
                if (onPreDispatchVerdict != null) onPreDispatchVerdict(fail);
                return fail;
            }
            if (initId.PnpEpoch != expectedPnpEpoch ||
                initId.DeviceInstanceToken != expectedDeviceToken ||
                initId.ArrivalEpochToken != expectedArrivalToken ||
                !string.Equals(initId.PdoNameAscii, expectedPdoName, StringComparison.OrdinalIgnoreCase)) {
                fail.IdentityReverifyFailed = true;
                fail.TargetEpochConflict = true;
                fail.ObservedPolicyMode = initId.PolicyMode;
                fail.ConflictReason = "ExpectedEpochDiffersFromBoundHandle";
                fail.Win32Error = 1617;
                if (onPreDispatchVerdict != null) onPreDispatchVerdict(fail);
                return fail;
            }
            /* Re-verify read-only identity (including PolicyMode, HWID, PDO, zero-TX flags, and epoch tokens) directly on the SAME open handle! */
            var curId = RequeryIdentityOnHandle(boundHandle);
            fail.PreDispatchIdentityResult = curId;
            if (curId != null) {
                fail.ObservedPolicyMode = curId.PolicyMode;
                fail.ZeroTxInvariantViolated = curId.ZeroTxInvariantViolated;
            }
            if (curId != null && (curId.UnknownInFlight || !curId.QueryCompleted)) {
                fail.IdentityReverifyFailed = true;
                fail.IdentityQueryUnknownInFlight = true;
                fail.OuterRequestCompleted = false;
                fail.TargetEpochConflict = false;
                fail.ConflictReason = "SameHandleIdentityQueryUnconfirmedInFlight";
                fail.Win32Error = curId.Win32Error != 0 ? curId.Win32Error : 1460;
                if (onPreDispatchVerdict != null) onPreDispatchVerdict(fail);
                return fail;
            }
            /* R31 P1-3A: Only treat genuinely short/malformed frames (HeaderAndSizeValid==false) as FormatInvalid! */
            if (curId != null && curId.FormatInvalid && !curId.HeaderAndSizeValid) {
                fail.IdentityReverifyFailed = true;
                fail.IdentityQueryFormatInvalid = true;
                fail.TargetEpochConflict = false;
                fail.ConflictReason = "SameHandleIdentityResponseShortOrMalformed";
                fail.Win32Error = curId.Win32Error != 0 ? curId.Win32Error : 13;
                if (onPreDispatchVerdict != null) onPreDispatchVerdict(fail);
                return fail;
            }
            bool policyMismatch = (curId != null && (curId.HeaderAndSizeValid || curId.Succeeded) && !curId.Removed && curId.PolicyMode != expectedPolicyMode);
            bool zeroTxViol = (curId != null && curId.ZeroTxInvariantViolated);
            bool pdoOrEpochMismatch = (curId == null || curId.Removed ||
                !curId.TargetHardwareIdVerified || !curId.PdoNameVerified ||
                curId.PnpEpoch != expectedPnpEpoch ||
                curId.DeviceInstanceToken != expectedDeviceToken ||
                curId.ArrivalEpochToken != expectedArrivalToken ||
                !string.Equals(curId.PdoNameAscii, expectedPdoName, StringComparison.OrdinalIgnoreCase));
            if (curId == null || !curId.Succeeded || zeroTxViol || policyMismatch || pdoOrEpochMismatch) {
                fail.IdentityReverifyFailed = true;
                fail.TargetEpochConflict = true;
                fail.PolicyModeMismatch = policyMismatch;
                fail.ZeroTxInvariantViolated = zeroTxViol;
                if (pdoOrEpochMismatch && policyMismatch && zeroTxViol) {
                    fail.ConflictReason = "SameHandleIdentityAndPolicyAndZeroTxConflictBeforeWrddDispatch";
                } else if (pdoOrEpochMismatch && zeroTxViol) {
                    fail.ConflictReason = "SameHandleIdentityAndZeroTxConflictBeforeWrddDispatch";
                } else if (policyMismatch && zeroTxViol) {
                    fail.ConflictReason = "SameHandlePolicyAndZeroTxConflictBeforeWrddDispatch";
                } else if (pdoOrEpochMismatch) {
                    fail.ConflictReason = "SameHandleIdentityChangedBeforeWrddDispatch";
                } else if (zeroTxViol) {
                    fail.ConflictReason = "SameHandleZeroTxInvariantViolationBeforeWrddDispatch";
                } else if (policyMismatch) {
                    fail.ConflictReason = "SameHandlePolicyModeChangedBeforeWrddDispatch";
                } else {
                    fail.ConflictReason = "SameHandleIdentityChangedBeforeWrddDispatch";
                }
                fail.Win32Error = (curId != null && curId.Win32Error != 0) ? curId.Win32Error : 1617;
                if (onPreDispatchVerdict != null) onPreDispatchVerdict(fail);
                return fail;
            }
            if (beforeWrddTransport != null) {
                try {
                    beforeWrddTransport(curId);
                } catch (Exception ex) {
                    fail.WrddUpperIoctlSent = false;
                    fail.PreTransportCommitFailed = true;
                    fail.PreTransportCommitError = ex.GetBaseException().Message;
                    fail.IdentityReverifyFailed = false;
                    fail.TargetEpochConflict = false;
                    fail.OuterRequestCompleted = true;
                    fail.ConflictReason = "WrddPreTransportStateCommitFailed";
                    fail.Win32Error = 32;
                    return fail;
                }
            }
            /* R31 P1-1: Check the SINGLE monotonic session budget STRICTLY AFTER final Q4 verification and 3-record
               pre-transport persistence, and STRICTLY BEFORE calling WRDD transport! */
            long elapsedBeforeDispatchMs = 0L;
            int effectiveTimeoutMs = outerTimeoutMs;
            if (sessionBudgetStopwatch != null && outerTotalBudgetMs > 0) {
                elapsedBeforeDispatchMs = sessionBudgetStopwatch.ElapsedMilliseconds;
                long remMs = (long)outerTotalBudgetMs - elapsedBeforeDispatchMs;
                effectiveTimeoutMs = remMs > 0L ? (remMs > int.MaxValue ? int.MaxValue : (int)remMs) : 0;
            } else if (effectiveTimeoutMs <= 0) {
                effectiveTimeoutMs = 0;
            }
            if (effectiveTimeoutMs <= 0) {
                fail.TransportMethodEntered = false;
                fail.WrddUpperIoctlSent = false;
                fail.Completed = false;
                fail.OuterRequestCompleted = true;
                fail.OuterDeadlineReached = true;
                fail.OuterBudgetExpiredBeforeDispatch = true;
                fail.OuterBudgetElapsedBeforeDispatchMs = elapsedBeforeDispatchMs;
                fail.OuterBudgetRemainingBeforeDispatchMs = 0;
                fail.EffectiveOuterTimeoutMs = 0;
                fail.ExpectedPolicyMode = expectedPolicyMode;
                fail.ObservedPolicyMode = curId.PolicyMode;
                fail.PreDispatchIdentityResult = curId;
                fail.Win32Error = 1460;
                fail.ConflictReason = "OuterSessionBudgetExpiredBeforeWrddDispatch";
                return fail;
            }
            byte[] reqBytes = BuildEvalWrddRequestBytes(seqNo, expectedPnpEpoch, expectedDeviceToken, expectedArrivalToken, expectedPdoName);
            AcpiA1IoctlResult evalRes;
            var monoTransport = boundHandle.Transport as IAcpiA1MonotonicDeadlineTransport;
            var delTransport = boundHandle.Transport as DelegateAcpiA1NativeTransport;
            bool useMono = (monoTransport != null && sessionBudgetStopwatch != null && outerTotalBudgetMs > 0 &&
                (delTransport == null || delTransport.EvalWrddWithDeadlineOnHandleFn != null));
            if (useMono) {
                evalRes = monoTransport.EvalWrddOverlappedOnHandle(
                    boundHandle.TransportHandle, boundHandle.InterfacePath, reqBytes,
                    sessionBudgetStopwatch, outerTotalBudgetMs);
            } else {
                evalRes = boundHandle.Transport.EvalWrddOverlappedOnHandle(
                    boundHandle.TransportHandle, boundHandle.InterfacePath, reqBytes, effectiveTimeoutMs);
            }
            if (evalRes != null) {
                /* R31 P2-1: Separate TransportMethodEntered from WrddUpperIoctlSent!
                   NEVER overwrite WrddUpperIoctlSent=false on pre-DeviceIoControl returns (e.g. invalid handle Win32=6 or expired budget). */
                evalRes.TransportMethodEntered = true;
                if (!evalRes.WrddUpperIoctlSent && !evalRes.OuterBudgetExpiredBeforeDispatch &&
                    (evalRes.Completed || evalRes.OuterDeadlineReached || evalRes.CancelIoExAttempted ||
                     evalRes.BytesReturned > 0 || (evalRes.RawRecordBytes != null && evalRes.RawRecordBytes.Length > 0))) {
                    evalRes.WrddUpperIoctlSent = true;
                }
                evalRes.OuterBudgetElapsedBeforeDispatchMs = elapsedBeforeDispatchMs;
                evalRes.OuterBudgetRemainingBeforeDispatchMs = effectiveTimeoutMs;
                if (evalRes.EffectiveOuterTimeoutMs <= 0 && !evalRes.OuterBudgetExpiredBeforeDispatch) {
                    evalRes.EffectiveOuterTimeoutMs = effectiveTimeoutMs;
                }
                evalRes.ExpectedPolicyMode = expectedPolicyMode;
                evalRes.ObservedPolicyMode = curId.PolicyMode;
                evalRes.PreDispatchIdentityResult = curId;
            }
            return evalRes;
        }
    }
}
"@ -ErrorAction Stop
}

function Get-BytesSha256HexA1([byte[]]$Data) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        if ($null -eq $Data) { $Data = [byte[]]@() }
        return ([BitConverter]::ToString($sha.ComputeHash($Data))).Replace('-', '').ToUpperInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Format-NtStatusHexA1([int]$Status) {
    return ('0x{0:X8}' -f ([BitConverter]::ToUInt32([BitConverter]::GetBytes($Status), 0)))
}

function Test-RunDirectoryAclHardened {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [scriptblock]$AclInspectorFn = $null
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [pscustomobject]@{ Hardened = $false; Path = $Path; OwnerSid = $null; Violations = @('EmptyPath') }
    }
    $full = [IO.Path]::GetFullPath($Path)
    if ($null -ne $AclInspectorFn) {
        return (& $AclInspectorFn $full)
    }
    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        return [pscustomobject]@{ Hardened = $false; Path = $full; OwnerSid = $null; Violations = @('DirectoryDoesNotExist') }
    }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        return [pscustomobject]@{ Hardened = $false; Path = $full; OwnerSid = $null; Violations = @('ReparsePointForbidden') }
    }
    $acl = Get-Acl -LiteralPath $full -ErrorAction Stop
    $allowedSids = @(
        'S-1-5-18',
        'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    )
    $violations = [System.Collections.Generic.List[string]]::new()
    $ownerSid = $null
    try { $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value }
    catch { $ownerSid = [string]$acl.Owner }
    if ($ownerSid -notin $allowedSids) { $violations.Add("OwnerNotPrivileged:$ownerSid") }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        $sid = $rule.IdentityReference.Value
        if ($sid -in $allowedSids) { continue }
        if ($sid -eq 'S-1-3-0' -and ($ownerSid -in $allowedSids)) { continue }
        $violations.Add("UnauthorizedAllowAce:$sid`:$($rule.FileSystemRights)")
    }
    return [pscustomobject]@{
        Hardened = ($violations.Count -eq 0)
        Path = $full
        OwnerSid = $ownerSid
        Violations = $violations.ToArray()
    }
}

function New-HardenedA1RunDirectory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    if (Test-Path -LiteralPath $full) {
        throw "Refusing to reuse existing run directory '$full'; specify a fresh path."
    }
    [void][IO.Directory]::CreateDirectory($full)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $prop = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $fullCtrl = [Security.AccessControl.FileSystemRights]::FullControl
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'), $fullCtrl, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'), $fullCtrl, $inherit, $prop, $allow)))
    Set-Acl -LiteralPath $full -AclObject $acl
    $check = Test-RunDirectoryAclHardened -Path $full
    if (-not $check.Hardened) {
        throw ('Created run directory failed ACL hardening check: ' + ($check.Violations -join '; '))
    }
    return $full
}

function ConvertFrom-AcpiA1ProbeRecordBytes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][byte[]]$Bytes,
        [switch]$AllowNonWrddOperation
    )
    if ($null -eq $Bytes -or $Bytes.Length -lt $script:A1RecordTotalBytes) {
        throw "Invalid MarcoA1WrddProbeRecord size: expected $($script:A1RecordTotalBytes) bytes, got $(if ($null -eq $Bytes) { 0 } else { $Bytes.Length })."
    }
    $magic = [BitConverter]::ToUInt32($Bytes, 0)
    $version = [BitConverter]::ToUInt32($Bytes, 4)
    $recordBytes = [BitConverter]::ToUInt32($Bytes, 8)
    $policyMode = [BitConverter]::ToUInt32($Bytes, 12)
    $methodId = [BitConverter]::ToUInt32($Bytes, 16)
    $seqNo = [BitConverter]::ToUInt32($Bytes, 20)
    $methodName = [Text.Encoding]::ASCII.GetString($Bytes, 24, 4)
    $ioctlCode = [BitConverter]::ToUInt32($Bytes, 28)
    $inputBytes = [BitConverter]::ToUInt32($Bytes, 32)
    $inputSig = [BitConverter]::ToUInt32($Bytes, 36)
    $outCap = [BitConverter]::ToUInt32($Bytes, 40)

    if ($magic -ne $script:A1Magic -or $version -ne $script:A1ContractVersion -or
        $recordBytes -ne [uint32]$script:A1RecordTotalBytes -or
        ((-not $AllowNonWrddOperation) -and ($methodId -ne $script:A1MethodWrdd -or $methodName -cne 'WRDD'))) {
        throw ("MarcoA1WrddProbeRecord header mismatch (magic=0x{0:X8}, ver={1}, bytes={2}, method={3}, name={4})." -f $magic, $version, $recordBytes, $methodId, $methodName)
    }

    $targetHwVerified = ($Bytes[44] -ne 0)
    $reqFormatted = ($Bytes[45] -ne 0)
    $reqSubmitted = ($Bytes[46] -ne 0)
    $deadline2sReached = ($Bytes[47] -ne 0)
    $cancelObserved = ($Bytes[48] -ne 0)
    $actualCompObserved = ($Bytes[49] -ne 0)
    $compStatusValid = ($Bytes[50] -ne 0)
    $txAuth = ($Bytes[51] -ne 0)
    $fwLoaded = ($Bytes[52] -ne 0)
    $dmaExposed = ($Bytes[53] -ne 0)
    $frameworkRejBeforeForward = ($Bytes[54] -ne 0)
    $pdoNameVerified = ($Bytes[55] -ne 0)
    if ($txAuth -or $fwLoaded -or $dmaExposed) {
        throw "Zero-TX safety invariant violated in A-1 probe record (txAuth=$txAuth, fwLoaded=$fwLoaded, dmaExposed=$dmaExposed)."
    }

    $formatNt = [BitConverter]::ToInt32($Bytes, 56)
    $compNt = [BitConverter]::ToInt32($Bytes, 60)
    $infoBytes = [BitConverter]::ToUInt32($Bytes, 64)
    $rawLen = [BitConverter]::ToUInt32($Bytes, 68)
    if ($rawLen -gt [uint32]$script:A1MaxRawBytes) {
        throw "Invalid rawOutputLength ($rawLen > $($script:A1MaxRawBytes))."
    }

    $sendStart = [BitConverter]::ToInt64($Bytes, 72)
    $deadline2s = [BitConverter]::ToInt64($Bytes, 80)
    $cancelUtc = [BitConverter]::ToInt64($Bytes, 88)
    $compUtc = [BitConverter]::ToInt64($Bytes, 96)

    $pdoRaw = [Text.Encoding]::ASCII.GetString($Bytes, 104, 96)
    $nulIdx = $pdoRaw.IndexOf([char]0)
    $pdoAscii = if ($nulIdx -ge 0) { $pdoRaw.Substring(0, $nulIdx) } else { $pdoRaw }

    $pnpEpoch = [BitConverter]::ToUInt32($Bytes, 200)
    $targetEpochVerified = ($Bytes[204] -ne 0)
    $deviceInstanceToken = [BitConverter]::ToUInt64($Bytes, 208)
    $arrivalEpochToken = [BitConverter]::ToUInt64($Bytes, 216)

    [byte[]]$rawOut = [byte[]]::new([int]$rawLen)
    if ($rawLen -gt 0) { [Buffer]::BlockCopy($Bytes, 224, $rawOut, 0, [int]$rawLen) }

    return [pscustomobject]@{
        Magic = ('0x{0:X8}' -f $magic)
        Version = $version
        RecordBytes = $recordBytes
        PolicyMode = [int]$policyMode
        PolicyModeName = if ($policyMode -eq 1) { 'AllowNullAndUnknown' } elseif ($policyMode -eq 0) { 'Default' } else { "Unknown($policyMode)" }
        MethodId = $methodId
        SeqNo = $seqNo
        MethodName = $methodName
        IoctlCode = [uint32]$ioctlCode
        IoctlCodeHex = ('0x{0:X8}' -f $ioctlCode)
        InputBytes = $inputBytes
        InputSignature = [uint32]$inputSig
        InputSignatureHex = ('0x{0:X8}' -f $inputSig)
        OutputBufferCapacity = $outCap
        TargetHardwareIdVerified = $targetHwVerified
        PdoNameVerified = ($pdoNameVerified -and $pdoAscii -match '\A\\Device\\[^\s]+\z')
        TargetEpochVerified = ($targetEpochVerified -and $pnpEpoch -gt 0 -and $deviceInstanceToken -gt 0 -and $arrivalEpochToken -gt 0)
        PnpEpoch = [uint32]$pnpEpoch
        DeviceInstanceToken = [uint64]$deviceInstanceToken
        ArrivalEpochToken = [uint64]$arrivalEpochToken
        RequestFormatted = $reqFormatted
        RequestSubmitted = $reqSubmitted
        FrameworkRejectedBeforeForward = $frameworkRejBeforeForward
        RequestDeadline2sReached = $deadline2sReached
        CancelRequestedOrObserved = $cancelObserved
        ActualCompletionObserved = $actualCompObserved
        CompletionStatusValid = $compStatusValid
        TxAuthorized = $false
        FirmwareLoaded = $false
        DmaExposed = $false
        FormatNtStatus = $formatNt
        FormatNtStatusHex = Format-NtStatusHexA1 $formatNt
        CompletionNtStatus = $compNt
        CompletionNtStatusHex = Format-NtStatusHexA1 $compNt
        InformationBytes = [uint32]$infoBytes
        RawOutputLength = [uint32]$rawLen
        SendStartUtc100ns = $sendStart
        RequestDeadline2sUtc100ns = $deadline2s
        CancelObservedUtc100ns = $cancelUtc
        ActualCompletionUtc100ns = $compUtc
        PdoNameAscii = $pdoAscii
        RawOutputBytes = $rawOut
    }
}

function Test-A1LocatedAlpha2Mcc([uint32]$Raw) {
    return (Test-MarcoIso3166OfficiallyAssignedAlpha2 $Raw)
}

function Read-A1NextV1Arg([byte[]]$Buf, [int]$BaseOffset, [int]$RegionLen, [ref]$Cursor) {
    $pos = [int]$Cursor.Value
    if ($pos -lt 0 -or $pos -gt $RegionLen -or ($RegionLen - $pos) -lt 8) { return $null }
    $abs = $BaseOffset + $pos
    $type = [BitConverter]::ToUInt16($Buf, $abs)
    $dlen = [BitConverter]::ToUInt16($Buf, $abs + 2)
    $span = if ($dlen -lt 4) { 4 } else { [int]$dlen }
    $step = 4 + $span
    if ($step -gt ($RegionLen - $pos)) { return $null }
    $Cursor.Value = $pos + $step
    return [pscustomobject]@{ Type = $type; DataLength = $dlen; DataOffset = $abs + 4 }
}

function Test-A1NestedV1ArgsValid {
    param(
        [byte[]]$Bytes,
        [int]$BaseOffset,
        [int]$Length,
        [int]$Depth
    )
    if ($Depth -gt 8 -or $Length -lt 0) { return $false }
    $cur = 0
    while ($cur -lt $Length) {
        $arg = Read-A1NextV1Arg $Bytes $BaseOffset $Length ([ref]$cur)
        if ($null -eq $arg) { return $false }
        if ($arg.Type -eq $script:A1AcpiArgInteger -and $arg.DataLength -ne 4) { return $false }
        if ($arg.Type -eq $script:A1AcpiArgPackage) {
            if ($Depth -ge 8) { return $false }
            if (-not (Test-A1NestedV1ArgsValid $Bytes $arg.DataOffset ([int]$arg.DataLength) ($Depth + 1))) { return $false }
        }
    }
    return ($cur -eq $Length)
}

function ConvertFrom-AcpiWrddOutputV1 {
    [CmdletBinding()]
    param([AllowEmptyCollection()][byte[]]$Bytes)

    $makeDecode = {
        param(
            [string]$Disp,
            [int]$Status,
            [bool]$EnvValid = $false,
            [bool]$StructValid = $false,
            [bool]$SemValid = $false,
            [bool]$FoundWifi = $false,
            [uint32]$Rev = 0,
            [uint32]$SubCount = 0,
            [uint32]$WifiFields = 0,
            [bool]$HasRawMcc = $false,
            [uint32]$RawMcc32 = 0
        )
        $eval = if ($HasRawMcc) { Resolve-MarcoBiosWrddMccEvaluation $RawMcc32 } else { $null }
        $rawText = if ($null -ne $eval) { $eval.RawMccText } else { $null }
        $codeClass = if ($null -ne $eval) { $eval.CodeTableClass } else { 'Absent' }
        $official = if ($null -ne $eval) { [bool]$eval.IsOfficiallyAssignedIso3166Alpha2 } else { $false }
        $trusted = if ($null -ne $eval) { [bool]$eval.SourceTrusted } else { $false }
        $biosCandOk = ($StructValid -and $FoundWifi -and $official -and $trusted)
        $biosCandDom = if ($biosCandOk) { $eval.BiosCandidateDomain } else { $null }
        $rejReason = if ($null -ne $eval) { $eval.SourceRejectionReason } else { $null }
        $mccRawHex = if ($HasRawMcc) {
            if ($RawMcc32 -le 0xFFFF) { '0x{0:X4}' -f $RawMcc32 } else { '0x{0:X8}' -f $RawMcc32 }
        } else { '0x0000' }
        return [pscustomobject]@{
            EnvelopeValid = $EnvValid
            WrddStructureValid = $StructValid
            WrddSemanticValid = $SemValid
            FoundWifiDomain = $FoundWifi
            Disposition = $Disp
            Revision = $Rev
            SubPackageCount = $SubCount
            WifiFieldCount = $WifiFields
            RawMccU32 = if ($HasRawMcc) { [uint32]$RawMcc32 } else { $null }
            RawMccHex = if ($HasRawMcc) { '0x{0:X8}' -f $RawMcc32 } else { $null }
            RawMccText = $rawText
            MccRaw = $mccRawHex
            MccAlpha2 = if ($null -ne $rawText) { $rawText } else { '' }
            CodeTableId = $script:MarcoIso3166Alpha2TableId
            CodeTableClass = $codeClass
            IsOfficiallyAssignedIso3166Alpha2 = $official
            SourcePolicyId = $script:MarcoBiosWrddSourcePolicyId
            SourceTrusted = $trusted
            SourceRejectionReason = $rejReason
            BiosCandidateAccepted = $biosCandOk
            BiosCandidateDomain = $biosCandDom
            DeviceEffectiveRegulatoryDomainResolved = $false
            DeviceEffectiveRegulatoryDomain = $null
            DeviceEffectiveRegulatoryDomainStatus = 'PendingRuntimeVerification'
            SingleRegulatoryDomainResolved = $false
            EffectiveRegulatoryDomain = $null
            CanAuthorizeTx = $false
            StatusCode = $Status
            StatusCodeHex = Format-NtStatusHexA1 $Status
        }
    }

    $protoErr = [int]0xC0000186
    $notSupp = [int]0xC00000BB
    if ($null -eq $Bytes -or $Bytes.Length -lt 20) { return (& $makeDecode 'InvalidEnvelope' $protoErr) }
    $sig = [BitConverter]::ToUInt32($Bytes, 0)
    $totalLen = [BitConverter]::ToUInt32($Bytes, 4)
    $topCount = [BitConverter]::ToUInt32($Bytes, 8)
    if ($sig -ne $script:A1AcpiOutputSigV1 -or $totalLen -lt 20 -or $totalLen -gt [uint32]$Bytes.Length -or $topCount -eq 0) {
        return (& $makeDecode 'InvalidEnvelope' $protoErr)
    }

    $argsBase = 12
    $argsLen = [int]$totalLen - 12
    $unwrapped = $false
    if ($topCount -eq 1) {
        $probeCur = 0
        $w = Read-A1NextV1Arg $Bytes $argsBase $argsLen ([ref]$probeCur)
        if ($null -eq $w -or $w.Type -ne $script:A1AcpiArgPackage -or $w.DataLength -lt 8 -or $probeCur -ne $argsLen) {
            return (& $makeDecode 'InvalidEnvelope' $protoErr)
        }
        $argsBase = $w.DataOffset
        $argsLen = [int]$w.DataLength
        $unwrapped = $true
    }

    $pos = 0
    $a0 = Read-A1NextV1Arg $Bytes $argsBase $argsLen ([ref]$pos)
    if ($null -eq $a0 -or $a0.Type -ne $script:A1AcpiArgInteger -or $a0.DataLength -ne 4) {
        return (& $makeDecode 'InvalidEnvelope' $protoErr)
    }
    $rev = [BitConverter]::ToUInt32($Bytes, $a0.DataOffset)
    $seenTop = [uint32]1; $subCount = [uint32]0; $foundWifi = $false; $wifiFields = [uint32]0; $firstField = [uint32]0

    while ($pos -lt $argsLen) {
        $pkg = Read-A1NextV1Arg $Bytes $argsBase $argsLen ([ref]$pos)
        if ($null -eq $pkg -or $pkg.Type -ne $script:A1AcpiArgPackage -or $pkg.DataLength -lt 8) {
            return (& $makeDecode 'InvalidEnvelope' $protoErr)
        }
        $seenTop++; $subCount++
        $sp = 0
        $domArg = Read-A1NextV1Arg $Bytes $pkg.DataOffset ([int]$pkg.DataLength) ([ref]$sp)
        if ($null -eq $domArg -or $domArg.Type -ne $script:A1AcpiArgInteger -or $domArg.DataLength -ne 4) {
            return (& $makeDecode 'InvalidEnvelope' $protoErr)
        }
        $dom = [BitConverter]::ToUInt32($Bytes, $domArg.DataOffset)
        if ($dom -ne $script:A1AcpiWifiDomain) {
            if (-not (Test-A1NestedV1ArgsValid $Bytes ($pkg.DataOffset + $sp) ([int]$pkg.DataLength - $sp) 1)) {
                return (& $makeDecode 'InvalidEnvelope' $protoErr)
            }
            continue
        }
        if ($foundWifi) { return (& $makeDecode 'InvalidEnvelope' $protoErr) }
        $foundWifi = $true; $wifiFields = [uint32]0
        while ($sp -lt [int]$pkg.DataLength) {
            $fa = Read-A1NextV1Arg $Bytes $pkg.DataOffset ([int]$pkg.DataLength) ([ref]$sp)
            if ($null -eq $fa -or $fa.Type -ne $script:A1AcpiArgInteger -or $fa.DataLength -ne 4) {
                return (& $makeDecode 'InvalidEnvelope' $protoErr)
            }
            $fv = [BitConverter]::ToUInt32($Bytes, $fa.DataOffset)
            if ($wifiFields -eq 0) { $firstField = $fv }
            $wifiFields++
        }
        if ($sp -ne [int]$pkg.DataLength) { return (& $makeDecode 'InvalidEnvelope' $protoErr) }
    }
    if ($pos -ne $argsLen -or $subCount -eq 0) { return (& $makeDecode 'InvalidEnvelope' $protoErr) }
    if (-not $unwrapped -and $seenTop -ne $topCount) { return (& $makeDecode 'InvalidEnvelope' $protoErr) }

    if ($rev -ne 0) { return (& $makeDecode 'UnknownRevision' $notSupp $true $false $false $foundWifi $rev $subCount $wifiFields $false 0) }
    if (-not $foundWifi) { return (& $makeDecode 'AbsentWifiDomain' 0 $true $true $false $false $rev $subCount $wifiFields $false 0) }
    if ($wifiFields -ne 1) { return (& $makeDecode 'InvalidLayout' $protoErr $true $false $false $true $rev $subCount $wifiFields $false 0) }

    $evalMcc = Resolve-MarcoBiosWrddMccEvaluation $firstField
    if ($evalMcc.BiosCandidateAccepted) {
        return (& $makeDecode 'ValidLocatedMcc' 0 $true $true $true $true $rev $subCount $wifiFields $true $firstField)
    }
    if ($evalMcc.IsOfficiallyAssignedIso3166Alpha2) {
        return (& $makeDecode 'ValidIso3166UntrustedSource' $notSupp $true $true $false $true $rev $subCount $wifiFields $true $firstField)
    }
    if ($evalMcc.CodeTableClass -ceq 'UnassignedOrReservedAlpha2') {
        return (& $makeDecode 'UnassignedOrReservedMcc' $notSupp $true $true $false $true $rev $subCount $wifiFields $true $firstField)
    }
    return (& $makeDecode 'UnlocatedOrInvalidMcc' $notSupp $true $true $false $true $rev $subCount $wifiFields $true $firstField)
}

function Test-AcpiA1ReplyFlagsConsistent {
    [CmdletBinding()]
    param(
        [bool]$RequestFormatted,
        [bool]$RequestSubmitted,
        [bool]$FrameworkRejectedBeforeForward,
        [bool]$ActualCompletionObserved,
        [bool]$CompletionStatusValid = $false
    )
    if ($CompletionStatusValid -and (-not $ActualCompletionObserved)) {
        $whyCsv = "ContradictoryReplyFlags(Formatted=$RequestFormatted,Submitted=$RequestSubmitted,FrameworkRejected=$FrameworkRejectedBeforeForward,ActualCompletion=$ActualCompletionObserved,CompletionStatusValid=$CompletionStatusValid)"
        return [pscustomobject]@{ Consistent = $false; ValidState = 'Contradictory'; Reason = $whyCsv }
    }
    if ((-not $RequestFormatted) -and (-not $RequestSubmitted) -and (-not $FrameworkRejectedBeforeForward) -and (-not $ActualCompletionObserved)) {
        return [pscustomobject]@{ Consistent = $true; ValidState = 'LocalSetupFailed'; Reason = $null }
    }
    if ($RequestFormatted -and (-not $RequestSubmitted) -and $FrameworkRejectedBeforeForward -and (-not $ActualCompletionObserved)) {
        return [pscustomobject]@{ Consistent = $true; ValidState = 'FrameworkRejectedBeforeForward'; Reason = $null }
    }
    if ($RequestFormatted -and $RequestSubmitted -and (-not $FrameworkRejectedBeforeForward) -and (-not $ActualCompletionObserved)) {
        return [pscustomobject]@{ Consistent = $true; ValidState = 'SubmittedInFlight'; Reason = $null }
    }
    if ($RequestFormatted -and $RequestSubmitted -and (-not $FrameworkRejectedBeforeForward) -and $ActualCompletionObserved) {
        return [pscustomobject]@{ Consistent = $true; ValidState = 'SubmittedLowerCompleted'; Reason = $null }
    }
    $why = "ContradictoryReplyFlags(Formatted=$RequestFormatted,Submitted=$RequestSubmitted,FrameworkRejected=$FrameworkRejectedBeforeForward,ActualCompletion=$ActualCompletionObserved,CompletionStatusValid=$CompletionStatusValid)"
    return [pscustomobject]@{ Consistent = $false; ValidState = 'Contradictory'; Reason = $why }
}

function Test-AcpiA1PayloadLengthConsistent {
    [CmdletBinding()]
    param(
        [int]$CompletionNtStatus,
        [bool]$CompletionStatusValid,
        [uint32]$InformationBytes,
        [uint32]$RawOutputLength
    )
    if ($RawOutputLength -gt $InformationBytes) {
        return [pscustomobject]@{
            Consistent = $false
            Reason = "RawOutputLengthExceedsInformationBytes(InformationBytes=$InformationBytes,RawOutputLength=$RawOutputLength)"
        }
    }
    $statusHex = Format-NtStatusHexA1 $CompletionNtStatus
    if ($CompletionStatusValid -and $statusHex -ceq '0x00000000') {
        $expectedCopy = if ($InformationBytes -gt [uint32]$script:A1MaxRawBytes) { [uint32]$script:A1MaxRawBytes } else { $InformationBytes }
        if ($RawOutputLength -ne $expectedCopy) {
            return [pscustomobject]@{
                Consistent = $false
                Reason = "StatusSuccessPayloadLengthMismatch(InformationBytes=$InformationBytes,RawOutputLength=$RawOutputLength,ExpectedCopy=$expectedCopy)"
            }
        }
    }
    return [pscustomobject]@{ Consistent = $true; Reason = $null }
}

function Resolve-AcpiA1RunDecision {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Observation)

    $policyMode = [int]$Observation.PolicyMode
    $expectedPolicyMode = if ($Observation.ContainsKey('ExpectedPolicyMode') -and $null -ne $Observation.ExpectedPolicyMode) { [int]$Observation.ExpectedPolicyMode } else { $policyMode }
    $policyModeMismatch = (($Observation.ContainsKey('PolicyModeMismatch') -and [bool]$Observation.PolicyModeMismatch) -or ($policyMode -ne $expectedPolicyMode))
    $targetPdoVerified = [bool]$Observation.TargetPdoVerified
    $targetPdoConflict = ($Observation.ContainsKey('TargetPdoConflict') -and [bool]$Observation.TargetPdoConflict)
    $requestFormatted = [bool]$Observation.RequestFormatted
    $requestSubmitted = [bool]$Observation.RequestSubmitted
    $frameworkRejected = [bool]$Observation.FrameworkRejectedBeforeForward
    $deadline2sReached = [bool]$Observation.RequestDeadline2sReached
    $cancelObserved = [bool]$Observation.CancelRequestedOrObserved
    $actualComp = [bool]$Observation.ActualCompletionObserved
    $deadline6sReached = [bool]$Observation.SessionDeadline6sReached
    $hostExited = [bool]$Observation.HostOrDriverExited
    $safeDrain = [bool]$Observation.SafeRemoveOrDrainConfirmed
    $healthyIntel = [bool]$Observation.HandbackRestoredHealthyIntel
    $interfaceNotReadyBeforeSubmit = ($Observation.ContainsKey('InterfaceNotReadyBeforeSubmit') -and [bool]$Observation.InterfaceNotReadyBeforeSubmit)
    $identityQueryUnknownInFlight = ($Observation.ContainsKey('IdentityQueryUnknownInFlight') -and [bool]$Observation.IdentityQueryUnknownInFlight)
    $identityQueryCancelAttempted = ($Observation.ContainsKey('IdentityQueryCancelAttempted') -and [bool]$Observation.IdentityQueryCancelAttempted)
    $identityQueryFormatInvalid = ($Observation.ContainsKey('IdentityQueryFormatInvalid') -and [bool]$Observation.IdentityQueryFormatInvalid)
    $readyEvidenceMissing = ($Observation.ContainsKey('ReadyEvidenceMissing') -and [bool]$Observation.ReadyEvidenceMissing)
    $preTransportCommitFailed = ($Observation.ContainsKey('PreTransportCommitFailed') -and [bool]$Observation.PreTransportCommitFailed)
    $livePnpPreReadCommitFailed = ($Observation.ContainsKey('LivePnpPreReadCommitFailed') -and [bool]$Observation.LivePnpPreReadCommitFailed)
    $outerBudgetExpiredBeforeDispatch = ($Observation.ContainsKey('OuterBudgetExpiredBeforeDispatch') -and [bool]$Observation.OuterBudgetExpiredBeforeDispatch)
    $transportMethodEnteredNotSent = ($Observation.ContainsKey('TransportMethodEnteredNotSent') -and [bool]$Observation.TransportMethodEnteredNotSent)
    $outerWaitFailed = ($Observation.ContainsKey('OuterWaitFailed') -and [bool]$Observation.OuterWaitFailed)
    $outerIoIncomplete996 = ($Observation.ContainsKey('OuterIoIncomplete996') -and [bool]$Observation.OuterIoIncomplete996)
    $outerRequestCompletedWithoutRecord = ($Observation.ContainsKey('OuterRequestCompletedWithoutRecord') -and [bool]$Observation.OuterRequestCompletedWithoutRecord)
    $outerTerminalWin32Error = if ($Observation.ContainsKey('OuterTerminalWin32Error') -and $null -ne $Observation.OuterTerminalWin32Error) { [int]$Observation.OuterTerminalWin32Error } else { 0 }
    $wrddReplyOperationMatched = if ($Observation.ContainsKey('WrddReplyOperationMatched') -and $null -ne $Observation.WrddReplyOperationMatched) { [bool]$Observation.WrddReplyOperationMatched } else { $true }
    $wrddReplyFlagsConsistent = if ($Observation.ContainsKey('WrddReplyFlagsConsistent') -and $null -ne $Observation.WrddReplyFlagsConsistent) { [bool]$Observation.WrddReplyFlagsConsistent } else { $true }
    $compStatusValid = if ($Observation.ContainsKey('CompletionStatusValid') -and $null -ne $Observation.CompletionStatusValid) { [bool]$Observation.CompletionStatusValid } else { $actualComp }
    if (($requestSubmitted -and $frameworkRejected) -or
        ($frameworkRejected -and $actualComp) -or
        ((-not $requestSubmitted) -and $actualComp) -or
        ((-not $requestFormatted) -and ($requestSubmitted -or $frameworkRejected -or $actualComp)) -or
        ($compStatusValid -and (-not $actualComp))) {
        $wrddReplyFlagsConsistent = $false
    }
    $compStatus = if ($Observation.ContainsKey('CompletionNtStatus') -and $null -ne $Observation.CompletionNtStatus) { [int]$Observation.CompletionNtStatus } else { 0 }
    [byte[]]$rawBytes = if ($Observation.ContainsKey('RawOutputBytes') -and $null -ne $Observation.RawOutputBytes) { [byte[]]$Observation.RawOutputBytes } else { [byte[]]@() }
    $wrddPayloadLengthConsistent = if ($Observation.ContainsKey('WrddPayloadLengthConsistent') -and $null -ne $Observation.WrddPayloadLengthConsistent) {
        [bool]$Observation.WrddPayloadLengthConsistent
    } elseif ($Observation.ContainsKey('InformationBytes') -and $null -ne $Observation.InformationBytes) {
        $obsRawLenDec = if ($Observation.ContainsKey('RawOutputLength') -and $null -ne $Observation.RawOutputLength) { [uint32]$Observation.RawOutputLength } else { [uint32]$rawBytes.Length }
        (Test-AcpiA1PayloadLengthConsistent -CompletionNtStatus $compStatus -CompletionStatusValid $compStatusValid -InformationBytes ([uint32]$Observation.InformationBytes) -RawOutputLength $obsRawLenDec).Consistent
    } else { $true }

    $make = {
        param([string]$Class, [bool]$TransComp, [bool]$SemValid, [bool]$StatValid, [bool]$ShouldCancel,
              [bool]$SafeHb, [bool]$KeepPending, [bool]$AllowB, [int]$PreservedStat, $DecodeObj)
        return [pscustomobject]@{
            Classification = $Class
            TransportCompleted = $TransComp
            WrddStructureValid = if ($null -ne $DecodeObj) { [bool]$DecodeObj.WrddStructureValid } else { $false }
            WrddSemanticValid = $SemValid
            RawMccU32 = if ($null -ne $DecodeObj) { $DecodeObj.RawMccU32 } else { $null }
            RawMccHex = if ($null -ne $DecodeObj) { $DecodeObj.RawMccHex } else { $null }
            RawMccText = if ($null -ne $DecodeObj) { $DecodeObj.RawMccText } else { $null }
            CodeTableId = $script:MarcoIso3166Alpha2TableId
            CodeTableClass = if ($null -ne $DecodeObj) { [string]$DecodeObj.CodeTableClass } else { 'Absent' }
            IsOfficiallyAssignedIso3166Alpha2 = if ($null -ne $DecodeObj) { [bool]$DecodeObj.IsOfficiallyAssignedIso3166Alpha2 } else { $false }
            SourcePolicyId = $script:MarcoBiosWrddSourcePolicyId
            SourceTrusted = if ($null -ne $DecodeObj) { [bool]$DecodeObj.SourceTrusted } else { $false }
            SourceRejectionReason = if ($null -ne $DecodeObj) { $DecodeObj.SourceRejectionReason } else { $null }
            BiosCandidateAccepted = if ($null -ne $DecodeObj) { [bool]$DecodeObj.BiosCandidateAccepted } else { $false }
            BiosCandidateDomain = if ($null -ne $DecodeObj) { $DecodeObj.BiosCandidateDomain } else { $null }
            DeviceEffectiveRegulatoryDomainResolved = $false
            DeviceEffectiveRegulatoryDomain = $null
            DeviceEffectiveRegulatoryDomainStatus = 'PendingRuntimeVerification'
            SingleRegulatoryDomainResolved = $false
            EffectiveRegulatoryDomain = $null
            CompletionStatusValid = $StatValid
            ShouldRequestCancel = $ShouldCancel
            SafeToInitiateHandback = $SafeHb
            PreservePendingRecordsAndWatchdog = $KeepPending
            EligibleForOptionBFallbackReview = $AllowB
            PreservedCompletionStatus = $PreservedStat
            PreservedCompletionStatusHex = if ($StatValid) { Format-NtStatusHexA1 $PreservedStat } else { $null }
            WrddDecode = $DecodeObj
            CanAuthorizeTx = $false
        }
    }

    # 0. P1-4 & R25/R26: Target PDO / arrival-epoch identity conflict (before OR after dispatch):
    #    NEVER attribute to bound device, NEVER mark TargetValidWrdd, NEVER authorize handback/cleanup
    #    without separate independent authorization, and NEVER enable Option B fallback!
    if ($targetPdoConflict -or (-not $targetPdoVerified -and ($actualComp -or $frameworkRejected))) {
        return (& $make 'TargetPdoConflict' $false $false $false $false $false $true $false 0 $null)
    }

    # 0-pre. R29 P2: Required 3-record pre-transport state commit failed after Query #4 -> stopped BEFORE entering WRDD transport!
    if ($preTransportCommitFailed -and (-not $requestSubmitted) -and (-not $actualComp) -and (-not $frameworkRejected)) {
        return (& $make 'PreTransportCommitFailed' $false $false $false $false $false $true $false 0 $null)
    }

    # 0-pre-pnp. R30 P1-1: Required 3-record pre-read PendingVerdict commit failed before live PnP read -> stopped BEFORE reading PnP / WRDD!
    if ($livePnpPreReadCommitFailed -and (-not $requestSubmitted) -and (-not $actualComp) -and (-not $frameworkRejected)) {
        return (& $make 'LivePnpPreReadCommitFailed' $false $false $false $false $false $true $false 0 $null)
    }

    # 0a. R26 P1-2: Upper IOCTL_MARCO_A1_QUERY_IDENTITY submitted and completion/cancel was NOT confirmed.
    #     Even though WRDD=0, an upper A-1 request may still be in flight: retain DriverStore package,
    #     certificates, watchdog, and pending records until completion or independent drain evidence!
    if ($identityQueryUnknownInFlight) {
        $shouldCancelIdQ = (-not $identityQueryCancelAttempted -and -not $hostExited)
        $safeHbIdQ = ($targetPdoVerified -and ($identityQueryCancelAttempted -or $hostExited -or $safeDrain))
        $keepPendIdQ = -not ($safeDrain -and $healthyIntel)
        return (& $make 'IdentityQueryUnknownInFlight' $false $false $false $shouldCancelIdQ $safeHbIdQ $keepPendIdQ $false 0 $null)
    }

    # 0b. R26/R27 P2: Upper IOCTL_MARCO_A1_QUERY_IDENTITY completed (not in flight), but returned a short
    #     or malformed identity payload (e.g. 159 bytes instead of 160). Distinct from truly absent interface
    #     and NEVER latched as a confirmed TargetPdoConflict!
    if ($identityQueryFormatInvalid -and (-not $requestSubmitted) -and (-not $actualComp) -and (-not $frameworkRejected)) {
        $safeHbFmt = $targetPdoVerified
        $keepPendFmt = -not ($targetPdoVerified -and $healthyIntel)
        return (& $make 'IdentityQueryFormatInvalid' $false $false $false $false $safeHbFmt $keepPendFmt $false 0 $null)
    }

    # 0c. R27 P2: Ready PnP read lacked a required field (e.g. ReadyDeviceMissingDriverInfPath) without
    #     contradicting the pinned target. Refuse WRDD and defer current-host auto-handback (keeping pending),
    #     WITHOUT latching TargetPdoConflict so later recovery with complete same-target evidence can succeed!
    if ($readyEvidenceMissing -and (-not $requestSubmitted) -and (-not $actualComp) -and (-not $frameworkRejected)) {
        return (& $make 'ReadyEvidenceIncomplete' $false $false $false $false $false $true $false 0 $null)
    }

    # 0d. R23 P1: Bound on verified target (3/3 InstanceId + PublishedInf + TargetPdoName + A + IoctlSubmitted=false),
    #     confirmed never submitted, and truly no A-1 dedicated interface became ready within 8s.
    #     Distinct from TargetPdoConflict, IdentityQueryUnknownInFlight, IdentityQueryFormatInvalid, and FrameworkRejected!
    if ($interfaceNotReadyBeforeSubmit -and (-not $requestFormatted) -and (-not $requestSubmitted) -and (-not $actualComp) -and (-not $frameworkRejected)) {
        $safeHbPreIface = $targetPdoVerified
        $keepPendPreIface = -not ($targetPdoVerified -and $healthyIntel)
        return (& $make 'BoundInterfaceNotReadyNeverSubmitted' $false $false $false $false $safeHbPreIface $keepPendPreIface $false 0 $null)
    }

    # 0e. R31 P1-1: Monotonic outer session 6s budget expired after final verification & pre-transport commit
    #     and BEFORE calling WRDD transport (WRDD=0 confirmed never sent on verified target).
    if ($outerBudgetExpiredBeforeDispatch -and (-not $requestFormatted) -and (-not $requestSubmitted) -and (-not $actualComp) -and (-not $frameworkRejected)) {
        $safeHbExp = $targetPdoVerified
        $keepPendExp = -not ($targetPdoVerified -and $healthyIntel)
        return (& $make 'OuterSessionBudgetExpiredBeforeWrddDispatch' $false $false $false $false $safeHbExp $keepPendExp $false 0 $null)
    }

    # 0f. R31 P2-1: Transport method entered but returned before DeviceIoControl (e.g. ERROR_INVALID_HANDLE=6).
    #     Upper IOCTL was NOT sent; keep pending fail-closed without misreporting ConfirmedSent.
    if ($transportMethodEnteredNotSent -and (-not $requestFormatted) -and (-not $requestSubmitted) -and (-not $actualComp) -and (-not $frameworkRejected)) {
        return (& $make 'TransportEnteredBeforeSendFailed' $false $false $false $false $false $true $false 0 $null)
    }

    # 0g. R31 P1-2: Complete reply received from verified target, but SeqNo or fixed WRDD operation metadata
    #     (MethodId/MethodName/IoctlCode/InputBytes/InputSignature/OutputBufferCapacity) did NOT match THIS request!
    #     NEVER credit lower completion or drain to seq=1; retain pending records until independent drain!
    if (-not $wrddReplyOperationMatched) {
        $safeHbUnattr = ($targetPdoVerified -and ($hostExited -or $safeDrain))
        $keepPendUnattr = -not ($targetPdoVerified -and $safeDrain -and $healthyIntel)
        return (& $make 'UnattributedReplyOperationMismatch' $false $false $false $false $safeHbUnattr $keepPendUnattr $false 0 $null)
    }

    # 0h. R32 P1-2: Complete reply from verified target matching seq=1 & fixed WRDD operation, but carrying
    #     mutually contradictory submission/rejection/completion flags (e.g. RequestSubmitted=true &
    #     FrameworkRejectedBeforeForward=true & ActualCompletionObserved=false). NEVER prove non-forward
    #     or safe drain; retain pending records until independent drain!
    if (-not $wrddReplyFlagsConsistent) {
        $safeHbContra = ($targetPdoVerified -and ($hostExited -or $safeDrain))
        $keepPendContra = -not ($targetPdoVerified -and $safeDrain -and $healthyIntel)
        return (& $make 'ContradictoryReplyFlags' $false $false $false $false $safeHbContra $keepPendContra $false 0 $null)
    }

    # 1a. P1-3: Local driver setup/formatting failure BEFORE forwarding (e.g. WdfTimerCreate 0xC0000010,
    #     WdfRequestCreate, WdfMemoryCreate, or WdfIoTargetFormatRequestForIoctl failed).
    #     Distinct from FrameworkRejected and TargetTransportDenied: NEVER enables Option B!
    if (-not $requestFormatted -or (-not $requestSubmitted -and -not $frameworkRejected)) {
        $safeHbLocal = $targetPdoVerified
        $keepPendLocal = -not ($targetPdoVerified -and $healthyIntel)
        return (& $make 'LocalSetupFailed' $false $false $false $false $safeHbLocal $keepPendLocal $false 0 $null)
    }

    # 1b. Formatted request explicitly rejected by WDF framework (WdfRequestSend == FALSE).
    if ($frameworkRejected -and -not $requestSubmitted) {
        $allowB = ($policyMode -eq 1 -and $targetPdoVerified -and $requestFormatted -and $frameworkRejected -and $healthyIntel)
        return (& $make 'FrameworkRejected' $false $false $false $false $true (-not $healthyIntel) $allowB 0 $null)
    }

    # 2. Submitted and still in flight (actualCompletionObserved == false).
    if (-not $actualComp) {
        if ($outerWaitFailed) {
            $shouldCancelWf = (-not $cancelObserved -and -not $hostExited)
            $safeHbWf = ($targetPdoVerified -and ($hostExited -or $safeDrain))
            $keepPendWf = -not ($targetPdoVerified -and $safeDrain -and $healthyIntel)
            return (& $make 'OuterWaitFailedInFlight' $false $false $false $shouldCancelWf $safeHbWf $keepPendWf $false 0 $null)
        }
        if ($outerIoIncomplete996) {
            $shouldCancel996 = (-not $cancelObserved -and -not $hostExited)
            $safeHb996 = ($targetPdoVerified -and ($hostExited -or $safeDrain))
            $keepPend996 = -not ($targetPdoVerified -and $safeDrain -and $healthyIntel)
            return (& $make 'OuterIoIncompleteInFlight' $false $false $false $shouldCancel996 $safeHb996 $keepPend996 $false 0 $null)
        }
        if ($outerRequestCompletedWithoutRecord -and $outerTerminalWin32Error -eq 995 -and (-not $deadline6sReached)) {
            $safeHbTerm = ($targetPdoVerified -and ($hostExited -or $safeDrain))
            $keepPendTerm = -not ($targetPdoVerified -and $safeDrain -and $healthyIntel)
            return (& $make 'OuterRequestAbortedLowerDrainUnconfirmed' $false $false $false $false $safeHbTerm $keepPendTerm $false 0 $null)
        }
        if (-not $deadline6sReached -and -not $hostExited) {
            $cls = if ($deadline2sReached) { 'InFlightPast2sDeadline' } else { 'InFlightWaiting' }
            return (& $make $cls $false $false $false $false $false $true $false 0 $null)
        }
        $shouldCancel = (-not $cancelObserved -and -not $hostExited)
        $safeHb = ($cancelObserved -or $hostExited -or $safeDrain)
        $keepPending = -not ($safeDrain -and $healthyIntel)
        return (& $make 'UnknownInFlightAtSessionDeadline' $false $false $false $shouldCancel $safeHb $keepPending $false 0 $null)
    }

    # 3. Actual completion observed from lower target for THIS verified WRDD request.
    $keepPend = -not $healthyIntel
    # R30 P1-2: A complete reply whose PolicyMode contradicts the admitted ExpectedPolicyMode MUST NEVER be
    # classified as TargetValidWrdd or WrddSemanticValid=true! Safe handback remains independently governed
    # by verified target ownership and lower completion/drain evidence.
    if ($policyModeMismatch) {
        return (& $make 'PolicyModeMismatch' $true $false $compStatusValid $false $targetPdoVerified (-not ($targetPdoVerified -and $healthyIntel)) $false $(if ($compStatusValid) { $compStatus } else { 0 }) $null)
    }
    # R31 P1-2: ALWAYS check CompletionStatusValid BEFORE interpreting CompletionNtStatus!
    if (-not $compStatusValid) {
        return (& $make 'CompletedStatusInvalid' $true $false $false $false $targetPdoVerified (-not ($targetPdoVerified -and $healthyIntel)) $false 0 $null)
    }
    $statusHex = Format-NtStatusHexA1 $compStatus
    if ($statusHex -ceq '0x00000000') {
        # R32 P2-2: Check InformationBytes vs RawOutputLength BEFORE semantic acceptance or normal archiving!
        if (-not $wrddPayloadLengthConsistent) {
            return (& $make 'CompletedPayloadLengthMismatch' $true $false $true $false $targetPdoVerified (-not ($targetPdoVerified -and $healthyIntel)) $false 0 $null)
        }
        $dec = ConvertFrom-AcpiWrddOutputV1 -Bytes $rawBytes
        if ($dec.BiosCandidateAccepted) {
            return (& $make 'TargetValidWrdd' $true $true $true $false $true $keepPend $false 0 $dec)
        } elseif ($dec.WrddStructureValid -and (-not $dec.FoundWifiDomain) -and $dec.Disposition -ceq 'AbsentWifiDomain') {
            return (& $make 'CompletedAbsentWifiDomain' $true $false $true $false $true $keepPend $false 0 $dec)
        } elseif ($dec.WrddStructureValid -and $dec.FoundWifiDomain -and ($dec.Disposition -in @('ValidIso3166UntrustedSource', 'UnassignedOrReservedMcc', 'UnlocatedOrInvalidMcc'))) {
            return (& $make 'CompletedUnresolvedRegulatoryDomain' $true $false $true $false $true $keepPend $false 0 $dec)
        } elseif ($dec.EnvelopeValid -and $dec.Disposition -ceq 'UnknownRevision') {
            return (& $make 'CompletedUnknownWrddFormat' $true $false $true $false $true $keepPend $false 0 $dec)
        } else {
            return (& $make 'CompletedInvalidPayload' $true $false $true $false $true $keepPend $false 0 $dec)
        }
    }
    if ($statusHex -ceq '0x80000005') {
        return (& $make 'CompletedBufferOverflow' $true $false $true $false $true $keepPend $false $compStatus $null)
    }
    if ($statusHex -in @('0xC0000120', '0xC00000B5')) {
        return (& $make 'RequestCancelledOrTimedOut' $false $false $true $false $true $keepPend $false $compStatus $null)
    }
    if ($statusHex -ceq '0xC0000034') {
        return (& $make 'MethodNotInstantiated' $true $false $true $false $true $keepPend $false $compStatus $null)
    }
    if ($statusHex -in @('0xC0000010', '0xC00000BB', '0xC0000022')) {
        $allowB = ($policyMode -eq 1 -and $targetPdoVerified -and $requestFormatted -and $healthyIntel)
        return (& $make 'TargetTransportDenied' $false $false $true $false $true $keepPend $allowB $compStatus $null)
    }
    return (& $make 'CompletedInvalidPayload' $false $false $true $false $true $keepPend $false $compStatus $null)
}

function Save-AcpiA1RawEvidenceExclusive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RunDirectory,
        [Parameter(Mandatory)][string]$SessionId,
        [Parameter(Mandatory)][int]$PolicyMode,
        [Parameter(Mandatory)][uint32]$SeqNo,
        [Parameter(Mandatory)][byte[]]$RawBytes
    )
    $safeSid = ($SessionId -replace '[^A-Za-z0-9_-]', '')
    if ([string]::IsNullOrWhiteSpace($safeSid)) { throw 'Invalid SessionId for raw evidence filename.' }
    $leaf = 'raw-acpi-s{0}-p{1}-seq{2:D3}-WRDD-rev0-fn0.bin' -f $safeSid, $PolicyMode, $SeqNo
    $fullPath = Join-Path ([IO.Path]::GetFullPath($RunDirectory)) $leaf
    $fs = [IO.File]::Open($fullPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        if ($RawBytes.Length -gt 0) { $fs.Write($RawBytes, 0, $RawBytes.Length) }
        $fs.Flush($true)
    } finally { $fs.Dispose() }
    $sha = Get-BytesSha256HexA1 $RawBytes
    return [pscustomobject]@{
        FileName = $leaf; RelativePath = $leaf; FullPath = $fullPath; BytesWritten = $RawBytes.Length
        Sha256 = $sha; CreateNewEnforced = $true
    }
}

function Save-AcpiA1QuarantinedEvidenceExclusive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RunDirectory,
        [Parameter(Mandatory)][string]$SessionId,
        [Parameter(Mandatory)][int]$PolicyMode,
        [Parameter(Mandatory)][uint32]$ExpectedSeqNo,
        [Parameter(Mandatory)][uint32]$ObservedSeqNo,
        [Parameter(Mandatory)][byte[]]$RawBytes,
        [string]$Kind = 'unattributed'
    )
    $safeSid = ($SessionId -replace '[^A-Za-z0-9_-]', '')
    if ([string]::IsNullOrWhiteSpace($safeSid)) { throw 'Invalid SessionId for quarantined evidence filename.' }
    $safeKind = ($Kind -replace '[^A-Za-z0-9_-]', '')
    if ([string]::IsNullOrWhiteSpace($safeKind)) { $safeKind = 'unattributed' }
    $leaf = 'quarantined-{0}-s{1}-p{2}-expseq{3:D3}-obsseq{4:D3}-WRDD.bin' -f $safeKind, $safeSid, $PolicyMode, $ExpectedSeqNo, $ObservedSeqNo
    $fullPath = Join-Path ([IO.Path]::GetFullPath($RunDirectory)) $leaf
    $fs = [IO.File]::Open($fullPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        if ($RawBytes.Length -gt 0) { $fs.Write($RawBytes, 0, $RawBytes.Length) }
        $fs.Flush($true)
    } finally { $fs.Dispose() }
    $sha = Get-BytesSha256HexA1 $RawBytes
    return [pscustomobject]@{
        FileName = $leaf; FullPath = $fullPath; BytesWritten = $RawBytes.Length
        Sha256 = $sha; CreateNewEnforced = $true; Quarantined = $true; AttributedToCurrentRequest = $false
        ExpectedSeqNo = $ExpectedSeqNo; ObservedSeqNo = $ObservedSeqNo
    }
}

function Read-AcpiA1DiagnosticAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$InstanceId,
        [Parameter(Mandatory)][datetime]$StartUtc,
        [Parameter(Mandatory)][datetime]$EndUtc,
        [scriptblock]$AuditFn = $null
    )
    if ($null -ne $AuditFn) { return (& $AuditFn $InstanceId $StartUtc $EndUtc) }
    Assert-NotHermeticProductionBackend 'Read-AcpiA1DiagnosticAudit'
    $from = $StartUtc.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $until = $EndUtc.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $umdfEvents = [System.Collections.Generic.List[object]]::new()
    $pnpEvents = [System.Collections.Generic.List[object]]::new()

    $umdfFilter = "*[System[Provider[@Name='Microsoft-Windows-DriverFrameworks-UserMode'] and (EventID=10110 or EventID=10111 or EventID=10117 or EventID=10121) and TimeCreated[@SystemTime >= '$from' and @SystemTime <= '$until']]]"
    try {
        foreach ($ev in @(Get-WinEvent -LogName 'System' -FilterXPath $umdfFilter -ErrorAction Stop)) {
            $xmlText = $ev.ToXml()
            if ($xmlText -like '*MarcoDropAx101AcpiProbe*' -or $xmlText -like "*$InstanceId*") {
                $umdfEvents.Add([ordered]@{ EventId = $ev.Id; RecordId = $ev.RecordId; Utc = $ev.TimeCreated.ToUniversalTime().ToString('o'); Message = $ev.Message })
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {
            $umdfEvents.Add([ordered]@{ QueryError = $_.Exception.GetBaseException().Message })
        }
    }

    $pnpFilter = "*[System[(Provider[@Name='Microsoft-Windows-Kernel-PnP'] or Provider[@Name='Netwtw14'] or Provider[@Name='WUDFRd']) and Level<=3 and TimeCreated[@SystemTime >= '$from' and @SystemTime <= '$until']]]"
    try {
        foreach ($ev in @(Get-WinEvent -LogName 'System' -FilterXPath $pnpFilter -ErrorAction Stop)) {
            $msg = [string]$ev.Message
            if ($msg -like "*$InstanceId*" -or $msg -like '*MarcoDropAx101AcpiProbe*' -or $ev.ProviderName -in @('Netwtw14', 'WUDFRd')) {
                $pnpEvents.Add([ordered]@{ Provider = $ev.ProviderName; EventId = $ev.Id; RecordId = $ev.RecordId; Level = $ev.LevelDisplayName; Utc = $ev.TimeCreated.ToUniversalTime().ToString('o'); Message = $msg })
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {
            $pnpEvents.Add([ordered]@{ QueryError = $_.Exception.GetBaseException().Message })
        }
    }

    $newDumps = [System.Collections.Generic.List[object]]::new()
    foreach ($dumpDir in @((Join-Path $env:SystemRoot 'LogFiles\WUDF'), (Join-Path $env:ProgramData 'Microsoft\WDF'))) {
        if (Test-Path -LiteralPath $dumpDir -PathType Container) {
            try {
                foreach ($f in @(Get-ChildItem -LiteralPath $dumpDir -Filter '*.mdmp' -File -ErrorAction SilentlyContinue)) {
                    $wt = $f.LastWriteTimeUtc
                    if ($wt -ge $StartUtc.ToUniversalTime().AddSeconds(-2) -and $wt -le $EndUtc.ToUniversalTime().AddSeconds(2)) {
                        $newDumps.Add([ordered]@{ Path = $f.FullName; Length = $f.Length; LastWriteTimeUtc = $wt.ToString('o') })
                    }
                }
            } catch {}
        }
    }

    $nekoSvc = $null
    try {
        $svc = Get-CimInstance Win32_Service -Filter "Name='NekoDropService'" -ErrorAction SilentlyContinue
        if ($null -ne $svc) { $nekoSvc = [ordered]@{ Name = $svc.Name; State = $svc.State; StartMode = $svc.StartMode } }
    } catch {}

    return [pscustomobject]@{
        UmdfEvents = $umdfEvents.ToArray()
        PnpAndWlanEvents = $pnpEvents.ToArray()
        NewWdfMinidumps = $newDumps.ToArray()
        NekoDropServiceSnapshot = $nekoSvc
    }
}

function Invoke-AcpiA1WrddProbeSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PackageDirectory,
        [Parameter(Mandatory)][string]$CertificateFile,
        [Parameter(Mandatory)][string]$ExpectedCertificateSha256,
        [Parameter(Mandatory)][string]$ExpectedCatalogSha256,
        [Parameter(Mandatory)][string]$IntelBaseline,
        [Parameter(Mandatory)][string]$RunDirectory,
        [ValidateSet('AllowNullAndUnknown', 'Default')][string]$ExpectedPolicyMode = 'AllowNullAndUnknown',
        [ValidateRange(1, 15)][int]$OuterSessionDeadlineSeconds = 6,
        [switch]$RunHardwareTest,
        [switch]$ConfirmLegacyDeviceOwnership,
        [hashtable]$TestSeams = $null
    )

    $useSeams = ($null -ne $TestSeams)
    $sandboxStateDir = ''
    if ($useSeams) {
        $sandboxStateDir = Assert-CompleteHermeticA1TestSeams -TestSeams $TestSeams -RunHardwareTest:([bool]$RunHardwareTest)
    }

    $prevHermetic = $script:HermeticTestBackendActive
    $prevSandboxDir = $script:HermeticSandboxStateDirectory
    if ($useSeams) {
        $script:HermeticTestBackendActive = $true
        $script:HermeticSandboxStateDirectory = $sandboxStateDir
    }

    $trialCert = $null
    try {
        $expectedPolicyInt = if ($ExpectedPolicyMode -eq 'AllowNullAndUnknown') { 1 } else { 0 }
        if ($ExpectedCertificateSha256 -notmatch '\A[a-fA-F0-9]{64}\z' -or $ExpectedCatalogSha256 -notmatch '\A[a-fA-F0-9]{64}\z') {
            throw 'ExpectedCertificateSha256 and ExpectedCatalogSha256 must be 64-character hex SHA-256 digests.'
        }

        $trialInf = (Get-Item -LiteralPath (Join-Path $PackageDirectory $script:A1InfFileName) -ErrorAction Stop).FullName
        $trialCat = (Get-Item -LiteralPath (Join-Path $PackageDirectory $script:A1CatFileName) -ErrorAction Stop).FullName
        $trialCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Get-Item -LiteralPath $CertificateFile -ErrorAction Stop).FullName)
        $baselineFullPath = (Get-Item -LiteralPath $IntelBaseline -ErrorAction Stop).FullName
        $savedIntel = [IO.File]::ReadAllText($baselineFullPath, [Text.Encoding]::UTF8) | ConvertFrom-Json

        # 1. Verify signed A-1 package integrity, exact 3-member catalog, and AcpiA1Probe INF section
        $verifiedRaw = & (Join-Path $PSScriptRoot 'Verify-Package.ps1') `
            -PackageDirectory $PackageDirectory -CertificateFile $CertificateFile `
            -ExpectedCertificateSha256 $ExpectedCertificateSha256 -AcpiA1Probe -Json
        if ($LASTEXITCODE -ne 0) { throw ($verifiedRaw -join ' ') }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $trialCat).Hash -ne $ExpectedCatalogSha256) {
            throw 'Catalog SHA-256 differs from ExpectedCatalogSha256.'
        }
        $packageInfo = $verifiedRaw | ConvertFrom-Json
        $driverVersion = [string]$packageInfo.DriverVersion
        if (-not ('MarcoDrop.IntelHandback' -as [type])) {
            Add-Type -Path (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.cs')
        }
        [string]$infVersion = $null
        [string]$infSection = $null
        [MarcoDrop.IntelHandback]::VerifyCandidateInf($trialInf, [ref]$infVersion, [ref]$infSection)
        if ($infVersion -cne $driverVersion -or $infSection -cne 'AcpiA1Probe' -or ($driverVersion -notin $script:A1SupportedDriverVersions)) {
            throw "Expected AcpiA1Probe UMDF 2.33 package ($($script:A1SupportedDriverVersions -join '/')), got version=$driverVersion (INF=$infVersion, section=$infSection)."
        }

        $infContent = [IO.File]::ReadAllText($trialInf)
        $hasAllowNullDirective = ($infContent -match '(?m)^\s*UmdfFileObjectPolicy\s*=\s*AllowNullAndUnknownFileObjects\s*$')
        if ($ExpectedPolicyMode -eq 'AllowNullAndUnknown' -and -not $hasAllowNullDirective) {
            throw 'ExpectedPolicyMode=AllowNullAndUnknown requires UmdfFileObjectPolicy=AllowNullAndUnknownFileObjects in INF.'
        }
        if ($ExpectedPolicyMode -eq 'Default' -and $hasAllowNullDirective) {
            throw 'ExpectedPolicyMode=Default forbids UmdfFileObjectPolicy=AllowNullAndUnknownFileObjects in INF.'
        }

        $expectedHashes = @{}
        foreach ($entry in (Get-ChildItem -LiteralPath (Split-Path -LiteralPath $trialInf) -File -ErrorAction Stop)) {
            $expectedHashes[$entry.Name] = (Get-FileHash -Algorithm SHA256 -LiteralPath $entry.FullName -ErrorAction Stop).Hash
        }

        # 2. Verify ACL hardening on RunDirectory
        $aclInspector = if ($useSeams) { $TestSeams['AclInspectorFn'] } else { $null }
        $aclCheck = Test-RunDirectoryAclHardened -Path $RunDirectory -AclInspectorFn $aclInspector
        if ($RunHardwareTest -and -not $aclCheck.Hardened) {
            throw ("Refusing live A-1 hardware probe because RunDirectory '$RunDirectory' is not ACL-hardened (SYSTEM/Administrators only): " + ($aclCheck.Violations -join '; '))
        }
        if (-not (Test-Path -LiteralPath $RunDirectory -PathType Container)) {
            throw "RunDirectory '$RunDirectory' does not exist."
        }
        $runDirFull = (Get-Item -LiteralPath $RunDirectory -ErrorAction Stop).FullName

        # 3. Environment & Intel baseline verification
        $envState = if ($useSeams) { & $TestSeams['GetEnvironmentFn'] } else { Get-Ax101Environment }
        if (-not $envState.SecureBoot -or @($envState.Conflicts).Count -gt 0 -or @($envState.UnidentifiedProcesses).Count -gt 0) {
            throw 'Secure Boot and an idle nekodrop environment are required.'
        }

        $getHandbackDev = if ($useSeams) { $TestSeams['GetHandbackDeviceFn'] } else { { Get-HandbackDevice } }
        $testBaseline = if ($useSeams) { $TestSeams['TestHandbackBaselineFn'] } else { { param($b, $d) Test-HandbackBaseline $b $d } }
        $getWireless = if ($useSeams) { $TestSeams['GetWirelessStatusFn'] } else { { param($s) Get-IntelWirelessStatus $s } }
        $verifyIntelCand = if ($useSeams) { $TestSeams['VerifyIntelCandidateFn'] } else {
            { param($s) [MarcoDrop.IntelHandback]::SelectIntel($s.InstanceId, $s.Inf, $s.Provider, $s.Version, $s.Section, $s.Model, $false, $null) }
        }

        $activeIntel = & $getHandbackDev
        if ($activeIntel.Owner -ne 'Intel' -or -not $activeIntel.Healthy) {
            throw 'Intel Netwtw14 is not active and healthy.'
        }
        & $testBaseline $savedIntel $activeIntel
        if ((& $verifyIntelCand $savedIntel) -ne 'CandidateVerified') {
            throw 'Intel recovery candidate could not be verified.'
        }
        $wirelessBefore = & $getWireless $savedIntel

        $sessionId = if ($useSeams -and $TestSeams.ContainsKey('SessionId') -and -not [string]::IsNullOrWhiteSpace([string]$TestSeams.SessionId)) {
            [string]$TestSeams.SessionId
        } else {
            [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        }

        if (-not $RunHardwareTest) {
            $preflight = [ordered]@{
                Scope = "Read-only preflight for Candidate A-1 UMDF 2.33 WRDD probe ($driverVersion, $ExpectedPolicyMode)"
                Mode = 'Preflight'
                SessionId = $sessionId
                Utc = [datetime]::UtcNow.ToString('o')
                CanAuthorizeTx = $false
                HardwareBound = $false
                Parameters = [ordered]@{
                    PackageDirectory = [IO.Path]::GetFullPath($PackageDirectory)
                    CertificateFile = [IO.Path]::GetFullPath($CertificateFile)
                    ExpectedCertificateSha256 = $ExpectedCertificateSha256
                    ExpectedCatalogSha256 = $ExpectedCatalogSha256
                    IntelBaseline = $baselineFullPath
                    RunDirectory = $runDirFull
                    ExpectedPolicyMode = $ExpectedPolicyMode
                    OuterSessionDeadlineSeconds = $OuterSessionDeadlineSeconds
                    RunHardwareTest = $false
                }
                Package = $packageInfo
                CatalogSha256 = $ExpectedCatalogSha256
                ExpectedPolicyMode = $ExpectedPolicyMode
                ExpectedPolicyModeValue = $expectedPolicyInt
                InfAllowNullDirectivePresent = $hasAllowNullDirective
                RunDirectoryAclCheck = $aclCheck
                Environment = $envState
                IntelBefore = $activeIntel
                WirelessBefore = $wirelessBefore
            }
            $preflightPath = Join-Path $runDirFull "a1-preflight-$sessionId.json"
            $pFs = [IO.File]::Open($preflightPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
            try {
                $pBytes = [Text.Encoding]::UTF8.GetBytes(($preflight | ConvertTo-Json -Depth 7))
                $pFs.Write($pBytes, 0, $pBytes.Length)
                $pFs.Flush($true)
            } finally { $pFs.Dispose() }
            return [pscustomobject]@{
                Mode = 'Preflight'
                ReportPath = $preflightPath
                Report = $preflight
            }
        }

        # 4. Live/simulated hardware guards
        $isAdmin = if ($useSeams -and $TestSeams.ContainsKey('IsAdminOverride')) {
            [bool]$TestSeams['IsAdminOverride']
        } else {
            ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        if (-not $isAdmin) { throw 'An elevated Administrator shell is required for -RunHardwareTest.' }
        if (-not $wirelessBefore.WiredUp -or -not $wirelessBefore.WlanDriverResponding) {
            throw 'Wired Ethernet fallback and healthy WLAN response are required before binding AX101.'
        }
        if (-not $useSeams) {
            Initialize-ProbeStoreApi
            Initialize-AcpiA1Client
        }

        $readPropsFn = if ($useSeams) { $TestSeams['ReadDevicePropsFn'] } else { $null }
        $inspectStoreFn = if ($useSeams) { $TestSeams['InspectStoreInfFn'] } else { $null }
        $certStoreAdapter = if ($useSeams) { $TestSeams['CertStoreAdapter'] } else { $null }
        $isPidAliveFn = if ($useSeams) { $TestSeams['IsPidAliveFn'] } else { $null }
        $stageFn = if ($useSeams) { $TestSeams['StagePackageFn'] } else { $null }
        $removePkgFn = if ($useSeams) { $TestSeams['RemovePackageFn'] } else { $null }
        $selectIdFn = if ($useSeams) { $TestSeams['SelectIdentityFn'] } else { $null }
        $waitIfaceFn = if ($useSeams) { $TestSeams['WaitInterfaceReadyFn'] } else { $null }
        $ioctlFn = if ($useSeams) { $TestSeams['InvokeIoctlFn'] } else { $null }
        $handbackFn = if ($useSeams) { $TestSeams['SelectIntelAfterProbeFn'] } else { $null }
        $finishTrialFn = if ($useSeams) { $TestSeams['FinishIdentityTrialFn'] } else { $null }
        $diagAuditFn = if ($useSeams) { $TestSeams['DiagnosticAuditFn'] } else { $null }
        $authCallbackFn = if ($useSeams) { $TestSeams['AuthorizeHandbackFn'] } else { $null }
        $beforePreSubmitFn = if ($useSeams -and $TestSeams.ContainsKey('BeforePreSubmitPersistFn')) { $TestSeams['BeforePreSubmitPersistFn'] } else { $null }
        $afterPreSubmitFn = if ($useSeams -and $TestSeams.ContainsKey('AfterPreSubmitPersistFn')) { $TestSeams['AfterPreSubmitPersistFn'] } else { $null }
        $openBoundHandleFn = if ($useSeams -and $TestSeams.ContainsKey('OpenBoundHandleFn')) { $TestSeams['OpenBoundHandleFn'] } else { $null }
        $requeryBoundHandleFn = if ($useSeams -and $TestSeams.ContainsKey('RequeryBoundHandleIdentityFn')) { $TestSeams['RequeryBoundHandleIdentityFn'] } else { $null }
        $closeBoundHandleFn = if ($useSeams -and $TestSeams.ContainsKey('CloseBoundHandleFn')) { $TestSeams['CloseBoundHandleFn'] } else { $null }
        $beforeIdentityQueryFn = if ($useSeams -and $TestSeams.ContainsKey('BeforeIdentityQueryFn')) { $TestSeams['BeforeIdentityQueryFn'] } else { $null }
        $nativeTransport = if ($useSeams -and $TestSeams.ContainsKey('AcpiA1NativeTransport')) { $TestSeams['AcpiA1NativeTransport'] } else { $null }
        $enableReadyPollingInSeams = if ($useSeams -and $TestSeams.ContainsKey('EnableReadyPollingInSeams')) { [bool]$TestSeams['EnableReadyPollingInSeams'] } else { $false }
        $readyPollDeadlineSec = if ($useSeams -and $TestSeams.ContainsKey('ReadyPollDeadlineSeconds') -and $null -ne $TestSeams['ReadyPollDeadlineSeconds']) { [double]$TestSeams['ReadyPollDeadlineSeconds'] } else { 8.0 }
        $readyPollIntervalMs = if ($useSeams -and $TestSeams.ContainsKey('ReadyPollIntervalMs') -and $null -ne $TestSeams['ReadyPollIntervalMs']) { [int]$TestSeams['ReadyPollIntervalMs'] } else { 150 }
        $stateDirOverride = if ($useSeams) { $sandboxStateDir } else { '' }
        $bypassStoreCheck = $false
        $drainConfirmedOverride = if ($useSeams -and $TestSeams.ContainsKey('SafeRemoveOrDrainConfirmed')) { [bool]$TestSeams['SafeRemoveOrDrainConfirmed'] } else { $false }
        $simulateCrashAfterSubmit = if ($useSeams -and $TestSeams.ContainsKey('SimulateParentCrashAfterSubmit')) { [bool]$TestSeams['SimulateParentCrashAfterSubmit'] } else { $false }

        $runStartUtc = [datetime]::UtcNow
        $initialProps = if ($null -ne $readPropsFn) { & $readPropsFn ([string]$savedIntel.InstanceId) } else { Read-ProbeProperties ([string]$savedIntel.InstanceId) }

        $addedCertificates = [System.Collections.Generic.List[object]]::new()
        $removedCertificates = @()
        $sessionErrors = [System.Collections.Generic.List[string]]::new()
        $recoveryErrors = [System.Collections.Generic.List[string]]::new()
        $cleanupErrors = [System.Collections.Generic.List[string]]::new()
        $handbackAuthorizationLog = [System.Collections.Generic.List[object]]::new()

        $published = $null; $pkgIdStr = ''
        $addedPackage = $false; $removedDriverStorePackage = $false; $packageCleanupResolved = $false
        $watchdogHandle = $null; $watchdogRevoked = $false
        $bindAttempted = $false; $bindingOwnershipConflict = $false; $bindingEvidenceCheck = $null
        $firstBoundPnpObservation = $null; $preInterfaceWaitVerify = $null; $bindingPersistenceTrace = $null
        $interfaceWaitCallsCount = 0; $interfaceNotReadyFlag = $false
        $boundHandle = $null; $boundHandleIdentity = $null; $boundHandleClosed = $false
        $boundHandlesOpenedCount = 0; $identityQueryCallsCount = 0; $interfaceReEnumerationsAfterReady = 0
        $identityQuerySubmitted = $false; $identityQueryCompleted = $false
        $identityQueryCancelAttempted = $false; $identityQueryCancelCompleted = $false
        $identityQueryUnknownInFlight = $false; $identityQueryFormatInvalid = $false
        $identityQueryCompletedCount = 0; $identityQueryCancelAttemptsCount = 0; $identityQueryCancelConfirmedCount = 0
        $identityQueryLastWin32Error = 0; $identityQueryLastBytesReturned = [uint32]0; $identityQueryLastFailureReason = $null
        $identityQueryStartUtc = $null
        $preSubmitTargetReVerification = $null; $preDispatchTargetReVerification = $null
        $boundPdoName = ''; $targetInstanceMatched = $false; $targetPdoVerified = $false
        $targetPdoConflict = $false; $targetEpochConflict = $false
        $targetConflictPhase = $null; $targetConflictReason = $null
        $readyEvidenceMissing = $false; $readyEvidenceMissingReason = $null
        $preQueryPersistenceFailed = $false; $lastPreQueryVerify = $null
        $rawEvidenceArchiveError = $null
        $a1RunBox = [pscustomobject]@{
            TargetPdoConflict = $false
            TargetEpochConflict = $false
            TargetConflictPhase = $null
            TargetConflictReason = $null
            TargetOwnershipVerdict = 'ConfirmedSameTarget'
            PendingVerdictOperationKind = $null
            PendingVerdictOperationSequence = 0
            PendingVerdictOperationPhase = $null
            ConfirmedVerdictOperationKind = 'BindPreInterface'
            ConfirmedVerdictOperationSequence = 0
            LivePnpReadSequence = 0
            LivePnpReadPhase = $null
            PreReadRefusalAbortedBeforeObservation = $false
            PreReadRefusalPhase = $null
            PreReadRefusalSequence = 0
            ExpectedDriverVersion = $driverVersion
            ObservedDriverVersion = $null
            ObservedHardwareIds = @()
            ObservedDriverProvider = $null
            ObservedHealthPhase = $null
            ObservedHealthy = $null
            ObservedHealthSource = $null
            ObservedProblemCode = $null
            ObservedDevNodeStatus = $null
            ObservedDevNodeStatusHex = $null
            ObservedHealthHistory = [System.Collections.Generic.List[object]]::new()
            ObservedPnpDiagnostics = [System.Collections.Generic.List[object]]::new()
            ExpectedPolicyMode = $expectedPolicyInt
            ObservedPolicyMode = $null
            PolicyModeMismatch = $false
            ZeroTxInvariantViolated = $false
            ReadyEvidenceMissing = $false
            ReadyEvidenceMissingReason = $null
            ConflictPersistenceError = $null
            ConflictTombstonePaths = @()
            OuterBudgetExpiredBeforeDispatch = $false
            WrddTransportMethodEntered = $false
            TransportMethodEnteredNotSent = $false
            WrddUpperDispatchState = 'ConfirmedNotSent'
            WrddUpperTransportEntryObserved = $false
            WrddUpperTerminalState = 'NotDispatched'
            WrddUpperTerminalWin32Error = 0
            OuterCancelOutcome = 'NotRequested'
            OuterRequestOutcome = 'NotDispatched'
            OuterIoIncomplete996 = $false
            DeadlineMonitorArmed = $false
            DeadlineMonitorTriggered = $false
            DeadlineMonitorElapsedMs = 0L
            CancelInitiatedDuringSubmit = $false
            CancelIoExAttempts = 0
            CancelIoExWin32Error = 0
            LateSynchronousCompletionAfterDeadline = $false
            EventHandleRetainedInFlight = $false
            InFlightLeaseId = 0L
            WrddLowerDispatchState = 'ConfirmedNotForwarded'
            ExpectedWrddSeqNo = [uint32]1
            ObservedWrddSeqNo = $null
            WrddReplyOperationMatched = $true
            WrddReplyOperationMismatchReason = $null
            WrddReplyFlagsConsistent = $true
            WrddReplyFlagsContradictionReason = $null
            WrddPayloadLengthConsistent = $true
            WrddPayloadLengthMismatchReason = $null
            ReplyRecordSha256 = $null
            QuarantinedEvidenceFile = $null
            PreTransportCommitFailed = $false
            PreTransportCommitError = $null
            WrddPreTransportVerification = $null
            LivePnpPreReadVerification = $null
            Q4VerdictCommitted = $false
        }
        $preSubmitCommittedOnDisk = $false; $hostPreSubmitIntentsCount = 0; $wrddUpperIoctlSentCount = 0
        $ioctlSubmitted = $false; $ioctlSubmitsCount = 0; $preSubmitPersistenceFailed = $false; $preSubmitVerify = $null
        $localSetupFailedFlag = $false; $frameworkRejectFlag = $false; $hostOrDriverExitedFlag = $false
        $ioctlRawResult = $null; $parsedRecord = $null; $rawEvidenceFile = $null; $interfacePath = $null
        $preHandbackDecision = $null; $decision = $null
        $handbackAuth = $null; $handbackNativeResult = $null; $handbackInstallApplied = $false; $handbackInstallsCount = 0
        $postHandbackError = $null; $intelRestored = $false; $intelAfter = $null; $wirelessAfter = $null; $wlanTimedOut = $false
        $preCleanupIntelConfirmed = $false; $preCleanupHealthReason = 'NotApplicableNeverBound'; $preCleanupWlanResponding = $false
        $abortedSimulatedCrash = $false

        $timeline = [ordered]@{
            SessionStartUtc = $runStartUtc.ToString('o')
            BindCompletedUtc = $null
            IdentityQueryStartUtc = $null
            InterfaceReadyUtc = $null
            IoctlSendStartUtc = $null
            OuterBudgetStartUtc = $null
            OuterBudgetTotalMs = [int]($OuterSessionDeadlineSeconds * 1000)
            OuterBudgetElapsedBeforeDispatchMs = $null
            OuterBudgetRemainingBeforeDispatchMs = $null
            OuterBudgetEffectiveTimeoutMs = $null
            OuterBudgetExpiredBeforeDispatch = $false
            SubmitDurationMs = $null
            DispatchPermitGranted = $false
            DispatchDecisionOrder = 'NotEvaluated'
            DispatchDecisionElapsedMs = $null
            DeadlineMonitorArmed = $false
            DeadlineMonitorTriggered = $false
            DeadlineMonitorElapsedMs = $null
            CancelInitiatedDuringSubmit = $false
            CancelIoExAttempts = 0
            CancelIoExWin32Error = $null
            CancelOutcome = 'NotRequested'
            OuterRequestOutcome = 'NotDispatched'
            LateSynchronousCompletionAfterDeadline = $false
            OuterIoIncomplete996 = $false
            FirstWaitTimeoutMs = $null
            FirstWaitSkippedExpiredAfterSubmit = $false
            FirstWaitResult = $null
            FirstWaitFailed = $false
            FirstWaitWin32Error = $null
            CancelTriggerElapsedMs = $null
            CancelWaitResult = $null
            PinnedResourcesHeldInFlight = $false
            EventHandleRetainedInFlight = $false
            InFlightLeaseId = 0L
            BlockingGetOverlappedWaitUsed = $false
            WrddDispatchAttemptUtc = $null
            DriverDeadline2sMs = 2000
            DriverDeadline2sUtc = $null
            Deadline2sUtc = $null
            OuterDeadline6sUtc = $null
            CancelAttemptedUtc = $null
            CancelCompletedUtc = $null
            OuterRequestCompletedUtc = $null
            HandbackStartUtc = $null
            HandbackCompletedUtc = $null
            HostCleanupStartUtc = $null
            HostCleanupCompletedUtc = $null
            HostCleanupDurationMs = $null
        }

        $resolveOuterCancelAndComp = {
            if ($null -eq $ioctlRawResult) {
                return [pscustomobject]@{
                    OuterCancelAttempted = $false; OuterCancelCallSucceeded = $false
                    OuterCancelCompleted = $false; OuterRequestCompleted = $false
                    OuterIoIncomplete996 = $false; CancelOutcome = 'NotRequested'; OuterRequestOutcome = 'NotDispatched'
                }
            }
            $att = [bool]$ioctlRawResult.CancelIoExAttempted
            $callOk = [bool]$ioctlRawResult.CancelIoExSucceeded
            $w32 = [int]$ioctlRawResult.Win32Error
            $is996 = (((Test-HasProp $ioctlRawResult 'OuterIoIncomplete996') -and [bool]$ioctlRawResult.OuterIoIncomplete996) -or ($w32 -eq 996 -and (-not [bool]$ioctlRawResult.Completed)))
            $waitTimedOut = ($w32 -eq 1460 -or $is996)
            $cancelDone = if ((Test-HasProp $ioctlRawResult 'OuterCancelCompleted') -and $null -ne $ioctlRawResult.OuterCancelCompleted) {
                ($att -and $callOk -and [bool]$ioctlRawResult.OuterCancelCompleted -and (-not $waitTimedOut))
            } else {
                ($att -and $callOk -and (-not $waitTimedOut) -and ($w32 -eq 995))
            }
            $outerReqDone = if ((Test-HasProp $ioctlRawResult 'OuterRequestCompleted') -and $null -ne $ioctlRawResult.OuterRequestCompleted) {
                ([bool]$ioctlRawResult.OuterRequestCompleted -and (-not $waitTimedOut))
            } else {
                (([bool]$ioctlRawResult.Completed -or $cancelDone) -and (-not $waitTimedOut))
            }
            $cOut = if ((Test-HasProp $ioctlRawResult 'CancelOutcome') -and -not [string]::IsNullOrWhiteSpace([string]$ioctlRawResult.CancelOutcome)) {
                [string]$ioctlRawResult.CancelOutcome
            } elseif (-not $att) {
                'NotRequested'
            } elseif ($cancelDone) {
                'CancelConfirmedAborted995'
            } elseif ([bool]$ioctlRawResult.Completed) {
                if ($callOk) { 'CancelRacedWithNormalCompletion' } else { 'CancelFailedOrNotFoundRequestCompleted' }
            } else {
                if ($callOk) { 'CancelAttemptedUnconfirmed' } else { 'CancelFailedUnconfirmed' }
            }
            $rOut = if ((Test-HasProp $ioctlRawResult 'OuterRequestOutcome') -and -not [string]::IsNullOrWhiteSpace([string]$ioctlRawResult.OuterRequestOutcome)) {
                [string]$ioctlRawResult.OuterRequestOutcome
            } elseif ($is996) {
                'IoIncomplete996StillInFlight'
            } elseif (-not $outerReqDone) {
                'StillInFlightUnconfirmed'
            } elseif ([bool]$ioctlRawResult.Completed) {
                if ([uint32]$ioctlRawResult.BytesReturned -gt 0) { 'CompletedWithPayload' } else { 'CompletedZeroBytes' }
            } elseif ($w32 -eq 995) {
                'Aborted995'
            } else {
                "FailedWin32_$w32"
            }
            return [pscustomobject]@{
                OuterCancelAttempted = $att
                OuterCancelCallSucceeded = $callOk
                OuterCancelCompleted = $cancelDone
                OuterRequestCompleted = $outerReqDone
                OuterIoIncomplete996 = $is996
                CancelOutcome = $cOut
                OuterRequestOutcome = $rOut
            }
        }

        $idq = [pscustomobject]@{
            Sequence = 0
            InFlightSequence = 0
            CompletedSequence = 0
            Phase = $null
            Verdict = $null
            Submitted = $false
            Completed = $false
            CancelAttempted = $false
            CancelCompleted = $false
            UnknownInFlight = $false
            FormatInvalid = $false
            HandlesOpened = 0
            Attempts = 0
            CompletedCount = 0
            CancelAttempts = 0
            CancelConfirmed = 0
            LastWin32Error = 0
            LastBytesReturned = [uint32]0
            LastFailureReason = $null
            StartUtc = $null
        }
        $recordIdentityQueryInfo = {
            param($InfoObj)
            if ($null -eq $InfoObj) { return }
            $sub = if (Test-HasProp $InfoObj 'QuerySubmitted') { [bool]$InfoObj.QuerySubmitted } else { $true }
            $w32 = if (Test-HasProp $InfoObj 'Win32Error') { [int]$InfoObj.Win32Error } else { 0 }
            $succ = if (Test-HasProp $InfoObj 'Succeeded') { [bool]$InfoObj.Succeeded } else { $false }
            $unk = if (Test-HasProp $InfoObj 'UnknownInFlight') { [bool]$InfoObj.UnknownInFlight } else { ((-not $succ) -and ($w32 -eq 1460)) }
            $comp = if (Test-HasProp $InfoObj 'QueryCompleted') { [bool]$InfoObj.QueryCompleted } else { (-not $unk) }
            $cAtt = if (Test-HasProp $InfoObj 'CancelAttempted') { [bool]$InfoObj.CancelAttempted } else { $false }
            $cDone = if (Test-HasProp $InfoObj 'CancelCompleted') { [bool]$InfoObj.CancelCompleted } else { $false }
            $fmtBad = if (Test-HasProp $InfoObj 'FormatInvalid') { [bool]$InfoObj.FormatInvalid } else { $false }
            $bytesRet = if (Test-HasProp $InfoObj 'BytesReturned') { [uint32]$InfoObj.BytesReturned } else { [uint32]0 }
            $failR = if ((Test-HasProp $InfoObj 'FailureReason') -and -not [string]::IsNullOrWhiteSpace([string]$InfoObj.FailureReason)) { [string]$InfoObj.FailureReason } else { $null }
            if ($sub) {
                $idq.Submitted = $true
                $idq.Attempts++
            }
            if ($comp) { $idq.CompletedCount++ }
            if ($cAtt) { $idq.CancelAttempted = $true; $idq.CancelAttempts++ }
            if ($cDone) { $idq.CancelCompleted = $true; $idq.CancelConfirmed++ }
            if ($unk -or ($sub -and (-not $comp))) {
                $idq.UnknownInFlight = $true
                $idq.Completed = $false
            } elseif ($comp) {
                $idq.UnknownInFlight = $false
                $idq.Completed = $true
            }
            if ($fmtBad) { $idq.FormatInvalid = $true }
            $idq.LastWin32Error = $w32
            $idq.LastBytesReturned = $bytesRet
            if ($null -ne $failR) { $idq.LastFailureReason = $failR }
        }

        $buildA1State = {
            param([bool]$IntelHealth = $false, [bool]$ArmIoctlSubmitted = $false, [nullable[int64]]$ArrivalFtOverride = $null, [string]$PdoOverride = '')
            $effSubmitted = if (([bool]$a1RunBox.OuterBudgetExpiredBeforeDispatch -or [bool]$a1RunBox.TransportMethodEnteredNotSent) -and (-not $ioctlSubmitted) -and (-not $ArmIoctlSubmitted)) {
                $false
            } else {
                ($preSubmitCommittedOnDisk -or $ioctlSubmitted -or $ArmIoctlSubmitted)
            }
            $effPreSubmitIntents = if ($hostPreSubmitIntentsCount -gt 0 -or $ArmIoctlSubmitted) { 1 } else { 0 }
            $effPdoConflict = ($targetPdoConflict -or $targetEpochConflict -or $a1RunBox.TargetPdoConflict -or $a1RunBox.TargetEpochConflict)
            $effConflictPhase = if (-not [string]::IsNullOrWhiteSpace([string]$a1RunBox.TargetConflictPhase)) { $a1RunBox.TargetConflictPhase } else { $targetConflictPhase }
            $effConflictReason = if (-not [string]::IsNullOrWhiteSpace([string]$a1RunBox.TargetConflictReason)) { $a1RunBox.TargetConflictReason } else { $targetConflictReason }
            $effMissReason = if (-not [string]::IsNullOrWhiteSpace([string]$a1RunBox.ReadyEvidenceMissingReason)) { $a1RunBox.ReadyEvidenceMissingReason } else { $readyEvidenceMissingReason }
            # P1-4, R31 P1-2, R32 P1-2 & R33 P1-1: Neither a conflicting-PDO reply, an unattributed wrong-seq/wrong-op reply,
            # NOR a reply with contradictory 5-bit submission/rejection/completion/status-valid flags can EVER prove
            # lower completion, framework rejection, local setup failure, or safe drain for seq=1!
            $replyFlagsOkNow = [bool]$a1RunBox.WrddReplyFlagsConsistent
            $replyAttributed = ($null -ne $parsedRecord -and $targetPdoVerified -and (-not $effPdoConflict) -and [bool]$a1RunBox.WrddReplyOperationMatched -and $replyFlagsOkNow)
            $lowerComp = ($replyAttributed -and [bool]$parsedRecord.RequestFormatted -and [bool]$parsedRecord.RequestSubmitted -and (-not [bool]$parsedRecord.FrameworkRejectedBeforeForward) -and [bool]$parsedRecord.ActualCompletionObserved)
            $lowerFwRej = ($frameworkRejectFlag -or ($replyAttributed -and [bool]$parsedRecord.RequestFormatted -and (-not [bool]$parsedRecord.RequestSubmitted) -and [bool]$parsedRecord.FrameworkRejectedBeforeForward -and (-not [bool]$parsedRecord.ActualCompletionObserved) -and (-not [bool]$parsedRecord.CompletionStatusValid)))
            $localFail = ($localSetupFailedFlag -or ($replyAttributed -and (-not [bool]$parsedRecord.RequestFormatted) -and (-not [bool]$parsedRecord.RequestSubmitted) -and (-not [bool]$parsedRecord.FrameworkRejectedBeforeForward) -and (-not [bool]$parsedRecord.ActualCompletionObserved) -and (-not [bool]$parsedRecord.CompletionStatusValid)))
            $drainDone = ((-not $effPdoConflict) -and (-not $idq.UnknownInFlight) -and ($idq.InFlightSequence -eq 0) -and $replyFlagsOkNow -and ($drainConfirmedOverride -or $lowerComp -or $lowerFwRej -or $localFail))
            $oc = & $resolveOuterCancelAndComp
            $outer6s = ($null -ne $ioctlRawResult -and [bool]$ioctlRawResult.OuterDeadlineReached)
            $effPdoState = if (-not [string]::IsNullOrWhiteSpace($PdoOverride)) { $PdoOverride } else { $boundPdoName }
            $effArrState = if ($null -ne $ArrivalFtOverride) { [int64]$ArrivalFtOverride } elseif ($null -ne $bindingEvidenceCheck) { $bindingEvidenceCheck.BoundArrivalFileTimeUtc } else { $null }
            $effTargetVerdict = if ($effPdoConflict) { 'ConfirmedConflict' } else { [string]$a1RunBox.TargetOwnershipVerdict }
            return [ordered]@{
                SessionId = $sessionId
                RequestGeneration = 1
                TargetInstanceId = [string]$savedIntel.InstanceId
                PublishedInf = $published
                ExpectedDriverVersion = $driverVersion
                ObservedDriverVersion = $a1RunBox.ObservedDriverVersion
                ObservedHardwareIds = @($a1RunBox.ObservedHardwareIds)
                ObservedDriverProvider = $a1RunBox.ObservedDriverProvider
                ObservedHealthPhase = $a1RunBox.ObservedHealthPhase
                ObservedHealthy = $a1RunBox.ObservedHealthy
                ObservedHealthSource = $a1RunBox.ObservedHealthSource
                ObservedProblemCode = $a1RunBox.ObservedProblemCode
                ObservedDevNodeStatus = $a1RunBox.ObservedDevNodeStatus
                ObservedDevNodeStatusHex = $a1RunBox.ObservedDevNodeStatusHex
                ExpectedPolicyMode = $expectedPolicyInt
                ObservedPolicyMode = $a1RunBox.ObservedPolicyMode
                PolicyModeMismatch = [bool]$a1RunBox.PolicyModeMismatch
                ZeroTxInvariantViolated = [bool]$a1RunBox.ZeroTxInvariantViolated
                TargetPdoName = $effPdoState
                TargetPdoVerified = ($targetPdoVerified -and (-not $effPdoConflict))
                TargetPdoConflict = $effPdoConflict
                TargetEpochConflict = $effPdoConflict
                TargetOwnershipVerdict = $effTargetVerdict
                PendingVerdictOperationKind = if ($effTargetVerdict -ceq 'PendingVerdict') { $a1RunBox.PendingVerdictOperationKind } else { $null }
                PendingVerdictOperationSequence = if ($effTargetVerdict -ceq 'PendingVerdict') { [int]$a1RunBox.PendingVerdictOperationSequence } else { 0 }
                PendingVerdictOperationPhase = if ($effTargetVerdict -ceq 'PendingVerdict') { $a1RunBox.PendingVerdictOperationPhase } else { $null }
                ConfirmedVerdictOperationKind = $a1RunBox.ConfirmedVerdictOperationKind
                ConfirmedVerdictOperationSequence = [int]$a1RunBox.ConfirmedVerdictOperationSequence
                LivePnpReadSequence = [int]$a1RunBox.LivePnpReadSequence
                LivePnpReadPhase = $a1RunBox.LivePnpReadPhase
                PreReadRefusalAbortedBeforeObservation = [bool]$a1RunBox.PreReadRefusalAbortedBeforeObservation
                PreReadRefusalPhase = $a1RunBox.PreReadRefusalPhase
                PreReadRefusalSequence = [int]$a1RunBox.PreReadRefusalSequence
                TargetConflictPhase = $effConflictPhase
                TargetConflictReason = $effConflictReason
                MissingEvidenceReason = $effMissReason
                RawEvidenceArchiveError = $rawEvidenceArchiveError
                ConflictPersistenceError = $a1RunBox.ConflictPersistenceError
                ConflictTombstonePersisted = (@($a1RunBox.ConflictTombstonePaths).Count -gt 0)
                PreTransportCommitFailed = [bool]$a1RunBox.PreTransportCommitFailed
                PreTransportCommitError = $a1RunBox.PreTransportCommitError
                OuterBudgetExpiredBeforeDispatch = [bool]$a1RunBox.OuterBudgetExpiredBeforeDispatch
                ReplyPdoName = if ($null -ne $parsedRecord) { [string]$parsedRecord.PdoNameAscii } else { $null }
                ReplyRecordParsed = ($null -ne $parsedRecord)
                ReplyRecordSha256 = $a1RunBox.ReplyRecordSha256
                ReplyRequestFormatted = if ($null -ne $parsedRecord) { [bool]$parsedRecord.RequestFormatted } else { $null }
                ReplyRequestSubmitted = if ($null -ne $parsedRecord) { [bool]$parsedRecord.RequestSubmitted } else { $null }
                ReplyFrameworkRejectedBeforeForward = if ($null -ne $parsedRecord) { [bool]$parsedRecord.FrameworkRejectedBeforeForward } else { $null }
                ReplyActualCompletionObserved = if ($null -ne $parsedRecord) { [bool]$parsedRecord.ActualCompletionObserved } else { $null }
                ReplyCompletionStatusValid = if ($null -ne $parsedRecord) { [bool]$parsedRecord.CompletionStatusValid } else { $null }
                ExpectedWrddSeqNo = [uint32]$a1RunBox.ExpectedWrddSeqNo
                ObservedWrddSeqNo = $a1RunBox.ObservedWrddSeqNo
                WrddReplyOperationMatched = [bool]$a1RunBox.WrddReplyOperationMatched
                WrddReplyOperationMismatchReason = $a1RunBox.WrddReplyOperationMismatchReason
                WrddReplyFlagsConsistent = [bool]$a1RunBox.WrddReplyFlagsConsistent
                WrddReplyFlagsContradictionReason = $a1RunBox.WrddReplyFlagsContradictionReason
                WrddPayloadLengthConsistent = [bool]$a1RunBox.WrddPayloadLengthConsistent
                WrddPayloadLengthMismatchReason = $a1RunBox.WrddPayloadLengthMismatchReason
                QuarantinedEvidenceFile = if ($null -ne $a1RunBox.QuarantinedEvidenceFile) { [string]$a1RunBox.QuarantinedEvidenceFile.FileName } else { $null }
                BoundArrivalFileTimeUtc = $effArrState
                BoundHandlePnpEpoch = if ($null -ne $boundHandleIdentity) { [uint32]$boundHandleIdentity.PnpEpoch } else { $null }
                BoundHandleDeviceToken = if ($null -ne $boundHandleIdentity) { [uint64]$boundHandleIdentity.DeviceInstanceToken } else { $null }
                BoundHandleArrivalToken = if ($null -ne $boundHandleIdentity) { [uint64]$boundHandleIdentity.ArrivalEpochToken } else { $null }
                BoundHandleInterfacePath = if (-not [string]::IsNullOrWhiteSpace($interfacePath)) { [string]$interfacePath } else { $null }
                InterfaceNotReadyBeforeSubmit = $interfaceNotReadyFlag
                IdentityQuerySequence = [int]$idq.Sequence
                IdentityQueryInFlightSequence = [int]$idq.InFlightSequence
                IdentityQueryCompletedSequence = [int]$idq.CompletedSequence
                IdentityQueryPhase = $idq.Phase
                IdentityQueryVerdict = $idq.Verdict
                IdentityQueryHandlesOpened = [int]$idq.HandlesOpened
                IdentityQueryAttempts = [int]$idq.Attempts
                IdentityQuerySubmitted = [bool]$idq.Submitted
                IdentityQueryCompleted = [bool]$idq.Completed
                IdentityQueryCompletedCount = [int]$idq.CompletedCount
                IdentityQueryCancelAttempted = [bool]$idq.CancelAttempted
                IdentityQueryCancelCompleted = [bool]$idq.CancelCompleted
                IdentityQueryUnknownInFlight = [bool]$idq.UnknownInFlight
                IdentityQueryFormatInvalid = [bool]$idq.FormatInvalid
                IdentityQueryLastWin32Error = [int]$idq.LastWin32Error
                IdentityQueryLastBytesReturned = [uint32]$idq.LastBytesReturned
                IdentityQueryLastFailureReason = $idq.LastFailureReason
                IdentityQueryStartUtc = $idq.StartUtc
                HostPreSubmitIntents = [int]$effPreSubmitIntents
                WrddTransportMethodEntered = [bool]$a1RunBox.WrddTransportMethodEntered
                WrddUpperIoctlSent = [int]$wrddUpperIoctlSentCount
                WrddUpperDispatchState = if ($ArmIoctlSubmitted -and $a1RunBox.WrddUpperDispatchState -ceq 'ConfirmedNotSent') { 'PreSubmitIntentUnconfirmed' } else { $a1RunBox.WrddUpperDispatchState }
                WrddUpperTransportEntryObserved = [bool]$a1RunBox.WrddUpperTransportEntryObserved
                WrddUpperTerminalState = $a1RunBox.WrddUpperTerminalState
                WrddUpperTerminalWin32Error = [int]$a1RunBox.WrddUpperTerminalWin32Error
                WrddLowerDispatchState = if ($ArmIoctlSubmitted -and $a1RunBox.WrddLowerDispatchState -ceq 'ConfirmedNotForwarded') { 'UnknownPendingDriverReply' } else { $a1RunBox.WrddLowerDispatchState }
                IoctlSubmitted = $effSubmitted
                IoctlSendStartUtc = $timeline.IoctlSendStartUtc
                OuterCancelAttempted = [bool]$oc.OuterCancelAttempted
                OuterCancelCallSucceeded = [bool]$oc.OuterCancelCallSucceeded
                OuterCancelCompleted = [bool]$oc.OuterCancelCompleted
                OuterCancelOutcome = [string]$oc.CancelOutcome
                OuterRequestCompleted = [bool]$oc.OuterRequestCompleted
                OuterRequestOutcome = [string]$oc.OuterRequestOutcome
                OuterIoIncomplete996 = [bool]$oc.OuterIoIncomplete996
                DeadlineMonitorTriggered = [bool]$a1RunBox.DeadlineMonitorTriggered
                CancelInitiatedDuringSubmit = [bool]$a1RunBox.CancelInitiatedDuringSubmit
                LateSynchronousCompletionAfterDeadline = [bool]$a1RunBox.LateSynchronousCompletionAfterDeadline
                EventHandleRetainedInFlight = [bool]$a1RunBox.EventHandleRetainedInFlight
                InFlightLeaseId = [int64]$a1RunBox.InFlightLeaseId
                OuterDeadline6sReached = $outer6s
                LocalSetupFailed = $localFail
                LowerCompletionObserved = $lowerComp
                LowerFrameworkRejected = $lowerFwRej
                LowerCompletionNtStatusHex = if ($lowerComp -and [bool]$parsedRecord.CompletionStatusValid) { $parsedRecord.CompletionNtStatusHex } else { $null }
                SafeRemoveOrDrainConfirmed = $drainDone
                ProductionDrainEvidence = $null
                IntelHandbackAuthorized = ($null -ne $preHandbackDecision -and [bool]$preHandbackDecision.SafeToInitiateHandback)
                IntelHealthConfirmed = $IntelHealth
                Timeline = $timeline
            }
        }

        $persistConfirmedConflict = {
            param([string]$ReasonCode, [string]$DetailText)
            if ($null -eq $watchdogHandle) {
                return [pscustomobject]@{ Durable = $false; CanonicalWritten = 0; TombstonePersisted = $false; FailedRoles = @('NoWatchdogHandle'); Error = 'NoWatchdogHandle' }
            }
            $a1RunBox.TargetPdoConflict = $true
            $a1RunBox.TargetEpochConflict = $true
            $a1RunBox.TargetOwnershipVerdict = 'ConfirmedConflict'
            $a1RunBox.PendingVerdictOperationKind = $null
            $a1RunBox.PendingVerdictOperationSequence = 0
            $a1RunBox.PendingVerdictOperationPhase = $null
            if (-not [string]::IsNullOrWhiteSpace($ReasonCode)) { $a1RunBox.TargetConflictReason = $ReasonCode }
            $a1StateConflict = & $buildA1State $false
            $canonErr = $null
            try {
                # R28 P1-2: Update-SessionWatchdogStage attempts ALL THREE canonical files (Ledger, DeviceIndex, Manifest)
                # for conflict writes WITHOUT skipping a writable Manifest if Ledger/DeviceIndex are locked!
                Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                    -LastRecoveryReason $ReasonCode -LastRecoveryDetail $DetailText `
                    -A1ProbeState $a1StateConflict -RequireAllThreeRecords
            } catch {
                $canonErr = $_.Exception.GetBaseException().Message
                $a1RunBox.ConflictPersistenceError = $canonErr
            }
            $writtenCanon = 0
            $failedRoles = [System.Collections.Generic.List[string]]::new()
            $idxPathConf = if ((Test-HasProp $watchdogHandle 'DeviceIndexPath') -and -not [string]::IsNullOrWhiteSpace([string]$watchdogHandle.DeviceIndexPath)) {
                [string]$watchdogHandle.DeviceIndexPath
            } else { Get-CanonicalDeviceIndexPath ([string]$savedIntel.InstanceId) }
            foreach ($pairConf in @(
                @{ Role = 'Manifest'; Path = [string]$watchdogHandle.ManifestPath },
                @{ Role = 'Ledger'; Path = [string]$watchdogHandle.ActiveOwnerPath },
                @{ Role = 'DeviceIndex'; Path = $idxPathConf }
            )) {
                $markedOk = $false
                if (-not [string]::IsNullOrWhiteSpace($pairConf.Path) -and (Test-Path -LiteralPath $pairConf.Path -PathType Leaf)) {
                    try {
                        $dChk = [IO.File]::ReadAllText($pairConf.Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
                        if ($null -ne $dChk -and (
                            ((Test-HasProp $dChk 'TargetPdoConflict') -and [bool]$dChk.TargetPdoConflict) -or
                            ((Test-HasProp $dChk 'A1ProbeState') -and $null -ne $dChk.A1ProbeState -and (Test-HasProp $dChk.A1ProbeState 'TargetPdoConflict') -and [bool]$dChk.A1ProbeState.TargetPdoConflict)
                        )) { $markedOk = $true }
                    } catch {}
                }
                if ($markedOk) { $writtenCanon++ } else { $failedRoles.Add($pairConf.Role) }
            }
            $arrPinConf = if ($null -ne $bindingEvidenceCheck -and $null -ne $bindingEvidenceCheck.BoundArrivalFileTimeUtc) {
                [int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc
            } else { 0L }
            $replyPdoConf = if ($null -ne $parsedRecord -and (Test-HasProp $parsedRecord 'PdoNameAscii')) { [string]$parsedRecord.PdoNameAscii } else { '' }
            $effConfPhaseNow = if (-not [string]::IsNullOrWhiteSpace([string]$a1RunBox.TargetConflictPhase)) { [string]$a1RunBox.TargetConflictPhase } else { [string]$targetConflictPhase }
            $tombRes = Write-A1ConflictTombstone -WatchdogHandle $watchdogHandle `
                -InstanceId ([string]$savedIntel.InstanceId) -TargetPdoName $boundPdoName `
                -BoundArrivalFileTimeUtc $arrPinConf -ConflictPhase $effConfPhaseNow `
                -ConflictReason $ReasonCode -Detail $DetailText -ReplyPdoName $replyPdoConf `
                -FailedCanonicalRoles ($failedRoles.ToArray())
            if ($tombRes.Persisted) {
                $a1RunBox.ConflictTombstonePaths = @($tombRes.Paths)
            } elseif (-not [string]::IsNullOrWhiteSpace([string]$tombRes.Error)) {
                $a1RunBox.ConflictPersistenceError = if ([string]::IsNullOrWhiteSpace([string]$a1RunBox.ConflictPersistenceError)) {
                    "ConflictTombstoneWriteFailed: $($tombRes.Error)"
                } else {
                    "$($a1RunBox.ConflictPersistenceError) | ConflictTombstoneWriteFailed: $($tombRes.Error)"
                }
            }
            if ($failedRoles.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($canonErr)) {
                $sessionErrors.Add("ConflictCanonicalPartialWrite(written=$writtenCanon/3, failed=$($failedRoles -join ','), tombstone=$($tombRes.Persisted)): $canonErr")
            }
            return [pscustomobject]@{
                Durable = ($writtenCanon -gt 0 -or [bool]$tombRes.Persisted)
                CanonicalWritten = $writtenCanon
                TombstonePersisted = [bool]$tombRes.Persisted
                FailedRoles = $failedRoles.ToArray()
                Error = $a1RunBox.ConflictPersistenceError
            }
        }

        $persistIdentityQueryState = {
            param([string]$ReasonCode = '', [string]$DetailText = '', [switch]$StrictAllThree)
            if ($null -eq $watchdogHandle) { return }
            $a1StateIdq = & $buildA1State $false
            if ($StrictAllThree) {
                Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                    -LastRecoveryReason $ReasonCode -LastRecoveryDetail $DetailText `
                    -A1ProbeState $a1StateIdq -RequireAllThreeRecords
            } else {
                try {
                    Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                        -LastRecoveryReason $ReasonCode -LastRecoveryDetail $DetailText `
                        -A1ProbeState $a1StateIdq -RequireAllThreeRecords
                } catch {
                    try {
                        Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                            -LastRecoveryReason $ReasonCode -LastRecoveryDetail $DetailText `
                            -A1ProbeState $a1StateIdq
                    } catch {}
                }
            }
        }

        # R27 P1-1: Arm EVERY identity QUERY slot (Ready #1, BeforePreSubmit #2, BeforeWrddDispatch #3, FinalCSharp #4)
        # with a monotonic per-query sequence ID persisted & read-back verified 3/3 BEFORE entering transport!
        $preQueryGuardBox = [pscustomobject]@{ Failed = $false; LastVerify = $null }
        $armIdentityQueryBeforeTransport = {
            param([string]$PhaseName)
            $nextSeq = [int]$idq.Sequence + 1
            $idq.Sequence = $nextSeq
            $idq.InFlightSequence = $nextSeq
            $idq.Phase = $PhaseName
            $idq.Verdict = 'InFlight'
            $idq.Submitted = $true
            $idq.Completed = $false
            $idq.UnknownInFlight = $true
            $idq.StartUtc = [datetime]::UtcNow.ToString('o')
            $a1RunBox.TargetOwnershipVerdict = 'PendingVerdict'
            $a1RunBox.PendingVerdictOperationKind = 'IdentityQuery'
            $a1RunBox.PendingVerdictOperationSequence = $nextSeq
            $a1RunBox.PendingVerdictOperationPhase = $PhaseName
            if ($null -eq $timeline.IdentityQueryStartUtc) { $timeline.IdentityQueryStartUtc = $idq.StartUtc }
            $pinnedFtForQ = if ($null -ne $bindingEvidenceCheck -and $null -ne $bindingEvidenceCheck.BoundArrivalFileTimeUtc) {
                [int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc
            } else { 0L }
            try {
                & $persistIdentityQueryState -ReasonCode 'IdentityQueryInFlight' `
                    -DetailText "Armed identity query #$nextSeq ($PhaseName) across all 3 canonical records before transport." -StrictAllThree
            } catch {
                $preQueryGuardBox.Failed = $true
                $preQueryGuardBox.LastVerify = Test-A1IdentityQueryInFlightPersisted -WatchdogHandle $watchdogHandle `
                    -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                    -ExpectedArrivalFileTimeUtc $pinnedFtForQ -ExpectedQuerySequence $nextSeq `
                    -ExpectedPublishedInf $published -ExpectedIoctlSubmitted:$preSubmitCommittedOnDisk
                throw "Refusing A-1 identity query #$nextSeq ($PhaseName) because 3-record pre-query persistence failed ($($_.Exception.GetBaseException().Message))."
            }
            $qVer = Test-A1IdentityQueryInFlightPersisted -WatchdogHandle $watchdogHandle `
                -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                -ExpectedArrivalFileTimeUtc $pinnedFtForQ -ExpectedQuerySequence $nextSeq `
                -ExpectedPublishedInf $published -ExpectedIoctlSubmitted:$preSubmitCommittedOnDisk
            $preQueryGuardBox.LastVerify = $qVer
            if (-not $qVer.Verified) {
                $preQueryGuardBox.Failed = $true
                throw ("Refusing A-1 identity query #$nextSeq ($PhaseName) because 3-record pre-query read-back verification failed (" + ($qVer.MissingItems -join ', ') + ").")
            }
            if ($null -ne $beforeIdentityQueryFn) {
                & $beforeIdentityQueryFn $watchdogHandle $nextSeq $PhaseName
            }
            return $nextSeq
        }

        $settleIdentityQueryAfterTransport = {
            param([int]$QuerySeq, $InfoObj = $null, [bool]$TransportNotEntered = $false, [string]$ReasonCode = '', [string]$DetailText = '', [string]$Verdict = 'VerifiedSameTarget', [switch]$SkipDiskPersist)
            if ($QuerySeq -le 0 -or $QuerySeq -ne [int]$idq.Sequence) { return }
            if ($TransportNotEntered) {
                $idq.InFlightSequence = 0
                $idq.CompletedSequence = $QuerySeq
                $idq.Completed = $true
                $idq.UnknownInFlight = $false
                $idq.Verdict = $Verdict
                if ($Verdict -in @('VerifiedSameTarget', 'FormatInvalid')) {
                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                    $a1RunBox.PendingVerdictOperationKind = $null
                    $a1RunBox.PendingVerdictOperationSequence = 0
                    $a1RunBox.PendingVerdictOperationPhase = $null
                    $a1RunBox.ConfirmedVerdictOperationKind = 'IdentityQuery'
                    $a1RunBox.ConfirmedVerdictOperationSequence = $QuerySeq
                } elseif ($Verdict -ceq 'TargetConflict') {
                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedConflict'
                    $a1RunBox.PendingVerdictOperationKind = $null
                    $a1RunBox.PendingVerdictOperationSequence = 0
                    $a1RunBox.PendingVerdictOperationPhase = $null
                } else {
                    $a1RunBox.TargetOwnershipVerdict = 'PendingVerdict'
                    $a1RunBox.PendingVerdictOperationKind = 'IdentityQuery'
                    $a1RunBox.PendingVerdictOperationSequence = $QuerySeq
                    $a1RunBox.PendingVerdictOperationPhase = $idq.Phase
                }
                if (-not $SkipDiskPersist) {
                    & $persistIdentityQueryState -ReasonCode $ReasonCode -DetailText $DetailText
                }
                return
            }
            if ($null -ne $InfoObj) {
                & $recordIdentityQueryInfo $InfoObj
            }
            if ($idq.UnknownInFlight) {
                $idq.InFlightSequence = $QuerySeq
                $idq.Completed = $false
                $idq.Verdict = 'UnknownInFlight'
                $a1RunBox.TargetOwnershipVerdict = 'PendingVerdict'
                $a1RunBox.PendingVerdictOperationKind = 'IdentityQuery'
                $a1RunBox.PendingVerdictOperationSequence = $QuerySeq
                $a1RunBox.PendingVerdictOperationPhase = $idq.Phase
                if (-not $SkipDiskPersist) {
                    $effR = if (-not [string]::IsNullOrWhiteSpace($ReasonCode)) { $ReasonCode } else { 'IdentityQueryCancelUnconfirmedInFlight' }
                    & $persistIdentityQueryState -ReasonCode $effR -DetailText $DetailText
                }
            } else {
                $idq.InFlightSequence = 0
                $idq.CompletedSequence = $QuerySeq
                $idq.Completed = $true
                $idq.UnknownInFlight = $false
                $effVerdict = if ($idq.FormatInvalid -and $Verdict -ceq 'VerifiedSameTarget') { 'FormatInvalid' } else { $Verdict }
                $idq.Verdict = $effVerdict
                if ($effVerdict -in @('VerifiedSameTarget', 'FormatInvalid')) {
                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                    $a1RunBox.PendingVerdictOperationKind = $null
                    $a1RunBox.PendingVerdictOperationSequence = 0
                    $a1RunBox.PendingVerdictOperationPhase = $null
                    $a1RunBox.ConfirmedVerdictOperationKind = 'IdentityQuery'
                    $a1RunBox.ConfirmedVerdictOperationSequence = $QuerySeq
                } elseif ($effVerdict -ceq 'TargetConflict') {
                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedConflict'
                    $a1RunBox.PendingVerdictOperationKind = $null
                    $a1RunBox.PendingVerdictOperationSequence = 0
                    $a1RunBox.PendingVerdictOperationPhase = $null
                } else {
                    $a1RunBox.TargetOwnershipVerdict = 'PendingVerdict'
                    $a1RunBox.PendingVerdictOperationKind = 'IdentityQuery'
                    $a1RunBox.PendingVerdictOperationSequence = $QuerySeq
                    $a1RunBox.PendingVerdictOperationPhase = $idq.Phase
                }
                if (-not $SkipDiskPersist) {
                    & $persistIdentityQueryState -ReasonCode $ReasonCode -DetailText $DetailText
                }
            }
        }

        # R30 P1-1: Arm EVERY live PnP target observation (ReadyDeviceVerify #1, BeforePreSubmitPersist #2,
        # BeforeWrddDispatch #3) with TargetOwnershipVerdict='PendingVerdict' (OperationKind='LivePnpRead',
        # monotonic sequence + phase) persisted & read-back verified 3/3 STRICTLY BEFORE reading live PnP!
        $livePnpGuardBox = [pscustomobject]@{ Failed = $false; LastVerify = $null; PreSubmitFailed = $false; PreSubmitVerify = $null }
        $armLivePnpReadBeforeObservation = {
            param([string]$PhaseName)
            $nextPnpSeq = [int]$a1RunBox.LivePnpReadSequence + 1
            $a1RunBox.LivePnpReadSequence = $nextPnpSeq
            $a1RunBox.LivePnpReadPhase = $PhaseName
            $a1RunBox.PreReadRefusalAbortedBeforeObservation = $false
            $a1RunBox.PreReadRefusalPhase = $null
            $a1RunBox.PreReadRefusalSequence = 0
            $a1RunBox.TargetOwnershipVerdict = 'PendingVerdict'
            $a1RunBox.PendingVerdictOperationKind = 'LivePnpRead'
            $a1RunBox.PendingVerdictOperationSequence = $nextPnpSeq
            $a1RunBox.PendingVerdictOperationPhase = $PhaseName
            $pinnedFtForPnp = if ($null -ne $bindingEvidenceCheck -and $null -ne $bindingEvidenceCheck.BoundArrivalFileTimeUtc) {
                [int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc
            } else { 0L }
            try {
                & $persistIdentityQueryState -ReasonCode 'LivePnpReadPendingVerdict' `
                    -DetailText "Armed live PnP read #$nextPnpSeq ($PhaseName) across all 3 canonical records before live property inspection." -StrictAllThree
            } catch {
                $armErrMsg = $_.Exception.GetBaseException().Message
                $livePnpGuardBox.Failed = $true
                $a1RunBox.PreReadRefusalAbortedBeforeObservation = $true
                $a1RunBox.PreReadRefusalPhase = $PhaseName
                $a1RunBox.PreReadRefusalSequence = $nextPnpSeq
                $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                $a1RunBox.WrddUpperTransportEntryObserved = $false
                $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                # R31 P2-2: Persist explicit pre-read refusal termination evidence to all unlocked canonical records (Ledger/DeviceIndex) BEFORE throwing!
                try {
                    Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                        -LastRecoveryReason 'LivePnpPreReadRefusalAbortedBeforeObservation' `
                        -LastRecoveryDetail "Aborted BEFORE live PnP read #$nextPnpSeq ($PhaseName) and BEFORE WRDD transport because 3-record arming failed ($armErrMsg)." `
                        -A1ProbeState (& $buildA1State $false) -RequireAllThreeRecords
                } catch {}
                $livePnpGuardBox.LastVerify = Test-A1LivePnpReadPendingPersisted -WatchdogHandle $watchdogHandle `
                    -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                    -ExpectedArrivalFileTimeUtc $pinnedFtForPnp -ExpectedPnpSequence $nextPnpSeq `
                    -ExpectedPhase $PhaseName -ExpectedPublishedInf $published -ExpectedIoctlSubmitted:$preSubmitCommittedOnDisk
                $a1RunBox.LivePnpPreReadVerification = $livePnpGuardBox.LastVerify
                if ($PhaseName -ceq 'BeforePreSubmitPersist') {
                    $livePnpGuardBox.PreSubmitFailed = $true
                    $livePnpGuardBox.PreSubmitVerify = Test-A1PreSubmitStatePersisted -WatchdogHandle $watchdogHandle `
                        -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                        -ExpectedArrivalFileTimeUtc $pinnedFtForPnp -ExpectedRequestGeneration 1 -ExpectedPublishedInf $published
                }
                throw "Refusing A-1 live PnP read #$nextPnpSeq ($PhaseName) because 3-record pre-read pending verdict persistence failed ($armErrMsg)."
            }
            $pnpVer = Test-A1LivePnpReadPendingPersisted -WatchdogHandle $watchdogHandle `
                -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                -ExpectedArrivalFileTimeUtc $pinnedFtForPnp -ExpectedPnpSequence $nextPnpSeq `
                -ExpectedPhase $PhaseName -ExpectedPublishedInf $published -ExpectedIoctlSubmitted:$preSubmitCommittedOnDisk
            $livePnpGuardBox.LastVerify = $pnpVer
            $a1RunBox.LivePnpPreReadVerification = $pnpVer
            if (-not $pnpVer.Verified) {
                $livePnpGuardBox.Failed = $true
                $a1RunBox.PreReadRefusalAbortedBeforeObservation = $true
                $a1RunBox.PreReadRefusalPhase = $PhaseName
                $a1RunBox.PreReadRefusalSequence = $nextPnpSeq
                $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                $a1RunBox.WrddUpperTransportEntryObserved = $false
                $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                try {
                    Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                        -LastRecoveryReason 'LivePnpPreReadRefusalAbortedBeforeObservation' `
                        -LastRecoveryDetail ("Aborted BEFORE live PnP read #$nextPnpSeq ($PhaseName) and BEFORE WRDD transport because 3-record read-back verification failed (" + ($pnpVer.MissingItems -join ', ') + ").") `
                        -A1ProbeState (& $buildA1State $false) -RequireAllThreeRecords
                } catch {}
                if ($PhaseName -ceq 'BeforePreSubmitPersist') {
                    $livePnpGuardBox.PreSubmitFailed = $true
                    $livePnpGuardBox.PreSubmitVerify = Test-A1PreSubmitStatePersisted -WatchdogHandle $watchdogHandle `
                        -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                        -ExpectedArrivalFileTimeUtc $pinnedFtForPnp -ExpectedRequestGeneration 1 -ExpectedPublishedInf $published
                }
                throw ("Refusing A-1 live PnP read #$nextPnpSeq ($PhaseName) because 3-record pre-read read-back verification failed (" + ($pnpVer.MissingItems -join ', ') + ").")
            }
            return $nextPnpSeq
        }

        $settleLivePnpReadAfterObservation = {
            param([int]$PnpSeq, [string]$ReasonCode = '', [string]$DetailText = '', [switch]$StrictAllThree, [switch]$SkipDiskPersist)
            if ($PnpSeq -le 0 -or $PnpSeq -ne [int]$a1RunBox.LivePnpReadSequence) { return }
            $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
            $a1RunBox.PendingVerdictOperationKind = $null
            $a1RunBox.PendingVerdictOperationSequence = 0
            $a1RunBox.PendingVerdictOperationPhase = $null
            $a1RunBox.ConfirmedVerdictOperationKind = 'LivePnpRead'
            $a1RunBox.ConfirmedVerdictOperationSequence = $PnpSeq
            if (-not $SkipDiskPersist) {
                & $persistIdentityQueryState -ReasonCode $ReasonCode -DetailText $DetailText -StrictAllThree:$StrictAllThree
            }
        }

        $buildObsHash = {
            param([bool]$HealthyIntelNow = $false)
            # P1-1: Never misclassify missing/incomplete record after IOCTL submission as unformatted/FrameworkRejected!
            # P1-4 & R31 P1-2: Preserve TargetPdoVerified=false on PDO conflict AND NEVER credit unattributed wrong-seq/op completion to seq=1!
            $opMatchedNow = [bool]$a1RunBox.WrddReplyOperationMatched
            $flagsOkNow = [bool]$a1RunBox.WrddReplyFlagsConsistent
            $payloadLenOkNow = [bool]$a1RunBox.WrddPayloadLengthConsistent
            $reqFmt = if ($null -ne $parsedRecord -and $opMatchedNow) { [bool]$parsedRecord.RequestFormatted } elseif ($ioctlSubmitted) { $true } else { $false }
            $reqSub = if ($null -ne $parsedRecord -and $opMatchedNow) { [bool]$parsedRecord.RequestSubmitted } elseif ($ioctlSubmitted) { $true } else { $false }
            $fwRej = if ($null -ne $parsedRecord -and $opMatchedNow) { [bool]$parsedRecord.FrameworkRejectedBeforeForward } else { $frameworkRejectFlag }
            $dl2s = if ($null -ne $parsedRecord -and $opMatchedNow) { [bool]$parsedRecord.RequestDeadline2sReached } elseif ($null -ne $ioctlRawResult -and [bool]$ioctlRawResult.OuterDeadlineReached -and (-not [bool]$a1RunBox.OuterBudgetExpiredBeforeDispatch)) { $true } else { $false }
            $cancelObs = if ($null -ne $parsedRecord -and $opMatchedNow) { [bool]$parsedRecord.CancelRequestedOrObserved } elseif ($null -ne $ioctlRawResult) { [bool]$ioctlRawResult.CancelIoExAttempted } else { $false }
            $actComp = if ($null -ne $parsedRecord -and $opMatchedNow) { [bool]$parsedRecord.ActualCompletionObserved } else { $false }
            $compStatValidNow = if ($null -ne $parsedRecord -and $opMatchedNow) { [bool]$parsedRecord.CompletionStatusValid } else { $false }
            $dl6s = if ($null -ne $ioctlRawResult) { [bool]$ioctlRawResult.OuterDeadlineReached } else { $false }
            $waitFailNow = ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'FirstWaitFailed') -and [bool]$ioctlRawResult.FirstWaitFailed)
            $ocObs = & $resolveOuterCancelAndComp
            $outer996Now = [bool]$ocObs.OuterIoIncomplete996
            $outerDoneNoRecNow = ($ioctlSubmitted -and [bool]$ocObs.OuterRequestCompleted -and ($null -eq $parsedRecord))
            $outerW32Obs = if ($null -ne $ioctlRawResult) { [int]$ioctlRawResult.Win32Error } else { 0 }
            $effObsConflict = ($targetPdoConflict -or $targetEpochConflict -or $a1RunBox.TargetPdoConflict -or $a1RunBox.TargetEpochConflict)
            $effObsMissing = ($readyEvidenceMissing -or $a1RunBox.ReadyEvidenceMissing)
            $effPdoVerified = if ($null -ne $parsedRecord) {
                ($targetPdoVerified -and (-not $effObsConflict))
            } else {
                ($targetInstanceMatched -and ($boundPdoName -match '\A\\Device\\[^\s]+\z') -and $null -ne $bindingEvidenceCheck -and [bool]$bindingEvidenceCheck.Verified -and (-not $bindingOwnershipConflict) -and (-not $effObsConflict) -and (-not $effObsMissing))
            }
            $drainOk = ((-not $effObsConflict) -and (-not $idq.UnknownInFlight) -and ($idq.InFlightSequence -eq 0) -and (-not $effObsMissing) -and $flagsOkNow -and ($drainConfirmedOverride -or ($effPdoVerified -and $opMatchedNow -and ($actComp -or $fwRej -or $localSetupFailedFlag))))
            return @{
                PolicyMode = if ($null -ne $parsedRecord) { $parsedRecord.PolicyMode } elseif ($null -ne $a1RunBox.ObservedPolicyMode) { [int]$a1RunBox.ObservedPolicyMode } else { $expectedPolicyInt }
                ExpectedPolicyMode = $expectedPolicyInt
                PolicyModeMismatch = [bool]$a1RunBox.PolicyModeMismatch
                TargetPdoVerified = $effPdoVerified
                TargetPdoConflict = $effObsConflict
                RequestFormatted = $reqFmt
                RequestSubmitted = $reqSub
                FrameworkRejectedBeforeForward = $fwRej
                RequestDeadline2sReached = $dl2s
                CancelRequestedOrObserved = $cancelObs
                ActualCompletionObserved = $actComp
                CompletionStatusValid = $compStatValidNow
                WrddReplyOperationMatched = $opMatchedNow
                WrddReplyFlagsConsistent = $flagsOkNow
                WrddPayloadLengthConsistent = $payloadLenOkNow
                OuterWaitFailed = $waitFailNow
                OuterIoIncomplete996 = $outer996Now
                OuterRequestCompletedWithoutRecord = $outerDoneNoRecNow
                OuterTerminalWin32Error = $outerW32Obs
                SessionDeadline6sReached = $dl6s
                HostOrDriverExited = $hostOrDriverExitedFlag
                SafeRemoveOrDrainConfirmed = $drainOk
                HandbackRestoredHealthyIntel = $HealthyIntelNow
                InterfaceNotReadyBeforeSubmit = $interfaceNotReadyFlag
                OuterBudgetExpiredBeforeDispatch = [bool]$a1RunBox.OuterBudgetExpiredBeforeDispatch
                TransportMethodEnteredNotSent = [bool]$a1RunBox.TransportMethodEnteredNotSent
                IdentityQueryUnknownInFlight = ([bool]$idq.UnknownInFlight -or ($idq.InFlightSequence -gt 0))
                IdentityQueryCancelAttempted = [bool]$idq.CancelAttempted
                IdentityQueryFormatInvalid = [bool]$idq.FormatInvalid
                ReadyEvidenceMissing = [bool]$effObsMissing
                PreTransportCommitFailed = [bool]$a1RunBox.PreTransportCommitFailed
                LivePnpPreReadCommitFailed = [bool]$livePnpGuardBox.Failed
                CompletionNtStatus = if ($null -ne $parsedRecord -and $opMatchedNow -and $flagsOkNow) { $parsedRecord.CompletionNtStatus } else { 0 }
                InformationBytes = if ($null -ne $parsedRecord -and $opMatchedNow -and $flagsOkNow) { $parsedRecord.InformationBytes } else { [uint32]0 }
                RawOutputLength = if ($null -ne $parsedRecord -and $opMatchedNow -and $flagsOkNow) { $parsedRecord.RawOutputLength } else { [uint32]0 }
                RawOutputBytes = if ($null -ne $parsedRecord -and $opMatchedNow -and $flagsOkNow) { $parsedRecord.RawOutputBytes } else { [byte[]]@() }
            }
        }

        try {
            $leaseEntry = Enter-DeviceSessionLease -SessionId $sessionId -OwnerPid $PID `
                -SavedIntel $savedIntel -InitialProps $initialProps -HardwareId $ProbeHardwareId `
                -PublishedInf '' -AddedPackage $false -AddedCertificates @() `
                -InitialStage 'TrustAndStoreStaged' -StateDirectory $stateDirOverride `
                -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
                -ReadDevicePropsFn $readPropsFn -InspectStoreInfFn $inspectStoreFn `
                -IsPidAliveFn $isPidAliveFn -CertStoreAdapter $certStoreAdapter
            if ($useSeams) {
                $watchdogHandle = $leaseEntry.WatchdogHandle
            } else {
                $watchdogHandle = Start-CrashSafetyWatchdog -SessionId $sessionId -OwnerPid $PID `
                    -SavedIntel $savedIntel -BaselineFile $baselineFullPath -PublishedInf '' `
                    -AddedPackage $false -AddedCertificates @() -InitialStage 'TrustAndStoreStaged' `
                    -ExistingHandle $leaseEntry.WatchdogHandle
            }
            Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -A1ProbeState (& $buildA1State $false)

            Add-SessionCertificate 'Root' $trialCert $addedCertificates $certStoreAdapter
            Update-SessionWatchdogStage $watchdogHandle -AddedCertificates @($addedCertificates)
            Add-SessionCertificate 'TrustedPublisher' $trialCert $addedCertificates $certStoreAdapter
            Update-SessionWatchdogStage $watchdogHandle -AddedCertificates @($addedCertificates)

            if (-not $useSeams) {
                if ((Get-AuthenticodeSignature -LiteralPath $trialCat).Status -ne 'Valid') {
                    throw 'Catalog signature was not trusted after temporary store installation.'
                }
            }

            if ($null -ne $stageFn) {
                $staged = & $stageFn $trialInf $expectedHashes $watchdogHandle
            } else {
                $staged = Set-FirmwareStoreStage -InfPath $trialInf -ExpectedHashes $expectedHashes `
                    -WatchdogHandle $watchdogHandle -InspectStoreInfFn $inspectStoreFn `
                    -ExpectedInfFileName $script:A1InfFileName
            }
            $published = [string]$staged.PublishedInf
            $addedPackage = [bool]$staged.Added
            $pkgIdStr = if (Test-HasProp $staged 'PackageIdentity') { [string]$staged.PackageIdentity } else { (Get-PackageIdentityFromFiles -InfPath $trialInf -ExpectedHashes $expectedHashes) }
            Update-SessionWatchdogStage $watchdogHandle -PublishedInf $published -AddedPackage $addedPackage -PackageIdentity $pkgIdStr -SessionKind 'AcpiA1Probe'

            $recheck = [Func[bool]]{
                $cur = & $getHandbackDev
                & $testBaseline $savedIntel $cur
                return ($cur.Owner -eq 'Intel' -and $cur.Healthy)
            }
            $bindAttempted = $true
            $buildImmediateBoundA1State = {
                param([int64]$Ft, [string]$Pdo, $Props)
                return (& $buildA1State $false $false $Ft $Pdo)
            }
            $captureAttempts = if ($useSeams -and $TestSeams.ContainsKey('ArrivalCaptureAttempts')) { [int]$TestSeams['ArrivalCaptureAttempts'] } else { 8 }
            $captureDelayMs = if ($useSeams -and $TestSeams.ContainsKey('ArrivalCaptureDelayMs')) { [int]$TestSeams['ArrivalCaptureDelayMs'] } else { 50 }
            $bindRes = Invoke-BindAndPersistSessionOwnership -WatchdogHandle $watchdogHandle `
                -SavedIntel $savedIntel -PublishedInf $published -DriverVersion $driverVersion `
                -RecheckCallback $recheck -SelectIdentityFn $selectIdFn -ReadDevicePropsFn $readPropsFn `
                -ArrivalCaptureAttempts $captureAttempts `
                -ArrivalCaptureDelayMs $captureDelayMs `
                -RequireTargetPdo -BuildA1StateFn $buildImmediateBoundA1State -RequireAllThreeRecords
            $timeline.BindCompletedUtc = [datetime]::UtcNow.ToString('o')
            $bindingPersistenceTrace = $bindRes.PersistenceTrace

            # R23/R24 P1: Immediately verify the FIRST trusted post-bind PnP read (InstanceId + PublishedInf +
            # concrete \Device\... PDOName + exact arrival A), ensure zero retry conflict, AND confirm all 3
            # canonical records (Manifest, Ledger, DeviceIndex) strictly agree BEFORE entering the 8s interface wait!
            $firstBoundProps = $bindRes.FirstBoundProps
            if ($null -ne $firstBoundProps) {
                $fbArrDt = if ((Test-HasProp $firstBoundProps 'LastArrivalDate') -and $firstBoundProps.LastArrivalDate -is [datetime]) { $firstBoundProps.LastArrivalDate.ToUniversalTime() } else { $null }
                $firstBoundPnpObservation = [ordered]@{
                    InstanceId = if (Test-HasProp $firstBoundProps 'InstanceId') { [string]$firstBoundProps.InstanceId } else { $null }
                    Service = if (Test-HasProp $firstBoundProps 'Service') { [string]$firstBoundProps.Service } else { $null }
                    DriverInfPath = if (Test-HasProp $firstBoundProps 'DriverInfPath') { [string]$firstBoundProps.DriverInfPath } else { $null }
                    DriverVersion = if (Test-HasProp $firstBoundProps 'DriverVersion') { [string]$firstBoundProps.DriverVersion } else { $null }
                    PDOName = if (Test-HasProp $firstBoundProps 'PDOName') { [string]$firstBoundProps.PDOName } else { $null }
                    LastArrivalUtc = if ($null -ne $fbArrDt) { $fbArrDt.ToString('o') } else { $null }
                    LastArrivalFileTimeUtc = if ($null -ne $fbArrDt) { [int64]$fbArrDt.ToFileTimeUtc() } else { $null }
                    DevNodeStatus = if (Test-HasProp $firstBoundProps 'DevNodeStatus') { $firstBoundProps.DevNodeStatus } else { $null }
                    ProblemCode = if (Test-HasProp $firstBoundProps 'ProblemCode') { $firstBoundProps.ProblemCode } else { $null }
                    Healthy = if (Test-HasProp $firstBoundProps 'Healthy') { [bool]$firstBoundProps.Healthy } else { $null }
                }
                $boundPdoName = [string]$bindRes.TargetPdoName
                $targetInstanceMatched = [string]::Equals([string]$firstBoundPnpObservation.InstanceId, [string]$savedIntel.InstanceId, [StringComparison]::OrdinalIgnoreCase)
            }

            $preInterfaceWaitVerify = Test-BoundArrivalEvidencePersisted -WatchdogHandle $watchdogHandle `
                -ExpectedPublishedInf $published -ExpectedInstanceId ([string]$savedIntel.InstanceId) `
                -ExpectedPdoName $boundPdoName -RequireTargetPdo -RequireA1NeverSubmitted
            $bindingEvidenceCheck = $preInterfaceWaitVerify

            if ((-not [bool]$bindRes.ArrivalEvidencePersisted) -or [bool]$bindRes.PersistenceConflict -or $null -eq $firstBoundProps -or (-not $targetInstanceMatched) -or ($boundPdoName -notmatch '\A\\Device\\[^\s]+\z') -or (-not $preInterfaceWaitVerify.Verified)) {
                $bindingOwnershipConflict = $true
                if ([bool]$bindRes.PersistenceConflict -and ([string]$bindRes.PersistenceConflictReason -like '*Pdo*')) {
                    $targetPdoConflict = $true
                }
                $preWaitErrReason = if ([bool]$bindRes.PersistenceConflict -and -not [string]::IsNullOrWhiteSpace([string]$bindRes.PersistenceConflictReason)) {
                    [string]$bindRes.PersistenceConflictReason
                } elseif ($null -eq $firstBoundProps) {
                    'MissingImmediateBoundTargetEvidence'
                } elseif (-not $targetInstanceMatched) {
                    'TargetInstanceMismatch'
                } elseif ($boundPdoName -notmatch '\A\\Device\\[^\s]+\z') {
                    'MissingTargetPdoEvidence'
                } elseif (-not [bool]$bindRes.ArrivalEvidencePersisted) {
                    'ImmediateBoundPersistenceFailed'
                } else {
                    'PreInterfaceWaitCanonicalRecordsInconsistent'
                }
                $preWaitDetail = "Refused entering A-1 interface wait ($preWaitErrReason): $($preInterfaceWaitVerify.Reason)."
                # Preserve exact pre-conflict partial disk evidence: NEVER overwrite BoundArrivalFileTimeUtc/TargetPdoName/A1ProbeState!
                try {
                    Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason $preWaitErrReason -LastRecoveryDetail $preWaitDetail
                } catch {}
                throw "Refusing A-1 WRDD probe before interface wait ($preWaitErrReason): $($preInterfaceWaitVerify.Reason)."
            }

            # Wait for A-1 interface strictly bound to saved InstanceId AND open the single bound handle ONCE!
            # After Ready opens this handle, the host NEVER re-enumerates or re-opens the interface for WRDD eval.
            # R26/R27 P1-1 & P1-2: Arm & read-back verify 3/3 BEFORE entering transport, and track every handle open,
            # identity QUERY sequence/submission, completion, cancel confirmation, 1460 in-flight, and 159B format error!
            $swIface = [Diagnostics.Stopwatch]::StartNew()
            $readyProps = $null
            $readyPnpSeq = 0
            $useNativeClientPath = ((-not $useSeams) -or ($null -ne $nativeTransport))
            do {
                $interfaceWaitCallsCount++
                if ($useNativeClientPath) {
                    $foundPath = [MarcoDrop.AcpiA1Client]::FindInterfacePathForInstance([string]$savedIntel.InstanceId, $nativeTransport)
                    if (-not [string]::IsNullOrWhiteSpace($foundPath)) {
                        $q1Seq = & $armIdentityQueryBeforeTransport 'ReadyOpenAndQuery'
                        $openOut = [MarcoDrop.AcpiA1Client]::OpenBoundHandleForPath([string]$savedIntel.InstanceId, $foundPath, $nativeTransport)
                        if ($null -ne $openOut) {
                            if ([bool]$openOut.HandleOpened) { $idq.HandlesOpened++ }
                            if ($null -ne $openOut.Identity) {
                                if ([bool]$openOut.QueryUnknownInFlight -or ([bool]$openOut.QuerySubmitted -and (-not [bool]$openOut.QueryCompleted))) {
                                    & $settleIdentityQueryAfterTransport $q1Seq $openOut.Identity $false 'IdentityQueryCancelUnconfirmedInFlight' `
                                        "Upper IOCTL_MARCO_A1_QUERY_IDENTITY #$q1Seq did not confirm completion or cancel (Win32=$($openOut.Win32Error), CancelAttempted=$($openOut.QueryCancelAttempted), CancelCompleted=$($openOut.QueryCancelCompleted)); stopping Ready poll and retaining pending records."
                                    throw "Refusing A-1 WRDD probe because upper IOCTL_MARCO_A1_QUERY_IDENTITY completion/cancel is unconfirmed in flight (Win32=$($openOut.Win32Error))."
                                }
                                $q1HdrValid = ((Test-HasProp $openOut.Identity 'HeaderAndSizeValid') -and [bool]$openOut.Identity.HeaderAndSizeValid)
                                if ([bool]$openOut.QueryFormatInvalid -and (-not $q1HdrValid)) {
                                    $idq.FormatInvalid = $true
                                    & $settleIdentityQueryAfterTransport $q1Seq $openOut.Identity $false 'IdentityQueryFormatInvalid' `
                                        "Upper IOCTL_MARCO_A1_QUERY_IDENTITY #$q1Seq completed with short/malformed payload (Bytes=$($openOut.QueryBytesReturned), Reason=$($openOut.FailureReason)); WRDD not submitted."
                                    throw "Refusing A-1 WRDD probe due to IdentityQueryFormatInvalid (BytesReturned=$($openOut.QueryBytesReturned), Reason=$($openOut.FailureReason))."
                                }
                                if ($q1HdrValid) {
                                    $q1Id = $openOut.Identity
                                    $q1ZeroTxViol = ((Test-HasProp $q1Id 'ZeroTxInvariantViolated') -and [bool]$q1Id.ZeroTxInvariantViolated)
                                    $q1PolBad = ([int]$q1Id.PolicyMode -ne $expectedPolicyInt)
                                    $q1PdoBad = (-not [string]::Equals([string]$q1Id.PdoNameAscii, $boundPdoName, [StringComparison]::OrdinalIgnoreCase))
                                    $q1ReadyBad = (([bool]$q1Id.Removed) -or (-not [bool]$q1Id.TargetHardwareIdVerified) -or (-not [bool]$q1Id.PdoNameVerified) -or ([uint32]$q1Id.PnpEpoch -eq 0) -or ([uint64]$q1Id.DeviceInstanceToken -eq 0) -or ([uint64]$q1Id.ArrivalEpochToken -eq 0))
                                    if ($q1ZeroTxViol -or $q1PolBad -or $q1PdoBad -or $q1ReadyBad) {
                                        $targetPdoConflict = $true; $targetEpochConflict = $true; $bindingOwnershipConflict = $true; $targetPdoVerified = $false
                                        $targetConflictPhase = 'ReadyBoundHandleVerify'
                                        $targetConflictReason = if ($q1ZeroTxViol) { 'BoundHandleZeroTxOrIdentityConflictAtReady' } else { 'BoundHandleIdentityMismatchAtReady' }
                                        $a1RunBox.ObservedPolicyMode = [int]$q1Id.PolicyMode
                                        if ($q1PolBad) { $a1RunBox.PolicyModeMismatch = $true }
                                        if ($q1ZeroTxViol) { $a1RunBox.ZeroTxInvariantViolated = $true }
                                        & $settleIdentityQueryAfterTransport $q1Seq $q1Id $false '' '' 'TargetConflict' -SkipDiskPersist
                                        $hidPdo1 = [string]$q1Id.PdoNameAscii
                                        [void](& $persistConfirmedConflict $targetConflictReason "Refused A-1 WRDD IOCTL: opened handle identity (PDO='$hidPdo1', Policy=$($q1Id.PolicyMode), ZeroTxViol=$q1ZeroTxViol, Removed=$($q1Id.Removed)) failed Ready target/policy/safety verification against '$boundPdoName'.")
                                        throw "Refusing A-1 WRDD IOCTL due to $targetConflictReason (handlePdo='$hidPdo1', boundPdo='$boundPdoName', policy=$($q1Id.PolicyMode), zeroTxViol=$q1ZeroTxViol)."
                                    }
                                }
                                if ([bool]$openOut.Opened -and $null -ne $openOut.BoundHandle -and [bool]$openOut.Identity.Succeeded) {
                                    $interfacePath = [string]$openOut.InterfacePath
                                    $boundHandle = $openOut.BoundHandle
                                    $boundHandleIdentity = $openOut.Identity
                                    $q1HidValid = (
                                        (-not [bool]$boundHandleIdentity.Removed) -and
                                        (-not ((Test-HasProp $boundHandleIdentity 'ZeroTxInvariantViolated') -and [bool]$boundHandleIdentity.ZeroTxInvariantViolated)) -and
                                        [bool]$boundHandleIdentity.TargetHardwareIdVerified -and
                                        [bool]$boundHandleIdentity.PdoNameVerified -and
                                        ([int]$boundHandleIdentity.PolicyMode -eq $expectedPolicyInt) -and
                                        ([uint32]$boundHandleIdentity.PnpEpoch -gt 0) -and
                                        ([uint64]$boundHandleIdentity.DeviceInstanceToken -gt 0) -and
                                        ([uint64]$boundHandleIdentity.ArrivalEpochToken -gt 0) -and
                                        [string]::Equals([string]$boundHandleIdentity.PdoNameAscii, $boundPdoName, [StringComparison]::OrdinalIgnoreCase)
                                    )
                                    if (-not $q1HidValid) {
                                        $targetPdoConflict = $true; $targetEpochConflict = $true; $bindingOwnershipConflict = $true; $targetPdoVerified = $false
                                        $targetConflictPhase = 'ReadyBoundHandleVerify'; $targetConflictReason = 'BoundHandleIdentityMismatchAtReady'
                                        $a1RunBox.ObservedPolicyMode = [int]$boundHandleIdentity.PolicyMode
                                        if ([int]$boundHandleIdentity.PolicyMode -ne $expectedPolicyInt) { $a1RunBox.PolicyModeMismatch = $true }
                                        & $settleIdentityQueryAfterTransport $q1Seq $openOut.Identity $false '' '' 'TargetConflict' -SkipDiskPersist
                                        $hidPdo1 = [string]$boundHandleIdentity.PdoNameAscii
                                        [void](& $persistConfirmedConflict 'BoundHandleIdentityMismatchAtReady' "Refused A-1 WRDD IOCTL: opened handle identity (PDO='$hidPdo1', Policy=$($boundHandleIdentity.PolicyMode), Removed=$($boundHandleIdentity.Removed)) failed Ready target/epoch verification against '$boundPdoName'.")
                                        throw "Refusing A-1 WRDD IOCTL due to BoundHandleIdentityMismatchAtReady (handlePdo='$hidPdo1', boundPdo='$boundPdoName')."
                                    }
                                    $a1RunBox.ObservedPolicyMode = [int]$boundHandleIdentity.PolicyMode
                                    # R30 P1-1: Settle Q1 in memory and ATOMICALLY persist Q1 VerifiedSameTarget + LivePnpRead #1 PendingVerdict 3/3 before reading live PnP!
                                    & $settleIdentityQueryAfterTransport $q1Seq $openOut.Identity $false '' '' 'VerifiedSameTarget' -SkipDiskPersist
                                    $readyPnpSeq = & $armLivePnpReadBeforeObservation 'ReadyDeviceVerify'
                                    $readyProps = if ($null -ne $readPropsFn) { & $readPropsFn ([string]$savedIntel.InstanceId) } else { Read-ProbeProperties ([string]$savedIntel.InstanceId) }
                                    break
                                }
                                & $settleIdentityQueryAfterTransport $q1Seq $openOut.Identity $false '' '' 'VerifiedSameTarget'
                            } else {
                                $idq.LastWin32Error = [int]$openOut.Win32Error
                                $idq.LastBytesReturned = [uint32]$openOut.QueryBytesReturned
                                $idq.LastFailureReason = [string]$openOut.FailureReason
                                & $settleIdentityQueryAfterTransport $q1Seq $null (-not [bool]$openOut.QuerySubmitted) '' ''
                            }
                        } else {
                            & $settleIdentityQueryAfterTransport $q1Seq $null $true '' ''
                        }
                    }
                } elseif ($null -ne $openBoundHandleFn) {
                    $q1Seq = & $armIdentityQueryBeforeTransport 'ReadyOpenAndQuery'
                    $openOut = & $openBoundHandleFn ([string]$savedIntel.InstanceId)
                    if ($null -ne $openOut) {
                        $didOpenH = if (Test-HasProp $openOut 'HandleOpened') { [bool]$openOut.HandleOpened } else { [bool]$openOut.Opened }
                        if ($didOpenH) { $idq.HandlesOpened++ }
                        if ((Test-HasProp $openOut 'Identity') -and $null -ne $openOut.Identity) {
                            & $settleIdentityQueryAfterTransport $q1Seq $openOut.Identity $false '' ''
                        } elseif ((Test-HasProp $openOut 'QuerySubmitted') -and [bool]$openOut.QuerySubmitted) {
                            $synthInfo = [pscustomobject]@{
                                QuerySubmitted = $true
                                QueryCompleted = ((Test-HasProp $openOut 'QueryCompleted') -and [bool]$openOut.QueryCompleted)
                                CancelAttempted = ((Test-HasProp $openOut 'QueryCancelAttempted') -and [bool]$openOut.QueryCancelAttempted)
                                CancelCompleted = ((Test-HasProp $openOut 'QueryCancelCompleted') -and [bool]$openOut.QueryCancelCompleted)
                                UnknownInFlight = ((Test-HasProp $openOut 'QueryUnknownInFlight') -and [bool]$openOut.QueryUnknownInFlight)
                                FormatInvalid = ((Test-HasProp $openOut 'QueryFormatInvalid') -and [bool]$openOut.QueryFormatInvalid)
                                Win32Error = if (Test-HasProp $openOut 'Win32Error') { [int]$openOut.Win32Error } else { 0 }
                                BytesReturned = if (Test-HasProp $openOut 'QueryBytesReturned') { [uint32]$openOut.QueryBytesReturned } else { [uint32]0 }
                                Succeeded = [bool]$openOut.Opened
                            }
                            & $settleIdentityQueryAfterTransport $q1Seq $synthInfo $false '' ''
                        } else {
                            & $settleIdentityQueryAfterTransport $q1Seq $null $true '' ''
                        }
                        if ($idq.UnknownInFlight) {
                            & $persistIdentityQueryState -ReasonCode 'IdentityQueryCancelUnconfirmedInFlight' -DetailText 'OpenBoundHandleFn reported unconfirmed in-flight identity query.'
                            throw "Refusing A-1 WRDD probe because upper IOCTL_MARCO_A1_QUERY_IDENTITY completion/cancel is unconfirmed in flight (Win32=$($idq.LastWin32Error))."
                        }
                        if ($idq.FormatInvalid) {
                            & $persistIdentityQueryState -ReasonCode 'IdentityQueryFormatInvalid' -DetailText "OpenBoundHandleFn reported short/malformed identity payload (Bytes=$($idq.LastBytesReturned))."
                            throw "Refusing A-1 WRDD probe due to IdentityQueryFormatInvalid (BytesReturned=$($idq.LastBytesReturned))."
                        }
                        if ([bool]$openOut.Opened -and $null -ne $openOut.Identity -and -not [string]::IsNullOrWhiteSpace([string]$openOut.InterfacePath)) {
                            $interfacePath = [string]$openOut.InterfacePath
                            $boundHandle = $openOut.BoundHandle
                            $boundHandleIdentity = $openOut.Identity
                            $readyPnpSeq = & $armLivePnpReadBeforeObservation 'ReadyDeviceVerify'
                            $readyProps = if ($null -ne $readPropsFn) { & $readPropsFn ([string]$savedIntel.InstanceId) } else { Read-ProbeProperties ([string]$savedIntel.InstanceId) }
                            break
                        }
                    } else {
                        & $settleIdentityQueryAfterTransport $q1Seq $null $true '' ''
                    }
                } elseif ($null -ne $waitIfaceFn) {
                    $interfacePath = & $waitIfaceFn ([string]$savedIntel.InstanceId)
                    if (-not [string]::IsNullOrWhiteSpace($interfacePath)) {
                        $idq.HandlesOpened = 1
                        $boundHandle = [pscustomobject]@{
                            InterfacePath = [string]$interfacePath
                            DeviceInstanceId = [string]$savedIntel.InstanceId
                            SyntheticSeamHandle = $true
                        }
                        if ($null -ne $requeryBoundHandleFn) {
                            $q1Seq = & $armIdentityQueryBeforeTransport 'ReadyOpenAndQuery'
                            $boundHandleIdentity = & $requeryBoundHandleFn $boundHandle
                            & $settleIdentityQueryAfterTransport $q1Seq $boundHandleIdentity $false '' ''
                            if ($idq.UnknownInFlight) {
                                & $persistIdentityQueryState -ReasonCode 'IdentityQueryCancelUnconfirmedInFlight' -DetailText 'RequeryBoundHandleIdentityFn reported unconfirmed in-flight identity query.'
                                throw 'Refusing A-1 WRDD probe because identity query completion/cancel is unconfirmed in flight.'
                            }
                            if ($idq.FormatInvalid) {
                                & $persistIdentityQueryState -ReasonCode 'IdentityQueryFormatInvalid' -DetailText 'RequeryBoundHandleIdentityFn reported short/malformed identity payload.'
                                throw 'Refusing A-1 WRDD probe due to IdentityQueryFormatInvalid.'
                            }
                        } else {
                            $boundHandleIdentity = [pscustomobject]@{
                                Succeeded = $true
                                Win32Error = 0
                                InterfacePath = [string]$interfacePath
                                PolicyMode = [uint32]$expectedPolicyInt
                                PnpEpoch = $script:A1DefaultSeamPnpEpoch
                                TargetHardwareIdVerified = $true
                                PdoNameVerified = $true
                                ProbeExecuted = $false
                                Removed = $false
                                DeviceInstanceToken = $script:A1DefaultSeamDeviceToken
                                ArrivalEpochToken = $script:A1DefaultSeamArrivalToken
                                PrepareHardwareUtc100ns = [int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc
                                PdoNameAscii = $boundPdoName
                            }
                            $idq.Completed = $true
                            $idq.UnknownInFlight = $false
                        }
                        $readyPnpSeq = & $armLivePnpReadBeforeObservation 'ReadyDeviceVerify'
                        $readyProps = if ($null -ne $readPropsFn) { & $readPropsFn ([string]$savedIntel.InstanceId) } else { Read-ProbeProperties ([string]$savedIntel.InstanceId) }
                        break
                    }
                }
                if ($useSeams -and (-not $enableReadyPollingInSeams)) { break }
                if ($readyPollIntervalMs -gt 0) { Start-Sleep -Milliseconds $readyPollIntervalMs }
            } while ($swIface.Elapsed.TotalSeconds -lt $readyPollDeadlineSec)

            if ([string]::IsNullOrWhiteSpace($interfacePath)) {
                $interfaceNotReadyFlag = $true
                try {
                    Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                        -LastRecoveryReason 'BoundInterfaceNotReadyNeverSubmitted' `
                        -LastRecoveryDetail 'Candidate A-1 device interface did not appear within 8 seconds after verified binding; zero WRDD IOCTL submitted.' `
                        -A1ProbeState (& $buildA1State $false)
                } catch {}
                throw 'Candidate A-1 device interface did not appear within 8 seconds after binding.'
            }
            $timeline.InterfaceReadyUtc = [datetime]::UtcNow.ToString('o')

            # R24 P1-2, R27 P2, R28 P1-3, R31 P1-3B & Post-Ready unification:
            # Shared two-pass PnP sample evaluator: ALWAYS check EVERY present non-empty field for EXPLICIT CONTRADICTIONS
            # first (InstanceId, HardwareIds, Service, DriverInfPath, DriverVersion, PDOName, LastArrivalDate) BEFORE
            # classifying missing/empty fields! Record DriverProvider/Healthy separately without treating provider/health
            # anomalies as target replacement conflicts.
            $expectedTargetHardwareId = if ((Test-HasProp $savedIntel 'HardwareId') -and -not [string]::IsNullOrWhiteSpace([string]$savedIntel.HardwareId)) {
                ([string]$savedIntel.HardwareId).Trim()
            } else {
                [string]$ProbeHardwareId
            }
            $inspectPnpSampleAgainstPinnedTarget = {
                param($SampleProps, [string]$PhaseTag, [int64]$PinnedArrivalFt)
                $obsInst = if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'InstanceId') -and $null -ne $SampleProps.InstanceId) { ([string]$SampleProps.InstanceId).Trim() } else { '' }
                $obsSvc  = if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'Service') -and $null -ne $SampleProps.Service) { ([string]$SampleProps.Service).Trim() } else { '' }
                $obsInf  = if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'DriverInfPath') -and $null -ne $SampleProps.DriverInfPath) { ([string]$SampleProps.DriverInfPath).Trim() } else { '' }
                $obsVer  = if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'DriverVersion') -and $null -ne $SampleProps.DriverVersion) { ([string]$SampleProps.DriverVersion).Trim() } else { '' }
                $obsPdo  = if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'PDOName') -and $null -ne $SampleProps.PDOName) { ([string]$SampleProps.PDOName).Trim() } else { '' }
                $obsHwIds = [System.Collections.Generic.List[string]]::new()
                if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'HardwareIds') -and $null -ne $SampleProps.HardwareIds) {
                    foreach ($hwItem in @($SampleProps.HardwareIds)) {
                        if ($null -ne $hwItem -and -not [string]::IsNullOrWhiteSpace([string]$hwItem)) {
                            $obsHwIds.Add(([string]$hwItem).Trim())
                        }
                    }
                }
                $obsProvider = if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'DriverProvider') -and $null -ne $SampleProps.DriverProvider) {
                    ([string]$SampleProps.DriverProvider).Trim()
                } elseif ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'Provider') -and $null -ne $SampleProps.Provider) {
                    ([string]$SampleProps.Provider).Trim()
                } else { '' }
                $hasProbCode = $false
                [uint32]$obsProbCodeVal = 0
                if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'ProblemCode') -and $null -ne $SampleProps.ProblemCode -and "$($SampleProps.ProblemCode)" -ne '') {
                    try { $obsProbCodeVal = [uint32]$SampleProps.ProblemCode; $hasProbCode = $true } catch {}
                }
                $hasDevStatus = $false
                [uint32]$obsDevStatusVal = 0
                if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'DevNodeStatus') -and $null -ne $SampleProps.DevNodeStatus -and "$($SampleProps.DevNodeStatus)" -ne '') {
                    try { $obsDevStatusVal = [uint32]$SampleProps.DevNodeStatus; $hasDevStatus = $true } catch {}
                }
                $obsDevStatusHex = if ($hasDevStatus) { ('0x{0:X8}' -f $obsDevStatusVal) } else { $null }
                # R32 P2-1: Derive device health from production ProblemCode & DevNodeStatus (DN_STARTED=0x8,
                # DN_HAS_PROBLEM=0x400) whenever synthetic Healthy property is absent; keep unknown ($null) when
                # keys are incomplete; always preserve raw ProblemCode/DevNodeStatus independent of target conflict!
                $obsHealthy = $null
                $obsHealthSource = 'UnknownInsufficientKeys'
                if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'Healthy') -and $null -ne $SampleProps.Healthy) {
                    $obsHealthy = [bool]$SampleProps.Healthy
                    $obsHealthSource = 'ExplicitProperty'
                } elseif ($hasProbCode -and $hasDevStatus) {
                    $obsHealthy = (($obsProbCodeVal -eq [uint32]0) -and (($obsDevStatusVal -band [uint32]0x00000008) -ne 0) -and (($obsDevStatusVal -band [uint32]0x00000400) -eq 0))
                    $obsHealthSource = 'DerivedFromDevNodeAndProblemCode'
                }
                $obsArrFt = $null
                if ($null -ne $SampleProps -and (Test-HasProp $SampleProps 'LastArrivalDate') -and $SampleProps.LastArrivalDate -is [datetime]) {
                    $obsArrFt = [int64]$SampleProps.LastArrivalDate.ToUniversalTime().ToFileTimeUtc()
                }
                if (-not [string]::IsNullOrWhiteSpace($obsVer)) {
                    $a1RunBox.ObservedDriverVersion = $obsVer
                }
                if ($obsHwIds.Count -gt 0) { $a1RunBox.ObservedHardwareIds = $obsHwIds.ToArray() }
                if (-not [string]::IsNullOrWhiteSpace($obsProvider)) { $a1RunBox.ObservedDriverProvider = $obsProvider }
                # R33 P2-1: Atomically overwrite the entire top-level health summary from the latest PnP observation
                # so missing fields in a later phase NEVER remain stitched to stale values from an earlier phase,
                # while preserving every phase's complete snapshot in ObservedHealthHistory!
                $a1RunBox.ObservedHealthPhase = $PhaseTag
                $a1RunBox.ObservedProblemCode = if ($hasProbCode) { $obsProbCodeVal } else { $null }
                $a1RunBox.ObservedDevNodeStatus = if ($hasDevStatus) { $obsDevStatusVal } else { $null }
                $a1RunBox.ObservedDevNodeStatusHex = $obsDevStatusHex
                $a1RunBox.ObservedHealthy = $obsHealthy
                $a1RunBox.ObservedHealthSource = $obsHealthSource
                $a1RunBox.ObservedHealthHistory.Add([ordered]@{
                    Phase = $PhaseTag
                    ObservedUtc = [datetime]::UtcNow.ToString('o')
                    DriverProvider = if (-not [string]::IsNullOrWhiteSpace($obsProvider)) { $obsProvider } else { $null }
                    Healthy = $obsHealthy
                    HealthSource = $obsHealthSource
                    ProblemCode = if ($hasProbCode) { $obsProbCodeVal } else { $null }
                    DevNodeStatus = if ($hasDevStatus) { $obsDevStatusVal } else { $null }
                    DevNodeStatusHex = $obsDevStatusHex
                })
                $hasDiagAnomaly = (
                    (-not [string]::IsNullOrWhiteSpace($obsProvider) -and -not [string]::Equals($obsProvider, 'MarcoDrop UMDF contributors', [StringComparison]::OrdinalIgnoreCase)) -or
                    ($null -ne $obsHealthy -and (-not [bool]$obsHealthy)) -or
                    ($hasProbCode -and $obsProbCodeVal -ne [uint32]0) -or
                    ($hasDevStatus -and (($obsDevStatusVal -band [uint32]0x00000400) -ne 0))
                )
                if ($hasDiagAnomaly) {
                    $a1RunBox.ObservedPnpDiagnostics.Add([ordered]@{
                        Phase = $PhaseTag
                        DriverProvider = $obsProvider
                        Healthy = $obsHealthy
                        HealthSource = $obsHealthSource
                        ProblemCode = if ($hasProbCode) { $obsProbCodeVal } else { $null }
                        DevNodeStatus = if ($hasDevStatus) { $obsDevStatusVal } else { $null }
                        DevNodeStatusHex = $obsDevStatusHex
                    })
                }
                $isReady = ($PhaseTag -ceq 'ReadyDeviceVerify')
                $contradictions = [System.Collections.Generic.List[string]]::new()
                if (-not [string]::IsNullOrWhiteSpace($obsInst) -and -not [string]::Equals($obsInst, [string]$savedIntel.InstanceId, [StringComparison]::OrdinalIgnoreCase)) {
                    $contradictions.Add($(if ($isReady) { 'TargetInstanceMismatch' } else { 'PostReadyInstanceIdChanged' }))
                }
                # R31 P1-3B: Non-empty live PnP HardwareIds explicitly excluding expected AX101 HWID is an explicit target contradiction!
                if ($obsHwIds.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($expectedTargetHardwareId)) {
                    $hwMatched = $false
                    foreach ($hwCand in $obsHwIds) {
                        if ([string]::Equals($hwCand, $expectedTargetHardwareId, [StringComparison]::OrdinalIgnoreCase)) {
                            $hwMatched = $true; break
                        }
                    }
                    if (-not $hwMatched) {
                        $contradictions.Add($(if ($isReady) { 'ReadyDeviceHardwareIdMismatch' } else { 'PostReadyHardwareIdChanged' }))
                    }
                }
                if (-not [string]::IsNullOrWhiteSpace($obsSvc) -and $obsSvc -cne 'WUDFRd') {
                    $contradictions.Add($(if ($isReady) { 'ReadyDeviceServiceMismatch' } else { 'PostReadyServiceChanged' }))
                }
                if (-not [string]::IsNullOrWhiteSpace($obsInf) -and -not [string]::Equals($obsInf, $published, [StringComparison]::OrdinalIgnoreCase)) {
                    $contradictions.Add($(if ($isReady) { 'ReadyDeviceDriverInfMismatch' } else { 'PostReadyDriverInfChanged' }))
                }
                # R29 P1-2: Compare non-empty live PnP DriverVersion against THIS session's verified INF DriverVersion!
                if (-not [string]::IsNullOrWhiteSpace($obsVer) -and -not [string]::IsNullOrWhiteSpace($driverVersion) -and
                    -not [string]::Equals($obsVer, $driverVersion, [StringComparison]::OrdinalIgnoreCase)) {
                    $contradictions.Add($(if ($isReady) { 'ReadyDeviceDriverVersionMismatch' } else { 'PostReadyDriverVersionChanged' }))
                }
                if (-not [string]::IsNullOrWhiteSpace($obsPdo) -and ($obsPdo -notmatch '\A\\Device\\[^\s]+\z' -or -not [string]::Equals($obsPdo, $boundPdoName, [StringComparison]::OrdinalIgnoreCase))) {
                    $contradictions.Add($(if ($isReady) { 'TargetPdoChangedBeforeSubmit' } else { 'PostReadyTargetPdoChanged' }))
                }
                if ($null -ne $obsArrFt -and $PinnedArrivalFt -gt 0L -and [Math]::Abs($obsArrFt - $PinnedArrivalFt) -gt 10000L) {
                    $contradictions.Add($(if ($isReady) { 'ConflictingCanonicalArrivalEvidence' } else { 'PostReadyArrivalEpochChanged' }))
                }

                $missing = [System.Collections.Generic.List[string]]::new()
                if ([string]::IsNullOrWhiteSpace($obsInst)) { $missing.Add($(if ($isReady) { 'ReadyDeviceMissingInstanceId' } else { 'PostReadyMissingInstanceId' })) }
                if ([string]::IsNullOrWhiteSpace($obsSvc))  { $missing.Add($(if ($isReady) { 'ReadyDeviceMissingService' } else { 'PostReadyMissingService' })) }
                if ([string]::IsNullOrWhiteSpace($obsInf))  { $missing.Add($(if ($isReady) { 'ReadyDeviceMissingDriverInfPath' } else { 'PostReadyMissingDriverInfPath' })) }
                if ([string]::IsNullOrWhiteSpace($obsVer))  { $missing.Add($(if ($isReady) { 'ReadyDeviceMissingDriverVersion' } else { 'PostReadyMissingDriverVersion' })) }
                if ([string]::IsNullOrWhiteSpace($obsPdo))  { $missing.Add($(if ($isReady) { 'ReadyDeviceMissingTargetPdoName' } else { 'PostReadyMissingTargetPdoName' })) }
                if ($null -eq $obsArrFt)                    { $missing.Add($(if ($isReady) { 'MissingCanonicalArrivalEvidence' } else { 'PostReadyMissingArrivalTime' })) }

                return [pscustomobject]@{
                    HasContradiction = ($contradictions.Count -gt 0)
                    Contradictions = $contradictions.ToArray()
                    FirstContradiction = if ($contradictions.Count -gt 0) { $contradictions[0] } else { '' }
                    HasMissing = ($missing.Count -gt 0)
                    MissingFields = $missing.ToArray()
                    FirstMissing = if ($missing.Count -gt 0) { $missing[0] } else { '' }
                    InstanceId = $obsInst; HardwareIds = $obsHwIds.ToArray(); ExpectedHardwareId = $expectedTargetHardwareId
                    DriverProvider = $obsProvider; Healthy = $obsHealthy; HealthSource = $obsHealthSource
                    ProblemCode = if ($hasProbCode) { $obsProbCodeVal } else { $null }
                    DevNodeStatus = if ($hasDevStatus) { $obsDevStatusVal } else { $null }
                    DevNodeStatusHex = $obsDevStatusHex
                    Service = $obsSvc; DriverInfPath = $obsInf; DriverVersion = $obsVer; ExpectedDriverVersion = $driverVersion; PDOName = $obsPdo; ArrivalFileTimeUtc = $obsArrFt
                }
            }

            $pinnedReadyFt = if ($null -ne $bindingEvidenceCheck -and $null -ne $bindingEvidenceCheck.BoundArrivalFileTimeUtc) { [int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc } else { 0L }
            $readyPnpEval = & $inspectPnpSampleAgainstPinnedTarget $readyProps 'ReadyDeviceVerify' $pinnedReadyFt
            $obsInstanceId = $readyPnpEval.InstanceId
            $readyService  = $readyPnpEval.Service
            $readyInfPath  = $readyPnpEval.DriverInfPath
            $readyPdoName  = $readyPnpEval.PDOName
            $targetInstanceMatched = (-not [string]::IsNullOrWhiteSpace($obsInstanceId) -and [string]::Equals($obsInstanceId, [string]$savedIntel.InstanceId, [StringComparison]::OrdinalIgnoreCase))

            # Check Ready bound-handle identity AND canonical disk consistency BEFORE accepting any pure missing-field classification!
            $handleIdValid = (
                $null -ne $boundHandleIdentity -and
                [bool]$boundHandleIdentity.Succeeded -and
                (-not [bool]$boundHandleIdentity.Removed) -and
                [bool]$boundHandleIdentity.TargetHardwareIdVerified -and
                [bool]$boundHandleIdentity.PdoNameVerified -and
                ([int]$boundHandleIdentity.PolicyMode -eq $expectedPolicyInt) -and
                ([uint32]$boundHandleIdentity.PnpEpoch -gt 0) -and
                ([uint64]$boundHandleIdentity.DeviceInstanceToken -gt 0) -and
                ([uint64]$boundHandleIdentity.ArrivalEpochToken -gt 0) -and
                [string]::Equals([string]$boundHandleIdentity.PdoNameAscii, $boundPdoName, [StringComparison]::OrdinalIgnoreCase)
            )
            if ($readyPnpEval.HasContradiction) {
                $bindingOwnershipConflict = $true; $targetPdoConflict = $true; $targetEpochConflict = $true; $targetPdoVerified = $false
                $targetConflictPhase = 'ReadyDeviceVerify'; $targetConflictReason = $readyPnpEval.FirstContradiction
                $allC = ($readyPnpEval.Contradictions -join ', ')
                $missNote = if ($readyPnpEval.HasMissing) { "; also missing: $($readyPnpEval.MissingFields -join ', ')" } else { '' }
                [void](& $persistConfirmedConflict $targetConflictReason "Refused A-1 WRDD IOCTL at ReadyDeviceVerify due to explicit target contradiction(s) [$allC] (obsInst='$obsInstanceId', obsSvc='$readyService', obsInf='$readyInfPath', obsVer='$($readyPnpEval.DriverVersion)', expVer='$driverVersion', obsPdo='$readyPdoName', boundPdo='$boundPdoName', obsArr=$($readyPnpEval.ArrivalFileTimeUtc), pinnedA=$pinnedReadyFt$missNote).")
                throw "Refusing A-1 WRDD IOCTL due to $targetConflictReason ($allC; obsVer='$($readyPnpEval.DriverVersion)', expVer='$driverVersion'$missNote)."
            }
            if (-not $handleIdValid) {
                $targetPdoConflict = $true; $targetEpochConflict = $true; $bindingOwnershipConflict = $true; $targetPdoVerified = $false
                $targetConflictPhase = 'ReadyBoundHandleVerify'; $targetConflictReason = 'BoundHandleIdentityMismatchAtReady'
                $hidPdo = if ($null -ne $boundHandleIdentity) { [string]$boundHandleIdentity.PdoNameAscii } else { '' }
                [void](& $persistConfirmedConflict 'BoundHandleIdentityMismatchAtReady' "Refused A-1 WRDD IOCTL: opened handle identity (PDO='$hidPdo') failed Ready target/epoch verification against '$boundPdoName'.")
                throw "Refusing A-1 WRDD IOCTL due to BoundHandleIdentityMismatchAtReady (handlePdo='$hidPdo', boundPdo='$boundPdoName')."
            }

            $readySampleShim = [pscustomobject]@{
                InstanceId = $obsInstanceId
                PublishedInf = $readyInfPath
                PDOName = $readyPdoName
                LastArrivalDate = if ($null -ne $readyProps -and (Test-HasProp $readyProps 'LastArrivalDate')) { $readyProps.LastArrivalDate } else { $null }
            }
            $bindingEvidenceCheck = Test-BoundArrivalEvidencePersisted -WatchdogHandle $watchdogHandle `
                -ExpectedPublishedInf $published -ReadySample $readySampleShim `
                -ExpectedInstanceId ([string]$savedIntel.InstanceId) -RequireTargetPdo -ExpectedPdoName $boundPdoName -RequireA1NeverSubmitted
            if (-not $bindingEvidenceCheck.Verified -and ($bindingEvidenceCheck.ArrivalConflict -or $bindingEvidenceCheck.PdoConflict)) {
                $missingDesc = ($bindingEvidenceCheck.MissingItems -join ', ')
                $bindingOwnershipConflict = $true; $targetPdoConflict = $true; $targetEpochConflict = $true; $targetPdoVerified = $false
                $conflictCode = if ($bindingEvidenceCheck.PdoConflict) { 'TargetPdoConflict' } else { 'ConflictingCanonicalArrivalEvidence' }
                $targetConflictPhase = 'ReadyDeviceVerify'; $targetConflictReason = $conflictCode
                [void](& $persistConfirmedConflict $conflictCode "Refused A-1 WRDD IOCTL due to conflicting target/arrival evidence ($missingDesc).")
                throw "Refusing A-1 WRDD IOCTL due to $conflictCode ($missingDesc)."
            }
            if ($readyPnpEval.HasMissing) {
                $missCode = $readyPnpEval.FirstMissing
                $allM = ($readyPnpEval.MissingFields -join ', ')
                $readyEvidenceMissing = $true; $readyEvidenceMissingReason = $missCode; $targetPdoVerified = $false
                & $settleLivePnpReadAfterObservation $readyPnpSeq -ReasonCode $missCode `
                    -DetailText "Refused A-1 WRDD IOCTL: ready PnP device read lacked required field(s) [$allM] with zero contradicting fields; no confirmed target conflict latched."
                throw "Refusing A-1 WRDD IOCTL due to $missCode ($allM)."
            }
            if (-not $bindingEvidenceCheck.Verified) {
                $missingDesc = ($bindingEvidenceCheck.MissingItems -join ', ')
                $readyEvidenceMissing = $true; $readyEvidenceMissingReason = 'MissingCanonicalArrivalEvidence'; $targetPdoVerified = $false
                & $settleLivePnpReadAfterObservation $readyPnpSeq -ReasonCode 'MissingCanonicalArrivalEvidence' `
                    -DetailText "Refused A-1 WRDD IOCTL because Ready arrival/canonical evidence was incomplete ($missingDesc); no confirmed target conflict latched."
                throw "Refusing A-1 WRDD IOCTL due to MissingCanonicalArrivalEvidence ($missingDesc)."
            }
            # R30 P1-1: Ready live PnP observation + bound handle + canonical arrival ALL verified same target -> settle LivePnpRead #1!
            & $settleLivePnpReadAfterObservation $readyPnpSeq -ReasonCode '' -DetailText '' -StrictAllThree

            $verifyLiveAndBoundHandleTarget = {
                param([string]$PhaseName)
                $pinnedFt = [int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc
                # R30 P1-1: Arm & 3/3 read-back verify PendingVerdict (OperationKind='LivePnpRead') STRICTLY BEFORE reading live PnP!
                $pnpSeqUsed = & $armLivePnpReadBeforeObservation $PhaseName
                $liveP = if ($null -ne $readPropsFn) { & $readPropsFn ([string]$savedIntel.InstanceId) } else { Read-ProbeProperties ([string]$savedIntel.InstanceId) }
                $pnpCheck = & $inspectPnpSampleAgainstPinnedTarget $liveP $PhaseName $pinnedFt
                $liveInst = $pnpCheck.InstanceId
                $liveInf  = $pnpCheck.DriverInfPath
                $livePdo  = $pnpCheck.PDOName
                $liveArrFt = $pnpCheck.ArrivalFileTimeUtc
                $reason = 'Verified'
                $missingOnly = $false
                $conflictAlreadyPersisted = $false

                if ($pnpCheck.HasContradiction) {
                    $reason = $pnpCheck.FirstContradiction
                    $a1RunBox.TargetPdoConflict = $true
                    $a1RunBox.TargetEpochConflict = $true
                    $a1RunBox.TargetConflictPhase = $PhaseName
                    $a1RunBox.TargetConflictReason = $reason
                    $allC2 = ($pnpCheck.Contradictions -join ', ')
                    $missNote2 = if ($pnpCheck.HasMissing) { "; also missing: $($pnpCheck.MissingFields -join ', ')" } else { '' }
                    [void](& $persistConfirmedConflict $reason "Refused A-1 WRDD at $PhaseName due to explicit PnP contradiction(s) [$allC2] (livePdo='$livePdo', liveInf='$liveInf', liveVer='$($pnpCheck.DriverVersion)', expVer='$driverVersion', liveArrival=$liveArrFt, expectedA=$pinnedFt$missNote2).")
                    $conflictAlreadyPersisted = $true
                } elseif ($pnpCheck.HasMissing) {
                    # R28/R30: Pure missing field (e.g. PostReadyMissingDriverInfPath) with zero contradicting fields
                    # refuses WRDD and settles LivePnpRead WITHOUT latching TargetPdoConflict so later complete-evidence recovery succeeds!
                    $reason = $pnpCheck.FirstMissing
                    $missingOnly = $true
                    $a1RunBox.ReadyEvidenceMissing = $true
                    $a1RunBox.ReadyEvidenceMissingReason = $reason
                    if ($PhaseName -ceq 'BeforeWrddDispatch') {
                        $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                        $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                    }
                    $allM2 = ($pnpCheck.MissingFields -join ', ')
                    & $settleLivePnpReadAfterObservation $pnpSeqUsed -ReasonCode $reason `
                        -DetailText "Refused A-1 WRDD at $PhaseName because live PnP read lacked [$allM2] with zero contradicting fields; no target conflict latched."
                } else {
                    # Live PnP read confirmed same target with zero contradictions and zero missing fields -> settle LivePnpRead!
                    & $settleLivePnpReadAfterObservation $pnpSeqUsed -ReasonCode '' -DetailText ''
                }

                # Same-handle read-only identity confirmation (ZERO re-enumeration, ZERO CreateFileW, ZERO WRDD!)
                # R27/R28 P1-1: Arm & verify 3/3 per-query sequence BEFORE entering transport; NEVER settle Completed=true
                # on disk before evaluating target/epoch ownership! Commit completion + verdict atomically in ONE write!
                $curHid = $boundHandleIdentity
                $didQueryHandle = $false
                $querySeqUsed = 0
                $queryUnknown = $false
                $queryFmtBad = $false
                if ($reason -ceq 'Verified') {
                    if (($useNativeClientPath -and $null -ne $boundHandle) -or ($null -ne $requeryBoundHandleFn)) {
                        $querySeqUsed = & $armIdentityQueryBeforeTransport $PhaseName
                        if ($useNativeClientPath -and $null -ne $boundHandle) {
                            $curHid = [MarcoDrop.AcpiA1Client]::RequeryIdentityOnHandle($boundHandle)
                            $didQueryHandle = $true
                        } else {
                            $curHid = & $requeryBoundHandleFn $boundHandle
                            $didQueryHandle = $true
                        }
                        if ($null -ne $curHid) {
                            # Update in-memory telemetry ONLY (SkipDiskPersist!) until full ownership verdict is computed!
                            & $settleIdentityQueryAfterTransport $querySeqUsed $curHid $false '' '' 'PendingEvaluation' -SkipDiskPersist
                            $curHdrValid = ((Test-HasProp $curHid 'HeaderAndSizeValid') -and [bool]$curHid.HeaderAndSizeValid)
                            if ($idq.UnknownInFlight) {
                                $queryUnknown = $true
                                $reason = 'IdentityQueryCancelUnconfirmedInFlight'
                                $idq.Verdict = 'UnknownInFlight'
                                & $persistIdentityQueryState -ReasonCode 'IdentityQueryCancelUnconfirmedInFlight' `
                                    -DetailText "Same-handle identity query #$querySeqUsed ($PhaseName) completion/cancel is unconfirmed in flight."
                            } elseif ($idq.FormatInvalid -and (-not $curHdrValid)) {
                                $queryFmtBad = $true
                                $reason = 'IdentityQueryFormatInvalid'
                                $idq.Verdict = 'FormatInvalid'
                                $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                                $a1RunBox.PendingVerdictOperationKind = $null
                                $a1RunBox.PendingVerdictOperationSequence = 0
                                $a1RunBox.ConfirmedVerdictOperationKind = 'IdentityQuery'
                                $a1RunBox.ConfirmedVerdictOperationSequence = $querySeqUsed
                                & $persistIdentityQueryState -ReasonCode 'IdentityQueryFormatInvalid' `
                                    -DetailText "Same-handle identity query #$querySeqUsed ($PhaseName) returned short/malformed payload (Bytes=$($idq.LastBytesReturned), Reason=$($idq.LastFailureReason)); no target conflict latched."
                            } else {
                                $curZeroTxViol = ((Test-HasProp $curHid 'ZeroTxInvariantViolated') -and [bool]$curHid.ZeroTxInvariantViolated)
                                $hidOk = (
                                    [bool]$curHid.Succeeded -and
                                    (-not $curZeroTxViol) -and
                                    (-not [bool]$curHid.Removed) -and
                                    [bool]$curHid.TargetHardwareIdVerified -and
                                    [bool]$curHid.PdoNameVerified -and
                                    ([int]$curHid.PolicyMode -eq $expectedPolicyInt) -and
                                    ([uint32]$curHid.PnpEpoch -eq [uint32]$boundHandleIdentity.PnpEpoch) -and
                                    ([uint64]$curHid.DeviceInstanceToken -eq [uint64]$boundHandleIdentity.DeviceInstanceToken) -and
                                    ([uint64]$curHid.ArrivalEpochToken -eq [uint64]$boundHandleIdentity.ArrivalEpochToken) -and
                                    [string]::Equals([string]$curHid.PdoNameAscii, $boundPdoName, [StringComparison]::OrdinalIgnoreCase)
                                )
                                if (-not $hidOk) {
                                    $a1RunBox.ObservedPolicyMode = [int]$curHid.PolicyMode
                                    if ([int]$curHid.PolicyMode -ne $expectedPolicyInt) { $a1RunBox.PolicyModeMismatch = $true }
                                    if ($curZeroTxViol) { $a1RunBox.ZeroTxInvariantViolated = $true }
                                    $pdoOrEpBad = ([bool]$curHid.Removed -or (-not [bool]$curHid.TargetHardwareIdVerified) -or (-not [bool]$curHid.PdoNameVerified) -or ([uint32]$curHid.PnpEpoch -ne [uint32]$boundHandleIdentity.PnpEpoch) -or ([uint64]$curHid.DeviceInstanceToken -ne [uint64]$boundHandleIdentity.DeviceInstanceToken) -or ([uint64]$curHid.ArrivalEpochToken -ne [uint64]$boundHandleIdentity.ArrivalEpochToken) -or (-not [string]::Equals([string]$curHid.PdoNameAscii, $boundPdoName, [StringComparison]::OrdinalIgnoreCase)))
                                    $reason = if ($pdoOrEpBad -and $curZeroTxViol) { 'PostReadyBoundHandleIdentityAndZeroTxConflict' } elseif ($pdoOrEpBad) { 'PostReadyBoundHandleEpochChanged' } elseif ($curZeroTxViol) { 'PostReadyBoundHandleZeroTxViolation' } elseif ([int]$curHid.PolicyMode -ne $expectedPolicyInt) { 'PostReadyBoundHandlePolicyModeChanged' } else { 'PostReadyBoundHandleEpochChanged' }
                                    $a1RunBox.TargetPdoConflict = $true
                                    $a1RunBox.TargetEpochConflict = $true
                                    $a1RunBox.TargetConflictPhase = $PhaseName
                                    $a1RunBox.TargetConflictReason = $reason
                                    $idq.Verdict = 'TargetConflict'
                                    # R28 P1-1: ATOMIC commit of Query settlement + TargetPdoConflict/TargetEpochConflict TOGETHER!
                                    [void](& $persistConfirmedConflict $reason `
                                        "Refused A-1 WRDD at $PhaseName due to $reason on query #$querySeqUsed (obsEpoch=$($curHid.PnpEpoch), expEpoch=$($boundHandleIdentity.PnpEpoch), obsPdo='$($curHid.PdoNameAscii)', expPdo='$boundPdoName', obsPolicy=$($curHid.PolicyMode), expPolicy=$expectedPolicyInt, zeroTxViol=$curZeroTxViol, removed=$($curHid.Removed)).")
                                    $conflictAlreadyPersisted = $true
                                } else {
                                    $a1RunBox.ObservedPolicyMode = [int]$curHid.PolicyMode
                                    $idq.Verdict = 'VerifiedSameTarget'
                                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                                    $a1RunBox.PendingVerdictOperationKind = $null
                                    $a1RunBox.PendingVerdictOperationSequence = 0
                                    $a1RunBox.PendingVerdictOperationPhase = $null
                                    $a1RunBox.ConfirmedVerdictOperationKind = 'IdentityQuery'
                                    $a1RunBox.ConfirmedVerdictOperationSequence = $querySeqUsed
                                    & $persistIdentityQueryState -ReasonCode '' -DetailText ''
                                }
                            }
                        } else {
                            & $settleIdentityQueryAfterTransport $querySeqUsed $null $true '' '' 'VerifiedSameTarget'
                        }
                    } else {
                        $hidOk = (
                            $null -ne $curHid -and
                            [bool]$curHid.Succeeded -and
                            (-not [bool]$curHid.Removed) -and
                            [bool]$curHid.TargetHardwareIdVerified -and
                            [bool]$curHid.PdoNameVerified -and
                            ([int]$curHid.PolicyMode -eq $expectedPolicyInt) -and
                            ([uint32]$curHid.PnpEpoch -eq [uint32]$boundHandleIdentity.PnpEpoch) -and
                            ([uint64]$curHid.DeviceInstanceToken -eq [uint64]$boundHandleIdentity.DeviceInstanceToken) -and
                            ([uint64]$curHid.ArrivalEpochToken -eq [uint64]$boundHandleIdentity.ArrivalEpochToken) -and
                            [string]::Equals([string]$curHid.PdoNameAscii, $boundPdoName, [StringComparison]::OrdinalIgnoreCase)
                        )
                        if (-not $hidOk) {
                            $reason = 'PostReadyBoundHandleEpochChanged'
                            $a1RunBox.TargetPdoConflict = $true; $a1RunBox.TargetEpochConflict = $true
                            $a1RunBox.TargetConflictPhase = $PhaseName; $a1RunBox.TargetConflictReason = $reason
                            [void](& $persistConfirmedConflict $reason "Refused A-1 WRDD at $PhaseName due to PostReadyBoundHandleEpochChanged.")
                            $conflictAlreadyPersisted = $true
                        }
                    }
                }
                return [ordered]@{
                    Phase = $PhaseName
                    Verified = ($reason -ceq 'Verified')
                    Reason = $reason
                    MissingEvidenceOnly = $missingOnly
                    ConflictAlreadyPersisted = $conflictAlreadyPersisted
                    IdentityQueriedOnHandle = $didQueryHandle
                    IdentityQuerySequence = $querySeqUsed
                    IdentityQueryUnknownInFlight = $queryUnknown
                    IdentityQueryFormatInvalid = $queryFmtBad
                    LiveInstanceId = $liveInst
                    LiveDriverInfPath = $liveInf
                    LivePdoName = $livePdo
                    LiveArrivalFileTimeUtc = $liveArrFt
                    ExpectedArrivalFileTimeUtc = $pinnedFt
                    HandlePnpEpoch = if ($null -ne $curHid) { [uint32]$curHid.PnpEpoch } else { $null }
                    HandleDeviceToken = if ($null -ne $curHid) { [uint64]$curHid.DeviceInstanceToken } else { $null }
                    HandleArrivalToken = if ($null -ne $curHid) { [uint64]$curHid.ArrivalEpochToken } else { $null }
                    HandlePdoName = if ($null -ne $curHid) { [string]$curHid.PdoNameAscii } else { $null }
                }
            }

            # P1-1, R24 P1-2, R25/R26/R27/R28/R31: Establish ONE monotonic stopwatch for the outer session 6s budget!
            # Re-verify live PnP (A, PDO, INF, Version, HardwareIds, Instance) AND same-handle read-only identity
            # before persisting IoctlSubmitted=true; check remaining monotonic budget STRICTLY AFTER final verification
            # and 3-record pre-transport persistence, and STRICTLY BEFORE calling WRDD transport!
            $sendUtc = [datetime]::UtcNow
            $sessionBudgetSw = [Diagnostics.Stopwatch]::StartNew()
            $outerTotalBudgetMs = [int]($OuterSessionDeadlineSeconds * 1000)
            $timeline.IoctlSendStartUtc = $sendUtc.ToString('o')
            $timeline.OuterBudgetStartUtc = $sendUtc.ToString('o')
            $timeline.OuterBudgetTotalMs = $outerTotalBudgetMs
            $timeline.Deadline2sUtc = $sendUtc.AddSeconds(2).ToString('o')
            $timeline.OuterDeadline6sUtc = $sendUtc.AddSeconds($OuterSessionDeadlineSeconds).ToString('o')
            if ($null -ne $beforePreSubmitFn) {
                & $beforePreSubmitFn $watchdogHandle
            }
            $preSubmitTargetReVerification = & $verifyLiveAndBoundHandleTarget 'BeforePreSubmitPersist'
            if (-not $preSubmitTargetReVerification.Verified) {
                if ([bool]$preSubmitTargetReVerification.IdentityQueryUnknownInFlight) {
                    throw 'Refusing A-1 WRDD IOCTL before pre-submit commit due to IdentityQueryCancelUnconfirmedInFlight.'
                }
                if ([bool]$preSubmitTargetReVerification.IdentityQueryFormatInvalid) {
                    throw "Refusing A-1 WRDD IOCTL before pre-submit commit due to IdentityQueryFormatInvalid (BytesReturned=$($idq.LastBytesReturned))."
                }
                if ([bool]$preSubmitTargetReVerification.MissingEvidenceOnly) {
                    $readyEvidenceMissing = $true; $readyEvidenceMissingReason = [string]$preSubmitTargetReVerification.Reason; $targetPdoVerified = $false
                    throw "Refusing A-1 WRDD IOCTL before pre-submit commit due to $($preSubmitTargetReVerification.Reason) (missing evidence only; no target conflict latched)."
                }
                $targetPdoConflict = $true; $targetEpochConflict = $true; $bindingOwnershipConflict = $true; $targetPdoVerified = $false
                $targetConflictPhase = 'BeforePreSubmitPersist'; $targetConflictReason = [string]$preSubmitTargetReVerification.Reason
                if (-not [bool]$preSubmitTargetReVerification.ConflictAlreadyPersisted) {
                    [void](& $persistConfirmedConflict $targetConflictReason `
                        "Refused A-1 WRDD submit before 3-record commit due to $($preSubmitTargetReVerification.Reason) (livePdo='$($preSubmitTargetReVerification.LivePdoName)', liveArrival=$($preSubmitTargetReVerification.LiveArrivalFileTimeUtc), expectedA=$($preSubmitTargetReVerification.ExpectedArrivalFileTimeUtc)).")
                }
                throw "Refusing A-1 WRDD IOCTL before pre-submit commit due to $($preSubmitTargetReVerification.Reason)."
            }
            try {
                Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                    -A1ProbeState (& $buildA1State $false $true) -RequireAllThreeRecords
            } catch {
                $preSubmitPersistenceFailed = $true
                $preSubmitVerify = Test-A1PreSubmitStatePersisted -WatchdogHandle $watchdogHandle `
                    -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                    -ExpectedArrivalFileTimeUtc ([int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc) `
                    -ExpectedRequestGeneration 1 -ExpectedPublishedInf $published
                throw "Refusing A-1 WRDD IOCTL because 3-record pre-submit persistence failed ($($_.Exception.GetBaseException().Message))."
            }
            $preSubmitVerify = Test-A1PreSubmitStatePersisted -WatchdogHandle $watchdogHandle `
                -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                -ExpectedArrivalFileTimeUtc ([int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc) `
                -ExpectedRequestGeneration 1 -ExpectedPublishedInf $published
            if (-not $preSubmitVerify.Verified) {
                $preSubmitPersistenceFailed = $true
                throw ("Refusing A-1 WRDD IOCTL because 3-record pre-submit read-back verification failed (" + ($preSubmitVerify.MissingItems -join ', ') + ").")
            }
            $preSubmitCommittedOnDisk = $true
            $hostPreSubmitIntentsCount = 1
            $a1RunBox.WrddUpperDispatchState = 'PreSubmitIntentUnconfirmed'
            $a1RunBox.WrddLowerDispatchState = 'UnknownPendingDriverReply'

            if ($simulateCrashAfterSubmit) {
                $ioctlSubmitted = $true
                $ioctlSubmitsCount = 1
                $wrddUpperIoctlSentCount = 1
                $a1RunBox.WrddUpperDispatchState = 'PreTransportCommittedUpperEntryUnconfirmed'
                $a1RunBox.WrddUpperTransportEntryObserved = $false
                $abortedSimulatedCrash = $true
                return [pscustomobject]@{
                    Mode = 'SimulatedParentCrash'
                    ReportPath = $null
                    Report = $null
                    WatchdogHandle = $watchdogHandle
                }
            }

            if ($null -ne $afterPreSubmitFn) {
                & $afterPreSubmitFn $watchdogHandle
            }
            $preDispatchTargetReVerification = & $verifyLiveAndBoundHandleTarget 'BeforeWrddDispatch'
            if (-not $preDispatchTargetReVerification.Verified) {
                $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                if ([bool]$preDispatchTargetReVerification.IdentityQueryUnknownInFlight) {
                    throw 'Refusing A-1 WRDD IOCTL right before same-handle dispatch due to IdentityQueryCancelUnconfirmedInFlight.'
                }
                if ([bool]$preDispatchTargetReVerification.IdentityQueryFormatInvalid) {
                    throw "Refusing A-1 WRDD IOCTL right before same-handle dispatch due to IdentityQueryFormatInvalid (BytesReturned=$($idq.LastBytesReturned))."
                }
                if ([bool]$preDispatchTargetReVerification.MissingEvidenceOnly) {
                    $readyEvidenceMissing = $true; $readyEvidenceMissingReason = [string]$preDispatchTargetReVerification.Reason; $targetPdoVerified = $false
                    throw "Refusing A-1 WRDD IOCTL right before same-handle dispatch due to $($preDispatchTargetReVerification.Reason) (missing evidence only; no target conflict latched)."
                }
                $targetPdoConflict = $true; $targetEpochConflict = $true; $bindingOwnershipConflict = $true; $targetPdoVerified = $false
                $targetConflictPhase = 'BeforeWrddDispatch'; $targetConflictReason = [string]$preDispatchTargetReVerification.Reason
                if (-not [bool]$preDispatchTargetReVerification.ConflictAlreadyPersisted) {
                    [void](& $persistConfirmedConflict $targetConflictReason `
                        "Refused A-1 WRDD dispatch on bound handle due to $($preDispatchTargetReVerification.Reason) (livePdo='$($preDispatchTargetReVerification.LivePdoName)', liveArrival=$($preDispatchTargetReVerification.LiveArrivalFileTimeUtc), expectedA=$($preDispatchTargetReVerification.ExpectedArrivalFileTimeUtc)).")
                }
                throw "Refusing A-1 WRDD IOCTL right before same-handle dispatch due to $($preDispatchTargetReVerification.Reason)."
            }

            $outerMs = $outerTotalBudgetMs
            $boundTargetCtx = [pscustomobject]@{
                BoundHandle = $boundHandle
                InterfacePath = $interfacePath
                ExpectedPdoName = $boundPdoName
                ExpectedPnpEpoch = [uint32]$boundHandleIdentity.PnpEpoch
                ExpectedDeviceToken = [uint64]$boundHandleIdentity.DeviceInstanceToken
                ExpectedArrivalToken = [uint64]$boundHandleIdentity.ArrivalEpochToken
                BoundArrivalFileTimeUtc = [int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc
            }
            $q4Seq = 0
            $a1RunBox.Q4VerdictCommitted = $false
            $pinnedFtWrddPre = [int64]$bindingEvidenceCheck.BoundArrivalFileTimeUtc
            $ioctlRawResult = if (-not $useNativeClientPath -and $null -ne $ioctlFn) {
                # R29/R30 P1-1 & P2: Persist & 3/3 read-back verify PendingVerdict + PreTransportCommittedUpperEntryUnconfirmed BEFORE entering WRDD seam transport!
                $a1RunBox.TargetOwnershipVerdict = 'PendingVerdict'
                $a1RunBox.PendingVerdictOperationKind = 'WrddEval'
                $a1RunBox.PendingVerdictOperationSequence = 1
                $a1RunBox.PendingVerdictOperationPhase = 'WrddPreTransport'
                $a1RunBox.WrddUpperDispatchState = 'PreTransportCommittedUpperEntryUnconfirmed'
                $a1RunBox.WrddUpperTransportEntryObserved = $false
                $a1RunBox.WrddLowerDispatchState = 'UnknownPendingDriverReply'
                try {
                    Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                        -LastRecoveryReason 'WrddTransportPendingVerdict' `
                        -LastRecoveryDetail 'Armed WRDD pre-transport pending target verdict across all 3 canonical records before seam transport (upper entry unconfirmed until transport returns).' `
                        -A1ProbeState (& $buildA1State $false $true) -RequireAllThreeRecords
                } catch {
                    $a1RunBox.PreTransportCommitFailed = $true
                    $a1RunBox.PreTransportCommitError = $_.Exception.GetBaseException().Message
                    $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                    $a1RunBox.WrddUpperTransportEntryObserved = $false
                    $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                    throw "Refusing A-1 WRDD seam transport because 3-record pre-transport state commit failed ($($a1RunBox.PreTransportCommitError))."
                }
                $a1RunBox.WrddPreTransportVerification = Test-A1WrddPreTransportStatePersisted -WatchdogHandle $watchdogHandle `
                    -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                    -ExpectedArrivalFileTimeUtc $pinnedFtWrddPre -ExpectedPublishedInf $published -ExpectedCompletedQuerySequence 0
                if (-not $a1RunBox.WrddPreTransportVerification.Verified) {
                    $a1RunBox.PreTransportCommitFailed = $true
                    $a1RunBox.PreTransportCommitError = 'ReadBackMismatch: ' + ($a1RunBox.WrddPreTransportVerification.MissingItems -join ', ')
                    $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                    $a1RunBox.WrddUpperTransportEntryObserved = $false
                    $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                    throw "Refusing A-1 WRDD seam transport because 3-record pre-transport read-back failed ($($a1RunBox.PreTransportCommitError))."
                }
                # R31 P1-1: Check the SINGLE monotonic session budget STRICTLY AFTER pre-transport persistence and BEFORE calling $ioctlFn!
                $elapsedBeforeSeamMs = [int64]$sessionBudgetSw.ElapsedMilliseconds
                $remBeforeSeamMs = [int]([Math]::Max(0L, [int64]$outerTotalBudgetMs - $elapsedBeforeSeamMs))
                $timeline.OuterBudgetElapsedBeforeDispatchMs = $elapsedBeforeSeamMs
                $timeline.OuterBudgetRemainingBeforeDispatchMs = $remBeforeSeamMs
                if ($remBeforeSeamMs -le 0) {
                    $timeline.OuterBudgetEffectiveTimeoutMs = 0
                    $timeline.OuterBudgetExpiredBeforeDispatch = $true
                    [pscustomobject]@{
                        InterfaceFound = $true; InterfacePath = $interfacePath
                        TransportMethodEntered = $false; WrddUpperIoctlSent = $false
                        Completed = $false; OuterRequestCompleted = $true; OuterDeadlineReached = $true
                        OuterBudgetExpiredBeforeDispatch = $true
                        OuterBudgetElapsedBeforeDispatchMs = $elapsedBeforeSeamMs
                        OuterBudgetRemainingBeforeDispatchMs = 0
                        EffectiveOuterTimeoutMs = 0
                        CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false
                        Win32Error = 1460; BytesReturned = [uint32]0
                        HostSendStartUtc100ns = 0L; HostCancelObservedUtc100ns = 0L; HostReturnUtc100ns = 0L
                        RawRecordBytes = $null
                    }
                } else {
                    $timeline.OuterBudgetEffectiveTimeoutMs = $remBeforeSeamMs
                    $dispatchNowSeam = [datetime]::UtcNow
                    $timeline.WrddDispatchAttemptUtc = $dispatchNowSeam.ToString('o')
                    $timeline.DriverDeadline2sUtc = $dispatchNowSeam.AddSeconds(2).ToString('o')
                    $seamOut = & $ioctlFn ([string]$savedIntel.InstanceId) ([uint32]1) $remBeforeSeamMs $boundTargetCtx
                    if ($null -ne $seamOut) {
                        if (-not (Test-HasProp $seamOut 'TransportMethodEntered')) {
                            $seamOut | Add-Member -NotePropertyName TransportMethodEntered -NotePropertyValue $true -Force
                        }
                        if (-not (Test-HasProp $seamOut 'OuterBudgetElapsedBeforeDispatchMs')) {
                            $seamOut | Add-Member -NotePropertyName OuterBudgetElapsedBeforeDispatchMs -NotePropertyValue $elapsedBeforeSeamMs -Force
                        }
                        if (-not (Test-HasProp $seamOut 'OuterBudgetRemainingBeforeDispatchMs')) {
                            $seamOut | Add-Member -NotePropertyName OuterBudgetRemainingBeforeDispatchMs -NotePropertyValue $remBeforeSeamMs -Force
                        }
                        if (-not (Test-HasProp $seamOut 'EffectiveOuterTimeoutMs')) {
                            $seamOut | Add-Member -NotePropertyName EffectiveOuterTimeoutMs -NotePropertyValue $remBeforeSeamMs -Force
                        }
                    }
                    $seamOut
                }
            } else {
                # R27/R28/R29/R30/R31 P1-1, P1-2, P1-3A & P2: Arm & verify 3/3 Query #4 (PendingVerdict) BEFORE entering InvokeEvalWrddOnBoundHandle.
                # C# verifies PDO, PnpEpoch, DeviceInstanceToken, ArrivalEpochToken, ZeroTx flags, AND ExpectedPolicyMode!
                # On Query #4 rejection, onPreDispatchVerdict commits Query #4 settlement + verdict ATOMICALLY BEFORE returning.
                # On Query #4 pass, beforeWrddTransport STRICTLY commits & 3/3 read-back verifies Query #4 VerifiedSameTarget +
                # WRDD TargetOwnershipVerdict=PendingVerdict + WrddUpperDispatchState=PreTransportCommittedUpperEntryUnconfirmed;
                # THEN C# checks $sessionBudgetSw against $outerTotalBudgetMs STRICTLY BEFORE calling WRDD transport!
                $q4Seq = & $armIdentityQueryBeforeTransport 'FinalCSharpReverify'
                $onQ4VerdictCb = [Action[MarcoDrop.AcpiA1IoctlResult]]{
                    param($q4FailRes)
                    $a1RunBox.Q4VerdictCommitted = $true
                    $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                    $a1RunBox.WrddUpperTransportEntryObserved = $false
                    $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                    $q4PreId = if ($null -ne $q4FailRes) { $q4FailRes.PreDispatchIdentityResult } else { $null }
                    $q4HdrValid = ($null -ne $q4PreId -and (Test-HasProp $q4PreId 'HeaderAndSizeValid') -and [bool]$q4PreId.HeaderAndSizeValid)
                    if ($null -ne $q4PreId) {
                        & $settleIdentityQueryAfterTransport $q4Seq $q4PreId $false '' '' 'PendingEvaluation' -SkipDiskPersist
                    } else {
                        & $settleIdentityQueryAfterTransport $q4Seq $null $true '' '' 'PendingEvaluation' -SkipDiskPersist
                    }
                    if ($null -ne $q4FailRes -and [bool]$q4FailRes.IdentityQueryUnknownInFlight) {
                        $idq.UnknownInFlight = $true; $idq.Completed = $false; $idq.Verdict = 'UnknownInFlight'
                        $a1RunBox.TargetOwnershipVerdict = 'PendingVerdict'
                        $a1RunBox.PendingVerdictOperationKind = 'IdentityQuery'
                        $a1RunBox.PendingVerdictOperationSequence = $q4Seq
                        $a1RunBox.PendingVerdictOperationPhase = 'FinalCSharpReverify'
                        & $persistIdentityQueryState -ReasonCode 'IdentityQueryCancelUnconfirmedInFlight' `
                            -DetailText "Final same-handle identity query #$q4Seq did not confirm completion/cancel (Win32=$($q4FailRes.Win32Error)); WRDD upper IOCTL was not sent."
                    } elseif ($null -ne $q4FailRes -and (-not [bool]$q4FailRes.TargetEpochConflict) -and (-not $q4HdrValid) -and ([bool]$q4FailRes.IdentityQueryFormatInvalid -or ($null -ne $q4PreId -and [bool]$q4PreId.FormatInvalid))) {
                        $idq.FormatInvalid = $true; $idq.Verdict = 'FormatInvalid'
                        $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                        $a1RunBox.PendingVerdictOperationKind = $null
                        $a1RunBox.PendingVerdictOperationSequence = 0
                        $a1RunBox.PendingVerdictOperationPhase = $null
                        $a1RunBox.ConfirmedVerdictOperationKind = 'IdentityQuery'
                        $a1RunBox.ConfirmedVerdictOperationSequence = $q4Seq
                        & $persistIdentityQueryState -ReasonCode 'IdentityQueryFormatInvalid' `
                            -DetailText "Final same-handle identity query #$q4Seq completed with short/malformed payload (Bytes=$($idq.LastBytesReturned)); WRDD upper IOCTL was not sent, no target conflict latched."
                    } else {
                        $cReas4 = if ($null -ne $q4FailRes -and -not [string]::IsNullOrWhiteSpace([string]$q4FailRes.ConflictReason)) { [string]$q4FailRes.ConflictReason } else { 'SameHandleIdentityChangedBeforeWrddDispatch' }
                        if ($null -ne $q4FailRes -and (Test-HasProp $q4FailRes 'PolicyModeMismatch') -and [bool]$q4FailRes.PolicyModeMismatch) {
                            $a1RunBox.PolicyModeMismatch = $true
                            $a1RunBox.ObservedPolicyMode = [int]$q4FailRes.ObservedPolicyMode
                        } elseif ($null -ne $q4PreId -and $q4HdrValid) {
                            $a1RunBox.ObservedPolicyMode = [int]$q4PreId.PolicyMode
                            if ([int]$q4PreId.PolicyMode -ne $expectedPolicyInt) { $a1RunBox.PolicyModeMismatch = $true }
                        }
                        if (($null -ne $q4FailRes -and (Test-HasProp $q4FailRes 'ZeroTxInvariantViolated') -and [bool]$q4FailRes.ZeroTxInvariantViolated) -or
                            ($null -ne $q4PreId -and (Test-HasProp $q4PreId 'ZeroTxInvariantViolated') -and [bool]$q4PreId.ZeroTxInvariantViolated)) {
                            $a1RunBox.ZeroTxInvariantViolated = $true
                        }
                        $a1RunBox.TargetPdoConflict = $true; $a1RunBox.TargetEpochConflict = $true
                        $a1RunBox.TargetOwnershipVerdict = 'ConfirmedConflict'
                        $a1RunBox.PendingVerdictOperationKind = $null; $a1RunBox.PendingVerdictOperationSequence = 0; $a1RunBox.PendingVerdictOperationPhase = $null
                        $a1RunBox.TargetConflictPhase = 'FinalCSharpReverify'; $a1RunBox.TargetConflictReason = $cReas4
                        $idq.Verdict = 'TargetConflict'
                        $polDetail4 = if ($a1RunBox.PolicyModeMismatch) { " (obsPolicy=$($a1RunBox.ObservedPolicyMode), expPolicy=$expectedPolicyInt)" } else { '' }
                        $ztxDetail4 = if ($a1RunBox.ZeroTxInvariantViolated) { ' [ZeroTxInvariantViolated=true]' } else { '' }
                        $pdoDetail4 = if ($null -ne $q4PreId -and -not [string]::IsNullOrWhiteSpace([string]$q4PreId.PdoNameAscii)) { " (obsPdo='$($q4PreId.PdoNameAscii)', expPdo='$boundPdoName')" } else { '' }
                        [void](& $persistConfirmedConflict $cReas4 "Target/policy/safety conflict detected at FinalCSharpReverify on query #$q4Seq ($cReas4$polDetail4$pdoDetail4$ztxDetail4); WRDD not sent, retaining pending records.")
                    }
                }
                $beforeWrddTransportCb = [Action[MarcoDrop.AcpiA1IdentityInfo]]{
                    param($q4OkId)
                    $a1RunBox.Q4VerdictCommitted = $true
                    if ($null -ne $q4OkId) { $a1RunBox.ObservedPolicyMode = [int]$q4OkId.PolicyMode }
                    & $settleIdentityQueryAfterTransport $q4Seq $q4OkId $false '' '' 'VerifiedSameTarget' -SkipDiskPersist
                    $a1RunBox.TargetOwnershipVerdict = 'PendingVerdict'
                    $a1RunBox.PendingVerdictOperationKind = 'WrddEval'
                    $a1RunBox.PendingVerdictOperationSequence = 1
                    $a1RunBox.PendingVerdictOperationPhase = 'WrddPreTransport'
                    $a1RunBox.WrddUpperDispatchState = 'PreTransportCommittedUpperEntryUnconfirmed'
                    $a1RunBox.WrddUpperTransportEntryObserved = $false
                    $a1RunBox.WrddLowerDispatchState = 'UnknownPendingDriverReply'
                    try {
                        Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                            -LastRecoveryReason 'WrddTransportPendingVerdict' `
                            -LastRecoveryDetail "Query #$q4Seq verified same target and policy; armed WRDD pre-transport pending verdict across all 3 canonical records (upper entry unconfirmed until transport returns)." `
                            -A1ProbeState (& $buildA1State $false $true) -RequireAllThreeRecords
                        $preTxVer = Test-A1WrddPreTransportStatePersisted -WatchdogHandle $watchdogHandle `
                            -ExpectedInstanceId ([string]$savedIntel.InstanceId) -ExpectedPdoName $boundPdoName `
                            -ExpectedArrivalFileTimeUtc $pinnedFtWrddPre -ExpectedPublishedInf $published -ExpectedCompletedQuerySequence $q4Seq
                        $a1RunBox.WrddPreTransportVerification = $preTxVer
                        if (-not $preTxVer.Verified) {
                            throw ('WrddPreTransportReadBackFailed: ' + ($preTxVer.MissingItems -join ', '))
                        }
                    } catch {
                        $errTx = $_.Exception.GetBaseException().Message
                        $a1RunBox.PreTransportCommitFailed = $true
                        $a1RunBox.PreTransportCommitError = $errTx
                        $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                        $a1RunBox.WrddUpperTransportEntryObserved = $false
                        $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                        throw
                    }
                }
                [MarcoDrop.AcpiA1Client]::InvokeEvalWrddOnBoundHandle(
                    $boundHandle, [uint32]1, $outerMs, $boundPdoName,
                    [uint32]$boundHandleIdentity.PnpEpoch,
                    [uint64]$boundHandleIdentity.DeviceInstanceToken,
                    [uint64]$boundHandleIdentity.ArrivalEpochToken,
                    [uint32]$expectedPolicyInt,
                    $onQ4VerdictCb, $beforeWrddTransportCb,
                    $sessionBudgetSw, $outerTotalBudgetMs)
            }
            if ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'OuterBudgetElapsedBeforeDispatchMs') -and $null -eq $timeline.OuterBudgetElapsedBeforeDispatchMs) {
                $timeline.OuterBudgetElapsedBeforeDispatchMs = [int64]$ioctlRawResult.OuterBudgetElapsedBeforeDispatchMs
            }
            if ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'OuterBudgetRemainingBeforeDispatchMs') -and $null -eq $timeline.OuterBudgetRemainingBeforeDispatchMs) {
                $timeline.OuterBudgetRemainingBeforeDispatchMs = [int]$ioctlRawResult.OuterBudgetRemainingBeforeDispatchMs
            }
            if ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'EffectiveOuterTimeoutMs') -and $null -eq $timeline.OuterBudgetEffectiveTimeoutMs) {
                $timeline.OuterBudgetEffectiveTimeoutMs = [int]$ioctlRawResult.EffectiveOuterTimeoutMs
            }
            if ($null -ne $ioctlRawResult) {
                if (Test-HasProp $ioctlRawResult 'SubmitDurationMs') { $timeline.SubmitDurationMs = [int64]$ioctlRawResult.SubmitDurationMs }
                if (Test-HasProp $ioctlRawResult 'DispatchPermitGranted') { $timeline.DispatchPermitGranted = [bool]$ioctlRawResult.DispatchPermitGranted }
                if (Test-HasProp $ioctlRawResult 'DispatchDecisionOrder') { $timeline.DispatchDecisionOrder = [string]$ioctlRawResult.DispatchDecisionOrder }
                if (Test-HasProp $ioctlRawResult 'DispatchDecisionElapsedMs') { $timeline.DispatchDecisionElapsedMs = [int64]$ioctlRawResult.DispatchDecisionElapsedMs }
                if (Test-HasProp $ioctlRawResult 'DeadlineMonitorArmed') { $timeline.DeadlineMonitorArmed = [bool]$ioctlRawResult.DeadlineMonitorArmed; $a1RunBox.DeadlineMonitorArmed = [bool]$ioctlRawResult.DeadlineMonitorArmed }
                if (Test-HasProp $ioctlRawResult 'DeadlineMonitorTriggered') { $timeline.DeadlineMonitorTriggered = [bool]$ioctlRawResult.DeadlineMonitorTriggered; $a1RunBox.DeadlineMonitorTriggered = [bool]$ioctlRawResult.DeadlineMonitorTriggered }
                if (Test-HasProp $ioctlRawResult 'DeadlineMonitorElapsedMs') { $timeline.DeadlineMonitorElapsedMs = [int64]$ioctlRawResult.DeadlineMonitorElapsedMs; $a1RunBox.DeadlineMonitorElapsedMs = [int64]$ioctlRawResult.DeadlineMonitorElapsedMs }
                if (Test-HasProp $ioctlRawResult 'CancelInitiatedDuringSubmit') { $timeline.CancelInitiatedDuringSubmit = [bool]$ioctlRawResult.CancelInitiatedDuringSubmit; $a1RunBox.CancelInitiatedDuringSubmit = [bool]$ioctlRawResult.CancelInitiatedDuringSubmit }
                if (Test-HasProp $ioctlRawResult 'CancelIoExAttempts') { $timeline.CancelIoExAttempts = [int]$ioctlRawResult.CancelIoExAttempts; $a1RunBox.CancelIoExAttempts = [int]$ioctlRawResult.CancelIoExAttempts }
                if (Test-HasProp $ioctlRawResult 'CancelIoExWin32Error') { $timeline.CancelIoExWin32Error = [int]$ioctlRawResult.CancelIoExWin32Error; $a1RunBox.CancelIoExWin32Error = [int]$ioctlRawResult.CancelIoExWin32Error }
                if (Test-HasProp $ioctlRawResult 'LateSynchronousCompletionAfterDeadline') { $timeline.LateSynchronousCompletionAfterDeadline = [bool]$ioctlRawResult.LateSynchronousCompletionAfterDeadline; $a1RunBox.LateSynchronousCompletionAfterDeadline = [bool]$ioctlRawResult.LateSynchronousCompletionAfterDeadline }
                if (Test-HasProp $ioctlRawResult 'OuterIoIncomplete996') { $timeline.OuterIoIncomplete996 = [bool]$ioctlRawResult.OuterIoIncomplete996; $a1RunBox.OuterIoIncomplete996 = [bool]$ioctlRawResult.OuterIoIncomplete996 }
                if (Test-HasProp $ioctlRawResult 'FirstWaitTimeoutMs') { $timeline.FirstWaitTimeoutMs = [int]$ioctlRawResult.FirstWaitTimeoutMs }
                if (Test-HasProp $ioctlRawResult 'FirstWaitSkippedExpiredAfterSubmit') { $timeline.FirstWaitSkippedExpiredAfterSubmit = [bool]$ioctlRawResult.FirstWaitSkippedExpiredAfterSubmit }
                if (Test-HasProp $ioctlRawResult 'FirstWaitResult') { $timeline.FirstWaitResult = [uint32]$ioctlRawResult.FirstWaitResult }
                if (Test-HasProp $ioctlRawResult 'FirstWaitFailed') { $timeline.FirstWaitFailed = [bool]$ioctlRawResult.FirstWaitFailed }
                if (Test-HasProp $ioctlRawResult 'FirstWaitWin32Error') { $timeline.FirstWaitWin32Error = [int]$ioctlRawResult.FirstWaitWin32Error }
                if (Test-HasProp $ioctlRawResult 'CancelTriggerElapsedMs') { $timeline.CancelTriggerElapsedMs = [int64]$ioctlRawResult.CancelTriggerElapsedMs }
                if (Test-HasProp $ioctlRawResult 'CancelWaitResult') { $timeline.CancelWaitResult = [uint32]$ioctlRawResult.CancelWaitResult }
                if (Test-HasProp $ioctlRawResult 'PinnedResourcesHeldInFlight') { $timeline.PinnedResourcesHeldInFlight = [bool]$ioctlRawResult.PinnedResourcesHeldInFlight }
                if (Test-HasProp $ioctlRawResult 'EventHandleRetainedInFlight') { $timeline.EventHandleRetainedInFlight = [bool]$ioctlRawResult.EventHandleRetainedInFlight; $a1RunBox.EventHandleRetainedInFlight = [bool]$ioctlRawResult.EventHandleRetainedInFlight }
                if (Test-HasProp $ioctlRawResult 'InFlightLeaseId') { $timeline.InFlightLeaseId = [int64]$ioctlRawResult.InFlightLeaseId; $a1RunBox.InFlightLeaseId = [int64]$ioctlRawResult.InFlightLeaseId }
                if (Test-HasProp $ioctlRawResult 'BlockingGetOverlappedWaitUsed') { $timeline.BlockingGetOverlappedWaitUsed = [bool]$ioctlRawResult.BlockingGetOverlappedWaitUsed }
            }
            if ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'PreTransportCommitFailed') -and [bool]$ioctlRawResult.PreTransportCommitFailed) {
                $a1RunBox.PreTransportCommitFailed = $true
                if (-not [string]::IsNullOrWhiteSpace([string]$ioctlRawResult.PreTransportCommitError)) {
                    $a1RunBox.PreTransportCommitError = [string]$ioctlRawResult.PreTransportCommitError
                }
                $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                $a1RunBox.WrddUpperTransportEntryObserved = $false
                $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                throw "Refusing A-1 WRDD transport after Query #$q4Seq because 3-record pre-transport state persistence failed ($($a1RunBox.PreTransportCommitError))."
            }
            if ($q4Seq -gt 0 -and (-not $a1RunBox.Q4VerdictCommitted)) {
                if ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'PreDispatchIdentityResult') -and $null -ne $ioctlRawResult.PreDispatchIdentityResult) {
                    & $settleIdentityQueryAfterTransport $q4Seq $ioctlRawResult.PreDispatchIdentityResult $false '' '' 'PendingEvaluation' -SkipDiskPersist
                } else {
                    & $settleIdentityQueryAfterTransport $q4Seq $null $true '' '' 'PendingEvaluation' -SkipDiskPersist
                }
            } elseif ($q4Seq -eq 0 -and $null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'PreDispatchIdentityResult') -and $null -ne $ioctlRawResult.PreDispatchIdentityResult) {
                & $recordIdentityQueryInfo $ioctlRawResult.PreDispatchIdentityResult
            }
            $budgetExpiredBeforeDispatch = ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'OuterBudgetExpiredBeforeDispatch') -and [bool]$ioctlRawResult.OuterBudgetExpiredBeforeDispatch)
            $transportMethodEntered = ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'TransportMethodEntered') -and [bool]$ioctlRawResult.TransportMethodEntered)
            $didSendUpperWrdd = if ($null -eq $ioctlRawResult) {
                $true
            } elseif ($budgetExpiredBeforeDispatch) {
                $false
            } elseif (Test-HasProp $ioctlRawResult 'WrddUpperIoctlSent') {
                [bool]$ioctlRawResult.WrddUpperIoctlSent
            } else {
                (-not ((Test-HasProp $ioctlRawResult 'IdentityReverifyFailed') -and [bool]$ioctlRawResult.IdentityReverifyFailed))
            }
            if ($didSendUpperWrdd) {
                $ioctlSubmitted = $true
                $ioctlSubmitsCount = 1
                $wrddUpperIoctlSentCount = 1
                $a1RunBox.WrddTransportMethodEntered = $true
                $a1RunBox.WrddUpperDispatchState = 'ConfirmedSent'
                $a1RunBox.WrddUpperTransportEntryObserved = $true
                $a1RunBox.WrddLowerDispatchState = 'UnknownPendingDriverReply'
                if ($null -eq $timeline.WrddDispatchAttemptUtc) {
                    $dispDt = if ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'HostSendStartUtc100ns') -and [int64]$ioctlRawResult.HostSendStartUtc100ns -gt 0L) {
                        [datetime]::FromFileTimeUtc([int64]$ioctlRawResult.HostSendStartUtc100ns)
                    } else { [datetime]::UtcNow }
                    $timeline.WrddDispatchAttemptUtc = $dispDt.ToString('o')
                    $timeline.DriverDeadline2sUtc = $dispDt.AddSeconds(2).ToString('o')
                }
            } elseif ($budgetExpiredBeforeDispatch) {
                $ioctlSubmitted = $false
                $ioctlSubmitsCount = 0
                $wrddUpperIoctlSentCount = 0
                $preSubmitCommittedOnDisk = $false
                $timeline.OuterBudgetExpiredBeforeDispatch = $true
                $timeline.OuterBudgetEffectiveTimeoutMs = 0
                $a1RunBox.OuterBudgetExpiredBeforeDispatch = $true
                $a1RunBox.WrddTransportMethodEntered = [bool]$transportMethodEntered
                $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                $a1RunBox.WrddUpperTransportEntryObserved = $false
                $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                $a1RunBox.PendingVerdictOperationKind = $null
                $a1RunBox.PendingVerdictOperationSequence = 0
                $a1RunBox.PendingVerdictOperationPhase = $null
                $a1RunBox.ConfirmedVerdictOperationKind = 'OuterBudgetCheck'
                $a1RunBox.ConfirmedVerdictOperationSequence = 1
                if ($idq.Verdict -ceq 'PendingEvaluation') { $idq.Verdict = 'VerifiedSameTarget' }
                $arbElapsedMs = if ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'DispatchDecisionElapsedMs') -and [int64]$ioctlRawResult.DispatchDecisionElapsedMs -gt [int64]$timeline.OuterBudgetElapsedBeforeDispatchMs) { [int64]$ioctlRawResult.DispatchDecisionElapsedMs } else { [int64]$timeline.OuterBudgetElapsedBeforeDispatchMs }
                $sessionErrors.Add("OuterSessionBudgetExpiredBeforeWrddDispatch: monotonic outer session budget expired before WRDD dispatch (decisionElapsed=$($arbElapsedMs)ms >= budget=$($timeline.OuterBudgetTotalMs)ms, transportEntryElapsed=$($timeline.OuterBudgetElapsedBeforeDispatchMs)ms); WRDD upper IOCTL was NOT sent.")
            } elseif ($transportMethodEntered) {
                # R31 P2-1: Transport method WAS entered, but returned before DeviceIoControl (e.g. Win32Error=6 invalid handle)!
                $ioctlSubmitted = $false
                $ioctlSubmitsCount = 0
                $wrddUpperIoctlSentCount = 0
                $a1RunBox.WrddTransportMethodEntered = $true
                $a1RunBox.TransportMethodEnteredNotSent = $true
                $a1RunBox.WrddUpperDispatchState = 'TransportMethodEnteredNotSent'
                $a1RunBox.WrddUpperTransportEntryObserved = $false
                $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
                $sessionErrors.Add("WrddTransportMethodEnteredNotSent: transport method entered but returned before DeviceIoControl (Win32Error=$($ioctlRawResult.Win32Error)); upper IOCTL was NOT sent, retaining pending records.")
            } else {
                $ioctlSubmitted = $false
                $ioctlSubmitsCount = 0
                $wrddUpperIoctlSentCount = 0
                $a1RunBox.WrddTransportMethodEntered = $false
                $a1RunBox.WrddUpperDispatchState = 'ConfirmedNotSent'
                $a1RunBox.WrddUpperTransportEntryObserved = $false
                $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'
            }
            $ocAfter = & $resolveOuterCancelAndComp
            $a1RunBox.OuterCancelOutcome = [string]$ocAfter.CancelOutcome
            $a1RunBox.OuterRequestOutcome = [string]$ocAfter.OuterRequestOutcome
            $a1RunBox.OuterIoIncomplete996 = [bool]$ocAfter.OuterIoIncomplete996
            $timeline.CancelOutcome = [string]$ocAfter.CancelOutcome
            $timeline.OuterRequestOutcome = [string]$ocAfter.OuterRequestOutcome
            $timeline.OuterIoIncomplete996 = [bool]$ocAfter.OuterIoIncomplete996
            if ($ocAfter.OuterCancelAttempted) {
                $timeline.CancelAttemptedUtc = [datetime]::UtcNow.ToString('o')
            }
            if ($ocAfter.OuterCancelCompleted) {
                $timeline.CancelCompletedUtc = [datetime]::UtcNow.ToString('o')
            }
            if ($ocAfter.OuterRequestCompleted) {
                $timeline.OuterRequestCompletedUtc = [datetime]::UtcNow.ToString('o')
            }

            $idqUnknownOnFinalReverify = (
                $null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'IdentityQueryUnknownInFlight') -and [bool]$ioctlRawResult.IdentityQueryUnknownInFlight
            )
            $idqPreHdrValid = ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'PreDispatchIdentityResult') -and $null -ne $ioctlRawResult.PreDispatchIdentityResult -and (Test-HasProp $ioctlRawResult.PreDispatchIdentityResult 'HeaderAndSizeValid') -and [bool]$ioctlRawResult.PreDispatchIdentityResult.HeaderAndSizeValid)
            $idqFormatInvalidOnFinalReverify = (
                (-not $idqUnknownOnFinalReverify) -and
                (-not $idqPreHdrValid) -and
                $null -ne $ioctlRawResult -and (-not ((Test-HasProp $ioctlRawResult 'TargetEpochConflict') -and [bool]$ioctlRawResult.TargetEpochConflict)) -and (
                    ((Test-HasProp $ioctlRawResult 'IdentityQueryFormatInvalid') -and [bool]$ioctlRawResult.IdentityQueryFormatInvalid) -or
                    ((Test-HasProp $ioctlRawResult 'PreDispatchIdentityResult') -and $null -ne $ioctlRawResult.PreDispatchIdentityResult -and (Test-HasProp $ioctlRawResult.PreDispatchIdentityResult 'FormatInvalid') -and [bool]$ioctlRawResult.PreDispatchIdentityResult.FormatInvalid)
                )
            )
            $driverRejectedEpoch = (
                (-not $budgetExpiredBeforeDispatch) -and
                (-not $a1RunBox.TransportMethodEnteredNotSent) -and
                (-not $idqUnknownOnFinalReverify) -and
                (-not $idqFormatInvalidOnFinalReverify) -and
                $null -ne $ioctlRawResult -and (
                    ((Test-HasProp $ioctlRawResult 'TargetEpochConflict') -and [bool]$ioctlRawResult.TargetEpochConflict) -or
                    ((Test-HasProp $ioctlRawResult 'IdentityReverifyFailed') -and [bool]$ioctlRawResult.IdentityReverifyFailed) -or
                    (([int]$ioctlRawResult.Win32Error -eq 1617) -and (-not [bool]$ioctlRawResult.Completed))
                )
            )
            if ($budgetExpiredBeforeDispatch -or $a1RunBox.TransportMethodEnteredNotSent) {
                # Handled above: WRDD upper IOCTL was NOT sent; proceed to post-IOCTL canonical sync!
            } elseif ($idqUnknownOnFinalReverify) {
                $idq.UnknownInFlight = $true
                $idq.Completed = $false
                $idq.Verdict = 'UnknownInFlight'
                $sessionErrors.Add("IdentityQueryUnknownInFlightBeforeWrddDispatch: final same-handle identity query did not confirm completion/cancel (Win32=$($ioctlRawResult.Win32Error)); WRDD not sent, retaining pending records.")
                if (-not $a1RunBox.Q4VerdictCommitted) {
                    & $persistIdentityQueryState -ReasonCode 'IdentityQueryCancelUnconfirmedInFlight' `
                        -DetailText "Final same-handle identity query did not confirm completion/cancel (Win32=$($ioctlRawResult.Win32Error)); WRDD upper IOCTL was not sent."
                }
            } elseif ($idqFormatInvalidOnFinalReverify) {
                # R27 P2: Completed short/malformed identity reply at Query #4 is NOT a confirmed target/PDO conflict!
                $idq.FormatInvalid = $true
                $idq.Verdict = 'FormatInvalid'
                $sessionErrors.Add("IdentityQueryFormatInvalidBeforeWrddDispatch: final same-handle identity query returned short/malformed payload (Bytes=$($idq.LastBytesReturned), Reason=$($idq.LastFailureReason)); WRDD not sent, no target conflict latched.")
                if (-not $a1RunBox.Q4VerdictCommitted) {
                    & $persistIdentityQueryState -ReasonCode 'IdentityQueryFormatInvalid' `
                        -DetailText "Final same-handle identity query completed with short/malformed payload (Bytes=$($idq.LastBytesReturned)); WRDD upper IOCTL was not sent, no target conflict latched."
                }
            } elseif ($driverRejectedEpoch) {
                $targetPdoVerified = $false
                $targetPdoConflict = $true
                $targetEpochConflict = $true
                $bindingOwnershipConflict = $true
                if ((Test-HasProp $ioctlRawResult 'PolicyModeMismatch') -and [bool]$ioctlRawResult.PolicyModeMismatch) {
                    $a1RunBox.PolicyModeMismatch = $true
                    $a1RunBox.ObservedPolicyMode = [int]$ioctlRawResult.ObservedPolicyMode
                } elseif ((Test-HasProp $ioctlRawResult 'PreDispatchIdentityResult') -and $null -ne $ioctlRawResult.PreDispatchIdentityResult) {
                    $a1RunBox.ObservedPolicyMode = [int]$ioctlRawResult.PreDispatchIdentityResult.PolicyMode
                    if ([int]$ioctlRawResult.PreDispatchIdentityResult.PolicyMode -ne $expectedPolicyInt) { $a1RunBox.PolicyModeMismatch = $true }
                }
                if (((Test-HasProp $ioctlRawResult 'ZeroTxInvariantViolated') -and [bool]$ioctlRawResult.ZeroTxInvariantViolated) -or
                    ((Test-HasProp $ioctlRawResult 'PreDispatchIdentityResult') -and $null -ne $ioctlRawResult.PreDispatchIdentityResult -and (Test-HasProp $ioctlRawResult.PreDispatchIdentityResult 'ZeroTxInvariantViolated') -and [bool]$ioctlRawResult.PreDispatchIdentityResult.ZeroTxInvariantViolated)) {
                    $a1RunBox.ZeroTxInvariantViolated = $true
                }
                $epochConflictDesc = if ((Test-HasProp $ioctlRawResult 'ConflictReason') -and -not [string]::IsNullOrWhiteSpace([string]$ioctlRawResult.ConflictReason)) {
                    [string]$ioctlRawResult.ConflictReason
                } else {
                    "DriverOrClientRejectedTargetEpoch(Win32=$($ioctlRawResult.Win32Error))"
                }
                $targetConflictPhase = if ($didSendUpperWrdd) { 'DriverEpochVerify' } else { 'FinalCSharpReverify' }
                $targetConflictReason = $epochConflictDesc
                $idq.Verdict = 'TargetConflict'
                $sessionErrors.Add("TargetEpochConflictBeforeWrddForward: $epochConflictDesc; retaining pending records and blocking unverified commit.")
                if (-not $a1RunBox.Q4VerdictCommitted) {
                    [void](& $persistConfirmedConflict $epochConflictDesc "Target epoch conflict detected at $targetConflictPhase ($epochConflictDesc); retaining pending records.")
                }
            } elseif ($null -ne $ioctlRawResult -and [bool]$ioctlRawResult.Completed -and $null -ne $ioctlRawResult.RawRecordBytes -and $ioctlRawResult.RawRecordBytes.Length -ge $script:A1RecordTotalBytes) {
                $a1RunBox.WrddUpperTerminalState = 'CompletedWithFullProbeRecord'
                $a1RunBox.WrddUpperTerminalWin32Error = 0
                $shaRec = [Security.Cryptography.SHA256]::Create()
                try { $a1RunBox.ReplyRecordSha256 = ([BitConverter]::ToString($shaRec.ComputeHash($ioctlRawResult.RawRecordBytes))).Replace('-', '') } finally { $shaRec.Dispose() }
                $parsedRecord = ConvertFrom-AcpiA1ProbeRecordBytes -Bytes $ioctlRawResult.RawRecordBytes -AllowNonWrddOperation
                if ([int64]$parsedRecord.RequestDeadline2sUtc100ns -gt 0L) {
                    $timeline.DriverDeadline2sUtc = [datetime]::FromFileTimeUtc([int64]$parsedRecord.RequestDeadline2sUtc100ns).ToString('o')
                }
                $policyModeMismatch = ($parsedRecord.PolicyMode -ne $expectedPolicyInt)
                $a1RunBox.ObservedPolicyMode = [int]$parsedRecord.PolicyMode
                $a1RunBox.PolicyModeMismatch = [bool]$policyModeMismatch
                $a1RunBox.ObservedWrddSeqNo = [uint32]$parsedRecord.SeqNo
                # P1-4 & R25/R27/R28 P1-3: Evaluate TargetPdoVerified (PDO + hardware ID + epoch tokens) FIRST,
                # BEFORE checking operation attribution or PolicyMode mismatch!
                $targetPdoVerified = (
                    $targetInstanceMatched -and
                    $bindingEvidenceCheck.Verified -and
                    [bool]$parsedRecord.TargetHardwareIdVerified -and
                    [bool]$parsedRecord.PdoNameVerified -and
                    [bool]$parsedRecord.TargetEpochVerified -and
                    ([uint32]$parsedRecord.PnpEpoch -eq [uint32]$boundHandleIdentity.PnpEpoch) -and
                    ([uint64]$parsedRecord.DeviceInstanceToken -eq [uint64]$boundHandleIdentity.DeviceInstanceToken) -and
                    ([uint64]$parsedRecord.ArrivalEpochToken -eq [uint64]$boundHandleIdentity.ArrivalEpochToken) -and
                    (-not [string]::IsNullOrWhiteSpace($boundPdoName)) -and
                    [string]::Equals($parsedRecord.PdoNameAscii, $boundPdoName, [StringComparison]::OrdinalIgnoreCase)
                )
                # R31 P1-2: Independently verify THIS request's SeqNo and fixed WRDD operation contract!
                $wrddOpMismatches = [System.Collections.Generic.List[string]]::new()
                if ([uint32]$parsedRecord.SeqNo -ne [uint32]1) { $wrddOpMismatches.Add("SeqNo(obs=$($parsedRecord.SeqNo),exp=1)") }
                if ([uint32]$parsedRecord.MethodId -ne $script:A1MethodWrdd) { $wrddOpMismatches.Add("MethodId(obs=$($parsedRecord.MethodId),exp=$($script:A1MethodWrdd))") }
                if ([string]$parsedRecord.MethodName -cne 'WRDD') { $wrddOpMismatches.Add("MethodName(obs='$($parsedRecord.MethodName)',exp='WRDD')") }
                if ([uint32]$parsedRecord.IoctlCode -ne [uint32]0x0032C004) { $wrddOpMismatches.Add("IoctlCode(obs=$($parsedRecord.IoctlCodeHex),exp=0x0032C004)") }
                if ([uint32]$parsedRecord.InputBytes -ne [uint32]8) { $wrddOpMismatches.Add("InputBytes(obs=$($parsedRecord.InputBytes),exp=8)") }
                if ([uint32]$parsedRecord.InputSignature -ne [uint32]0x42696541) { $wrddOpMismatches.Add("InputSignature(obs=$($parsedRecord.InputSignatureHex),exp=0x42696541)") }
                if ([uint32]$parsedRecord.OutputBufferCapacity -ne [uint32]16384) { $wrddOpMismatches.Add("OutputBufferCapacity(obs=$($parsedRecord.OutputBufferCapacity),exp=16384)") }
                $wrddReplyOpMatched = ($wrddOpMismatches.Count -eq 0)
                $a1RunBox.WrddReplyOperationMatched = $wrddReplyOpMatched
                $a1RunBox.WrddReplyOperationMismatchReason = if (-not $wrddReplyOpMatched) { ($wrddOpMismatches -join '; ') } else { $null }

                # R32 P1-2 & R33 P1-1: Independently verify 5-bit submission/rejection/completion/status-valid flags BEFORE writing disk!
                $replyFlagCheck = Test-AcpiA1ReplyFlagsConsistent `
                    -RequestFormatted ([bool]$parsedRecord.RequestFormatted) `
                    -RequestSubmitted ([bool]$parsedRecord.RequestSubmitted) `
                    -FrameworkRejectedBeforeForward ([bool]$parsedRecord.FrameworkRejectedBeforeForward) `
                    -ActualCompletionObserved ([bool]$parsedRecord.ActualCompletionObserved) `
                    -CompletionStatusValid ([bool]$parsedRecord.CompletionStatusValid)
                $wrddReplyFlagsOk = [bool]$replyFlagCheck.Consistent
                $a1RunBox.WrddReplyFlagsConsistent = $wrddReplyFlagsOk
                $a1RunBox.WrddReplyFlagsContradictionReason = $replyFlagCheck.Reason

                # R32 P2-2: Verify InformationBytes vs RawOutputLength BEFORE semantic acceptance or normal archiving!
                $payloadLenCheck = Test-AcpiA1PayloadLengthConsistent `
                    -CompletionNtStatus ([int]$parsedRecord.CompletionNtStatus) `
                    -CompletionStatusValid ([bool]$parsedRecord.CompletionStatusValid) `
                    -InformationBytes ([uint32]$parsedRecord.InformationBytes) `
                    -RawOutputLength ([uint32]$parsedRecord.RawOutputLength)
                $wrddPayloadLenOk = [bool]$payloadLenCheck.Consistent
                $a1RunBox.WrddPayloadLengthConsistent = $wrddPayloadLenOk
                $a1RunBox.WrddPayloadLengthMismatchReason = $payloadLenCheck.Reason

                $conflictPersistOutcome = $null
                if (-not $targetPdoVerified) {
                    $targetPdoConflict = $true
                    $targetEpochConflict = $true
                    $bindingOwnershipConflict = $true
                    $targetConflictPhase = 'DriverReplyVerify'
                    $targetConflictReason = 'TargetPdoMismatchConflict'
                    $a1RunBox.TargetPdoConflict = $true; $a1RunBox.TargetEpochConflict = $true
                    $a1RunBox.TargetConflictPhase = 'DriverReplyVerify'; $a1RunBox.TargetConflictReason = 'TargetPdoMismatchConflict'
                    $idq.Verdict = 'TargetConflict'
                    $policyNote = if ($policyModeMismatch) { "; PolicyModeMismatch(observed=$($parsedRecord.PolicyMode), expected=$expectedPolicyInt)" } else { '' }
                    $conflictDetail = "TargetPdoMismatchConflict: driver reply PDO/epoch ('$($parsedRecord.PdoNameAscii)', ep=$($parsedRecord.PnpEpoch), dev=$($parsedRecord.DeviceInstanceToken), arr=$($parsedRecord.ArrivalEpochToken)) != bound target ('$boundPdoName', ep=$($boundHandleIdentity.PnpEpoch), dev=$($boundHandleIdentity.DeviceInstanceToken), arr=$($boundHandleIdentity.ArrivalEpochToken))$policyNote; retaining pending records and blocking unverified commit."
                    $sessionErrors.Add($conflictDetail)
                    if ($policyModeMismatch) {
                        $sessionErrors.Add("Observed A-1 driver PolicyMode ($($parsedRecord.PolicyMode)) differed from ExpectedPolicyMode ($expectedPolicyInt).")
                    }
                    # R27/R28 P1-2: Persist conflict across ALL writable canonical records + ConflictTombstone FIRST!
                    $conflictPersistOutcome = & $persistConfirmedConflict 'TargetPdoMismatchConflict' $conflictDetail
                } elseif (-not $wrddReplyOpMatched) {
                    # R31 P1-2: Reply came from verified bound target/handle, so target ownership IS ConfirmedSameTarget,
                    # BUT SeqNo or fixed WRDD operation metadata does NOT match THIS seq=1 WRDD request!
                    # NEVER credit lower completion or drain to seq=1; quarantine raw output and require independent drain!
                    if ($idq.Verdict -ceq 'PendingEvaluation') { $idq.Verdict = 'VerifiedSameTarget' }
                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                    $a1RunBox.PendingVerdictOperationKind = $null
                    $a1RunBox.PendingVerdictOperationSequence = 0
                    $a1RunBox.PendingVerdictOperationPhase = $null
                    $a1RunBox.ConfirmedVerdictOperationKind = 'WrddEvalUnattributedReply'
                    $a1RunBox.ConfirmedVerdictOperationSequence = 1
                    $a1RunBox.WrddLowerDispatchState = 'UnknownUnattributedReply'
                    $rawEvidenceArchiveError = "SkippedNormalRawArchiveBecauseUnattributedReply($($a1RunBox.WrddReplyOperationMismatchReason))"
                    $sessionErrors.Add("UnattributedReplyOperationMismatch: verified-target reply did not match current WRDD seq=1 request ($($a1RunBox.WrddReplyOperationMismatchReason)); lower completion NOT credited to seq=1, retaining pending records until independent drain.")
                    if ($parsedRecord.RawOutputLength -gt 0 -and $null -ne $parsedRecord.RawOutputBytes -and $parsedRecord.RawOutputBytes.Length -gt 0) {
                        try {
                            $qEv = Save-AcpiA1QuarantinedEvidenceExclusive -RunDirectory $runDirFull `
                                -SessionId $sessionId -PolicyMode $parsedRecord.PolicyMode `
                                -ExpectedSeqNo ([uint32]1) -ObservedSeqNo $parsedRecord.SeqNo -RawBytes $parsedRecord.RawOutputBytes -Kind 'unattributed'
                            $a1RunBox.QuarantinedEvidenceFile = [pscustomobject]@{
                                FileName = $qEv.FileName; FullPath = $qEv.FullPath; BytesWritten = $qEv.BytesWritten
                                Sha256 = $qEv.Sha256; CreateNewEnforced = $true; Quarantined = $true
                                AttributedToCurrentRequest = $false; ExpectedSeqNo = [uint32]1; ObservedSeqNo = $parsedRecord.SeqNo
                                MismatchReason = $a1RunBox.WrddReplyOperationMismatchReason
                            }
                        } catch {
                            $sessionErrors.Add("QuarantinedEvidenceArchiveFailed: $($_.Exception.GetBaseException().Message)")
                        }
                    }
                } elseif (-not $wrddReplyFlagsOk) {
                    # R32 P1-2 & R33 P1-1: Reply matches verified target, seq=1, and fixed WRDD op, BUT flags contradict each other
                    # (including CompletionStatusValid=true with ActualCompletionObserved=false)!
                    # Target ownership IS ConfirmedSameTarget (allowing dead-owner 1/0/0), while non-forward / drain
                    # MUST remain unconfirmed until independent production drain! Always quarantine the original reply
                    # (even when RawOutputLength == 0 by saving the full 16,608 B record)!
                    if ($idq.Verdict -ceq 'PendingEvaluation') { $idq.Verdict = 'VerifiedSameTarget' }
                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                    $a1RunBox.PendingVerdictOperationKind = $null
                    $a1RunBox.PendingVerdictOperationSequence = 0
                    $a1RunBox.PendingVerdictOperationPhase = $null
                    $a1RunBox.ConfirmedVerdictOperationKind = 'WrddEvalContradictoryFlags'
                    $a1RunBox.ConfirmedVerdictOperationSequence = 1
                    $a1RunBox.WrddLowerDispatchState = 'UnknownContradictoryReplyFlags'
                    $rawEvidenceArchiveError = "SkippedNormalRawArchiveBecauseContradictoryReplyFlags($($a1RunBox.WrddReplyFlagsContradictionReason))"
                    $sessionErrors.Add("ContradictoryReplyFlags: verified-target seq=1 reply contained mutually exclusive flags ($($a1RunBox.WrddReplyFlagsContradictionReason)); refusing LowerFrameworkRejected/LowerCompletionObserved/SafeRemoveOrDrainConfirmed and retaining pending records until independent drain.")
                    $qFlagBytes = if ($parsedRecord.RawOutputLength -gt 0 -and $null -ne $parsedRecord.RawOutputBytes -and $parsedRecord.RawOutputBytes.Length -gt 0) {
                        $parsedRecord.RawOutputBytes
                    } else {
                        $ioctlRawResult.RawRecordBytes
                    }
                    $qFlagScope = if ($parsedRecord.RawOutputLength -gt 0 -and $null -ne $parsedRecord.RawOutputBytes -and $parsedRecord.RawOutputBytes.Length -gt 0) {
                        'RawOutputPayload'
                    } else {
                        'FullProbeRecord16608B'
                    }
                    if ($null -ne $qFlagBytes -and $qFlagBytes.Length -gt 0) {
                        try {
                            $qEvF = Save-AcpiA1QuarantinedEvidenceExclusive -RunDirectory $runDirFull `
                                -SessionId $sessionId -PolicyMode $parsedRecord.PolicyMode `
                                -ExpectedSeqNo ([uint32]1) -ObservedSeqNo $parsedRecord.SeqNo -RawBytes $qFlagBytes -Kind 'contradictory-flags'
                            $a1RunBox.QuarantinedEvidenceFile = [pscustomobject]@{
                                FileName = $qEvF.FileName; FullPath = $qEvF.FullPath; BytesWritten = $qEvF.BytesWritten
                                Sha256 = $qEvF.Sha256; CreateNewEnforced = $true; Quarantined = $true
                                PayloadScope = $qFlagScope
                                AttributedToCurrentRequest = $false; ExpectedSeqNo = [uint32]1; ObservedSeqNo = $parsedRecord.SeqNo
                                MismatchReason = $a1RunBox.WrddReplyFlagsContradictionReason
                            }
                        } catch {
                            $sessionErrors.Add("QuarantinedEvidenceArchiveFailed: $($_.Exception.GetBaseException().Message)")
                        }
                    }
                } else {
                    if ($idq.Verdict -ceq 'PendingEvaluation') { $idq.Verdict = 'VerifiedSameTarget' }
                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                    $a1RunBox.PendingVerdictOperationKind = $null
                    $a1RunBox.PendingVerdictOperationSequence = 0
                    $a1RunBox.PendingVerdictOperationPhase = $null
                    $a1RunBox.ConfirmedVerdictOperationKind = 'WrddEval'
                    $a1RunBox.ConfirmedVerdictOperationSequence = 1
                    switch -Exact ($replyFlagCheck.ValidState) {
                        'SubmittedLowerCompleted'        { $a1RunBox.WrddLowerDispatchState = 'ConfirmedForwardedAndLowerCompleted' }
                        'SubmittedInFlight'              { $a1RunBox.WrddLowerDispatchState = 'ConfirmedForwardedLowerPending' }
                        'FrameworkRejectedBeforeForward' { $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded' }
                        'LocalSetupFailed'               { $a1RunBox.WrddLowerDispatchState = 'ConfirmedNotForwarded'; $localSetupFailedFlag = $true }
                        default                          { $a1RunBox.WrddLowerDispatchState = 'UnknownPendingDriverReply' }
                    }
                    if ($policyModeMismatch) {
                        $rawEvidenceArchiveError = 'SkippedRawArchiveBecausePolicyModeMismatch'
                        $sessionErrors.Add("Observed A-1 driver PolicyMode ($($parsedRecord.PolicyMode)) differed from ExpectedPolicyMode ($expectedPolicyInt); rejecting WRDD evidence as PolicyModeMismatch.")
                    } elseif ([bool]$parsedRecord.ActualCompletionObserved -and (-not [bool]$parsedRecord.CompletionStatusValid)) {
                        $rawEvidenceArchiveError = 'SkippedRawArchiveBecauseCompletionStatusInvalid'
                        $sessionErrors.Add("Observed A-1 probe reply with CompletionStatusValid=false for seq=1; rejecting WRDD semantic acceptance and skipping normal raw archive.")
                    } elseif ([bool]$parsedRecord.ActualCompletionObserved -and (-not $wrddPayloadLenOk)) {
                        $rawEvidenceArchiveError = "SkippedRawArchiveBecausePayloadLengthMismatch($($a1RunBox.WrddPayloadLengthMismatchReason))"
                        $sessionErrors.Add("CompletedPayloadLengthMismatch: verified-target seq=1 reply had inconsistent payload length ($($a1RunBox.WrddPayloadLengthMismatchReason)); refusing TargetValidWrdd and normal raw archive.")
                        if ($parsedRecord.RawOutputLength -gt 0 -and $null -ne $parsedRecord.RawOutputBytes -and $parsedRecord.RawOutputBytes.Length -gt 0) {
                            try {
                                $qEvP = Save-AcpiA1QuarantinedEvidenceExclusive -RunDirectory $runDirFull `
                                    -SessionId $sessionId -PolicyMode $parsedRecord.PolicyMode `
                                    -ExpectedSeqNo ([uint32]1) -ObservedSeqNo $parsedRecord.SeqNo -RawBytes $parsedRecord.RawOutputBytes -Kind 'payload-mismatch'
                                $a1RunBox.QuarantinedEvidenceFile = [pscustomobject]@{
                                    FileName = $qEvP.FileName; FullPath = $qEvP.FullPath; BytesWritten = $qEvP.BytesWritten
                                    Sha256 = $qEvP.Sha256; CreateNewEnforced = $true; Quarantined = $true
                                    AttributedToCurrentRequest = $true; ExpectedSeqNo = [uint32]1; ObservedSeqNo = $parsedRecord.SeqNo
                                    MismatchReason = $a1RunBox.WrddPayloadLengthMismatchReason
                                }
                            } catch {
                                $sessionErrors.Add("QuarantinedEvidenceArchiveFailed: $($_.Exception.GetBaseException().Message)")
                            }
                        }
                    }
                }
                if ($wrddReplyOpMatched -and $wrddReplyFlagsOk -and $parsedRecord.RawOutputLength -gt 0 -and $null -ne $parsedRecord.RawOutputBytes -and $parsedRecord.RawOutputBytes.Length -gt 0) {
                    if ($policyModeMismatch -and $targetPdoVerified) {
                        $rawEvidenceArchiveError = 'SkippedRawArchiveBecausePolicyModeMismatch'
                    } elseif ($targetPdoVerified -and [bool]$parsedRecord.ActualCompletionObserved -and (-not [bool]$parsedRecord.CompletionStatusValid)) {
                        $rawEvidenceArchiveError = 'SkippedRawArchiveBecauseCompletionStatusInvalid'
                    } elseif ($targetPdoVerified -and [bool]$parsedRecord.ActualCompletionObserved -and (-not $wrddPayloadLenOk)) {
                        $rawEvidenceArchiveError = "SkippedRawArchiveBecausePayloadLengthMismatch($($a1RunBox.WrddPayloadLengthMismatchReason))"
                    } elseif ((-not $targetPdoVerified) -and ($null -eq $conflictPersistOutcome -or (-not [bool]$conflictPersistOutcome.Durable))) {
                        # R28 P1-2: Raw archiving must NEVER substitute when zero durable conflict markers could be persisted!
                        $rawEvidenceArchiveError = 'SkippedRawArchiveBecauseConflictPersistenceFailed'
                        $sessionErrors.Add("RawEvidenceArchiveSkipped: $rawEvidenceArchiveError")
                    } else {
                        try {
                            $rawEv = Save-AcpiA1RawEvidenceExclusive -RunDirectory $runDirFull `
                                -SessionId $sessionId -PolicyMode $parsedRecord.PolicyMode `
                                -SeqNo $parsedRecord.SeqNo -RawBytes $parsedRecord.RawOutputBytes
                            $rawEvidenceFile = [pscustomobject]@{
                                FileName = $rawEv.FileName; RelativePath = $rawEv.RelativePath; FullPath = $rawEv.FullPath; BytesWritten = $rawEv.BytesWritten
                                Sha256 = $rawEv.Sha256; CreateNewEnforced = $true; AttributedToBoundTarget = $targetPdoVerified
                            }
                        } catch {
                            $rawEvidenceArchiveError = $_.Exception.GetBaseException().Message
                            $sessionErrors.Add("RawEvidenceArchiveFailed: $rawEvidenceArchiveError")
                        }
                    }
                }
            } elseif ($null -ne $ioctlRawResult) {
                if ($idq.Verdict -ceq 'PendingEvaluation') { $idq.Verdict = 'VerifiedSameTarget' }
                $firstWaitFailedPost = ((Test-HasProp $ioctlRawResult 'FirstWaitFailed') -and [bool]$ioctlRawResult.FirstWaitFailed)
                $outer996Post = [bool]$ocAfter.OuterIoIncomplete996
                $outerW32Post = [int]$ioctlRawResult.Win32Error
                $a1RunBox.WrddUpperTerminalWin32Error = $outerW32Post
                $a1RunBox.WrddLowerDispatchState = 'UnknownPendingDriverReply'
                if ($firstWaitFailedPost) {
                    $a1RunBox.WrddUpperTerminalState = 'InFlightWaitFailed'
                    if ($ocAfter.OuterCancelAttempted -or $ocAfter.OuterRequestCompleted) {
                        $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                        $a1RunBox.PendingVerdictOperationKind = $null
                        $a1RunBox.PendingVerdictOperationSequence = 0
                        $a1RunBox.PendingVerdictOperationPhase = $null
                        $a1RunBox.ConfirmedVerdictOperationKind = 'WrddOuterWaitFailedCancel'
                        $a1RunBox.ConfirmedVerdictOperationSequence = 1
                    }
                    $sessionErrors.Add("OuterWaitFailedInFlight: Win32 WaitForSingleObject failed (FirstWaitResult=$($ioctlRawResult.FirstWaitResult), FirstWaitWin32Error=$($ioctlRawResult.FirstWaitWin32Error), CancelAttempted=$($ocAfter.OuterCancelAttempted), CancelCompleted=$($ocAfter.OuterCancelCompleted), PinnedHeld=$($ioctlRawResult.PinnedResourcesHeldInFlight)); refusing completion settlement and retaining pending records until independent drain.")
                } elseif ($outer996Post) {
                    # R33 P1-3 / P2-2: Defensive ERROR_IO_INCOMPLETE (996) after WAIT_OBJECT_0 -> upper request is still in flight,
                    # pinned buffers & event handle are retained in AcpiA1InFlightIoLease, lower drain is strictly unconfirmed,
                    # AND Q4 verified same target right before DeviceIoControl so dead-owner recovery can execute 1/0/0 -> 0/1/2 after drain!
                    $a1RunBox.WrddUpperTerminalState = 'InFlightIoIncomplete996'
                    $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                    $a1RunBox.PendingVerdictOperationKind = $null
                    $a1RunBox.PendingVerdictOperationSequence = 0
                    $a1RunBox.PendingVerdictOperationPhase = $null
                    $a1RunBox.ConfirmedVerdictOperationKind = 'WrddOuterIoIncomplete996'
                    $a1RunBox.ConfirmedVerdictOperationSequence = 1
                    $sessionErrors.Add("OuterIoIncompleteInFlight: GetOverlappedResult(wait=false) returned ERROR_IO_INCOMPLETE (996) after WAIT_OBJECT_0 (PinnedHeld=$($ioctlRawResult.PinnedResourcesHeldInFlight), EventHeld=$($a1RunBox.EventHandleRetainedInFlight), LeaseId=$($a1RunBox.InFlightLeaseId)); retaining pinned resources & pending records until independent drain.")
                } elseif ([bool]$ioctlRawResult.OuterDeadlineReached) {
                    # R31 P1-1 & R33 P1-2: Already-dispatched WRDD hit remaining outer monotonic budget deadline and returned to host
                    # (either via CancelIoEx or late 0/short-byte synchronous completion) with zero target conflict.
                    # Keep IoctlSubmitted=true & LowerCompletionObserved=false (retaining package/certs/pending until
                    # independent drain), while settling TargetOwnershipVerdict so verified drain can converge 0/1/2!
                    $a1RunBox.WrddUpperTerminalState = if ($ocAfter.OuterRequestCompleted -and [bool]$ioctlRawResult.Completed) {
                        'OuterCompletedZeroOrShortBytes'
                    } elseif ($ocAfter.OuterRequestCompleted -and $outerW32Post -eq 995) {
                        'OuterAborted995'
                    } elseif ($ocAfter.OuterRequestCompleted) {
                        "OuterFailedWin32_$outerW32Post"
                    } else {
                        'InFlightDeadlineUnconfirmed'
                    }
                    if ($ocAfter.OuterCancelAttempted -or $ocAfter.OuterRequestCompleted) {
                        $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                        $a1RunBox.PendingVerdictOperationKind = $null
                        $a1RunBox.PendingVerdictOperationSequence = 0
                        $a1RunBox.PendingVerdictOperationPhase = $null
                        $a1RunBox.ConfirmedVerdictOperationKind = 'WrddOuterDeadlineCancel'
                        $a1RunBox.ConfirmedVerdictOperationSequence = 1
                    }
                } else {
                    # R33 P1-3: Non-conflict upper termination without full 16,608 B probe record (e.g. external 995
                    # ERROR_OPERATION_ABORTED, or 0/short-byte synchronous return). Record upper terminal state explicitly,
                    # keep lower state UnknownPendingDriverReply (NEVER proving lower drain), and settle same-target ownership
                    # verdict (Q4 verified same target right before DeviceIoControl) so dead-owner recovery can execute
                    # 1/0/0 (no drain) -> 0/1/2 (after independent drain) -> 0/0/0 instead of getting stuck at 0/0/0!
                    if ($outerW32Post -in @(31, 1167, 433)) {
                        $hostOrDriverExitedFlag = $true
                    }
                    $a1RunBox.WrddUpperTerminalState = if ($ocAfter.OuterRequestCompleted -and [bool]$ioctlRawResult.Completed) {
                        'OuterCompletedZeroOrShortBytes'
                    } elseif ($ocAfter.OuterRequestCompleted -and $outerW32Post -eq 995) {
                        'OuterAborted995'
                    } elseif ($ocAfter.OuterRequestCompleted) {
                        "OuterFailedWin32_$outerW32Post"
                    } else {
                        'InFlightUnconfirmed'
                    }
                    if ($ocAfter.OuterRequestCompleted -or $ocAfter.OuterCancelAttempted) {
                        $a1RunBox.TargetOwnershipVerdict = 'ConfirmedSameTarget'
                        $a1RunBox.PendingVerdictOperationKind = $null
                        $a1RunBox.PendingVerdictOperationSequence = 0
                        $a1RunBox.PendingVerdictOperationPhase = $null
                        $a1RunBox.ConfirmedVerdictOperationKind = if ($outerW32Post -eq 995) {
                            'WrddOuterAborted995'
                        } elseif ([bool]$ioctlRawResult.Completed) {
                            'WrddOuterCompletedNoRecord'
                        } else {
                            'WrddOuterTerminatedNoRecord'
                        }
                        $a1RunBox.ConfirmedVerdictOperationSequence = 1
                    }
                    $sessionErrors.Add("A-1 WRDD IOCTL terminated at upper layer without full probe record (UpperTerminalState=$($a1RunBox.WrddUpperTerminalState), Completed=$($ioctlRawResult.Completed), OuterRequestCompleted=$($ocAfter.OuterRequestCompleted), Win32Error=$outerW32Post, Bytes=$($ioctlRawResult.BytesReturned)); lower dispatch remains UnknownPendingDriverReply pending independent drain.")
                }
            } elseif ($idq.Verdict -ceq 'PendingEvaluation') {
                $idq.Verdict = 'VerifiedSameTarget'
            }
            $postReason = if ($targetPdoConflict -or $targetEpochConflict) {
                if (-not [string]::IsNullOrWhiteSpace($targetConflictReason)) { $targetConflictReason } else { 'TargetPdoMismatchConflict' }
            } elseif ($budgetExpiredBeforeDispatch) {
                'OuterSessionBudgetExpiredBeforeWrddDispatch'
            } elseif ($a1RunBox.TransportMethodEnteredNotSent) {
                'WrddTransportMethodEnteredNotSent'
            } elseif (-not [bool]$a1RunBox.WrddReplyOperationMatched) {
                'UnattributedReplyOperationMismatch'
            } elseif (-not [bool]$a1RunBox.WrddReplyFlagsConsistent) {
                'ContradictoryReplyFlags'
            } elseif ($null -ne $ioctlRawResult -and (Test-HasProp $ioctlRawResult 'FirstWaitFailed') -and [bool]$ioctlRawResult.FirstWaitFailed) {
                'OuterWaitFailedInFlight'
            } elseif ([bool]$a1RunBox.OuterIoIncomplete996) {
                'OuterIoIncompleteInFlight'
            } elseif ($a1RunBox.WrddUpperTerminalState -ceq 'OuterAborted995') {
                'OuterRequestAbortedLowerDrainUnconfirmed'
            } elseif ($idq.UnknownInFlight) {
                'IdentityQueryCancelUnconfirmedInFlight'
            } elseif ($idq.FormatInvalid) {
                'IdentityQueryFormatInvalid'
            } else { '' }
            if ($targetPdoConflict -or $targetEpochConflict) {
                [void](& $persistConfirmedConflict $postReason "Post-IOCTL conflict persistence sync ($postReason).")
            } elseif ($budgetExpiredBeforeDispatch) {
                Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                    -LastRecoveryReason $postReason -A1ProbeState (& $buildA1State $false) -RequireAllThreeRecords
            } else {
                Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName `
                    -LastRecoveryReason $postReason -A1ProbeState (& $buildA1State $false)
            }
        } catch {
            $sessionErrors.Add($_.Exception.GetBaseException().Message)
        } finally {
            # R25 P1: Always close/dispose the bound A-1 device handle BEFORE any Intel handback so
            # no open user-mode file handle blocks PnP teardown during driver restoration.
            if ($null -ne $boundHandle -and (-not $boundHandleClosed)) {
                $boundHandleClosed = $true
                try {
                    if ($null -ne $closeBoundHandleFn) {
                        & $closeBoundHandleFn $boundHandle
                    } elseif ($boundHandle -is [IDisposable]) {
                        $boundHandle.Dispose()
                    }
                } catch {}
            }
            if (-not $abortedSimulatedCrash) {
                $cleanupSw = [Diagnostics.Stopwatch]::StartNew()
                $timeline.HostCleanupStartUtc = [datetime]::UtcNow.ToString('o')
                # P1-1 GATE 1: Evaluate A-1 handback permission STRICTLY BEFORE initiating ANY device handback!
                $preHandbackObs = & $buildObsHash $false
                $preHandbackDecision = Resolve-AcpiA1RunDecision -Observation $preHandbackObs
                # R24/R26: Preserve partial pre-bind locked disk evidence ONLY when immediate 3/3 post-bind verification
                # never succeeded. Once post-bind 3/3 evidence IS established, ALWAYS persist A1ProbeState (including
                # TargetPdoConflict=true / TargetEpochConflict=true and IdentityQueryUnknownInFlight=true) to disk!
                $preservePreBindPartialEvidenceOnly = ($bindingOwnershipConflict -and (-not ($null -ne $preInterfaceWaitVerify -and [bool]$preInterfaceWaitVerify.Verified)))
                if ($a1RunBox.TargetPdoConflict) { $targetPdoConflict = $true }
                if ($a1RunBox.TargetEpochConflict) { $targetEpochConflict = $true }
                if (-not [string]::IsNullOrWhiteSpace([string]$a1RunBox.TargetConflictPhase) -and [string]::IsNullOrWhiteSpace([string]$targetConflictPhase)) { $targetConflictPhase = $a1RunBox.TargetConflictPhase }
                if (-not [string]::IsNullOrWhiteSpace([string]$a1RunBox.TargetConflictReason) -and [string]::IsNullOrWhiteSpace([string]$targetConflictReason)) { $targetConflictReason = $a1RunBox.TargetConflictReason }
                if ($a1RunBox.ReadyEvidenceMissing) { $readyEvidenceMissing = $true }
                if (-not [string]::IsNullOrWhiteSpace([string]$a1RunBox.ReadyEvidenceMissingReason) -and [string]::IsNullOrWhiteSpace([string]$readyEvidenceMissingReason)) { $readyEvidenceMissingReason = $a1RunBox.ReadyEvidenceMissingReason }
                if ($livePnpGuardBox.PreSubmitFailed) { $preSubmitPersistenceFailed = $true }
                if ($null -eq $preSubmitVerify -and $null -ne $livePnpGuardBox.PreSubmitVerify) { $preSubmitVerify = $livePnpGuardBox.PreSubmitVerify }
                if ($null -ne $watchdogHandle -and (-not $preservePreBindPartialEvidenceOnly)) {
                    if ($targetPdoConflict -or $targetEpochConflict) {
                        $finCReas = if (-not [string]::IsNullOrWhiteSpace($targetConflictReason)) { $targetConflictReason } else { 'TargetPdoMismatchConflict' }
                        [void](& $persistConfirmedConflict $finCReas "Finally conflict sync ($finCReas).")
                    } else {
                        try { Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName -A1ProbeState (& $buildA1State $false) } catch {}
                    }
                }

                if ($bindAttempted) {
                    if (-not $preHandbackDecision.SafeToInitiateHandback) {
                        $handbackNativeResult = 'DeferredUnsafeToHandback'
                        $handbackInstallApplied = $false
                        $recoveryErrors.Add("Deferring Intel handback because A-1 decision ($($preHandbackDecision.Classification)) forbids initiating handback while lower completion is unknown and deadline/cancel has not settled.")
                        if (-not $preservePreBindPartialEvidenceOnly) {
                            $deferReason = if (-not [string]::IsNullOrWhiteSpace($targetConflictReason)) {
                                $targetConflictReason
                            } elseif (-not [string]::IsNullOrWhiteSpace($readyEvidenceMissingReason)) {
                                $readyEvidenceMissingReason
                            } elseif ($idq.UnknownInFlight -or $idq.InFlightSequence -gt 0) {
                                'A1IdentityQueryInFlightUnsafeToHandback'
                            } else {
                                'A1InFlightUnsafeToHandback'
                            }
                            try {
                                Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason $deferReason `
                                    -LastRecoveryDetail "Deferred handback in finally (Classification=$($preHandbackDecision.Classification), Reason=$deferReason)." `
                                    -A1ProbeState (& $buildA1State $false)
                            } catch {}
                        }
                    } else {
                        # P1-1 GATE 2: Canonical ownership, arrival-A, and section-family verification BEFORE device write!
                        $handbackAuth = Test-ActiveSessionHandbackOwnership -WatchdogHandle $watchdogHandle `
                            -SavedIntel $savedIntel -PublishedInf $published `
                            -HadBindingOwnershipConflict $bindingOwnershipConflict `
                            -ReadDevicePropsFn $readPropsFn -InspectStoreInfFn $inspectStoreFn `
                            -BypassStoreCheck $bypassStoreCheck -IsPidAliveFn $isPidAliveFn -ExpectedOwnerPid $PID
                        if ($handbackAuth.AlreadyIntel) {
                            $handbackNativeResult = 'AlreadyIntelBeforeHandback'
                            $handbackInstallApplied = $false
                            $intelRestored = $true
                        } elseif (-not $handbackAuth.Allowed) {
                            $handbackNativeResult = 'SkippedBeforeHandback'
                            $handbackInstallApplied = $false
                            $recoveryErrors.Add("Skipping Intel handback because bound device ownership could not be confirmed ($($handbackAuth.Reason)): $($handbackAuth.Detail)")
                            try {
                                Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason ([string]$handbackAuth.Reason) -LastRecoveryDetail ([string]$handbackAuth.Detail)
                            } catch {
                                $cleanupErrors.Add("Failed to persist handback skip state: $($_.Exception.GetBaseException().Message)")
                            }
                        } else {
                            $nativeHandbackCompleted = $false
                            $timeline.HandbackStartUtc = [datetime]::UtcNow.ToString('o')
                            try {
                                $restoreOwnRec = $handbackAuth.OwnershipRecord
                                $restoreManPath = if ($null -ne $watchdogHandle) { [string]$watchdogHandle.ManifestPath } else { '' }
                                $restoreLedPath = if ($null -ne $watchdogHandle) { [string]$watchdogHandle.ActiveOwnerPath } else { '' }
                                $restoreAuthorize = [Func[MarcoDrop.HandbackDecision]]{
                                    $dec = if ($null -ne $authCallbackFn) {
                                        & $authCallbackFn $savedIntel $published $restoreOwnRec $restoreManPath $restoreLedPath
                                    } else {
                                        Get-RadioRecoveryAuthorization $savedIntel $published $restoreOwnRec $false $true $restoreManPath $restoreLedPath $false $true $PID
                                    }
                                    $obs = $script:LastRadioRecoveryObservation
                                    $handbackAuthorizationLog.Add([ordered]@{
                                        CallIndex = $handbackAuthorizationLog.Count + 1
                                        ObservedService = if ($null -ne $obs) { $obs.ObservedService } else { $null }
                                        ObservedInf = if ($null -ne $obs) { $obs.ObservedInf } else { $null }
                                        ObservedHealthy = if ($null -ne $obs) { [bool]$obs.ObservedHealthy } else { $false }
                                        ObservedArrivalFileTimeUtc = if ($null -ne $obs) { $obs.ObservedArrivalFileTimeUtc } else { $null }
                                        AuthorizationKind = [string]$dec.Kind
                                        AuthorizedArrivalFileTimeUtc = [int64]$dec.AuthorizedArrivalFileTimeUtc
                                        Reason = [string]$dec.Reason
                                    })
                                    return $dec
                                }
                                $handbackNativeResult = if ($null -ne $handbackFn) {
                                    & $handbackFn $savedIntel $published $restoreAuthorize
                                } else {
                                    [MarcoDrop.IntelHandback]::SelectIntelAfterProbeAuthorized(
                                        $savedIntel.InstanceId, $savedIntel.Inf, $savedIntel.Provider,
                                        $savedIntel.Version, $savedIntel.Section, $savedIntel.Model,
                                        $published, $restoreAuthorize)
                                }
                                $nativeHandbackCompleted = $true
                                $handbackInstallApplied = ($handbackNativeResult -in @('InstalledPendingVerification', 'RebootRequired'))
                                if ($handbackInstallApplied) { $handbackInstallsCount++ }
                            } catch {
                                $hbErrMsg = $_.Exception.GetBaseException().Message
                                $handbackNativeResult = 'AbortedWithoutInstall'
                                $handbackInstallApplied = $false
                                $recoveryErrors.Add("Handback error (driver installation not applied): $hbErrMsg")
                                try {
                                    Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason 'HandbackInstallRefused' -LastRecoveryDetail $hbErrMsg
                                } catch {
                                    $cleanupErrors.Add("Failed to persist handback refusal state: $($_.Exception.GetBaseException().Message)")
                                }
                            } finally {
                                try {
                                    if ($null -ne $finishTrialFn) { & $finishTrialFn $savedIntel.InstanceId $published }
                                    else { [MarcoDrop.IntelHandback]::FinishIdentityTrial($savedIntel.InstanceId, $published) }
                                } catch {}
                            }

                            if ($nativeHandbackCompleted) {
                                $postHandbackStage = 'PostInstallIntelVerification'
                                try {
                                    $restoreTimer = [Diagnostics.Stopwatch]::StartNew()
                                    $maxWaitRestore = if ($useSeams) { 0.5 } else { 25.0 }
                                    do {
                                        try {
                                            $cur = & $getHandbackDev
                                            if ($cur.Owner -eq 'Intel' -and $cur.Healthy) {
                                                & $testBaseline $savedIntel $cur
                                                $intelAfter = $cur; $intelRestored = $true; break
                                            }
                                        } catch {}
                                        if (-not $useSeams) { Start-Sleep -Milliseconds 500 } else { break }
                                    } while ($restoreTimer.Elapsed.TotalSeconds -lt $maxWaitRestore)

                                    if ($intelRestored) {
                                        $timeline.HandbackCompletedUtc = [datetime]::UtcNow.ToString('o')
                                        $postHandbackStage = 'PersistIntelRestoredStage'
                                        try {
                                            Update-SessionWatchdogStage $watchdogHandle -Stage 'IntelRestoredPendingCleanup' -A1ProbeState (& $buildA1State $true)
                                        } catch {
                                            $stageErrMsg = $_.Exception.GetBaseException().Message
                                            $postHandbackError = [ordered]@{ Stage = 'PersistIntelRestoredStage'; Error = $stageErrMsg }
                                            $cleanupErrors.Add("Post-handback state persistence error: $stageErrMsg")
                                        }
                                        $postHandbackStage = 'PostInstallWlanVerification'
                                        $wlanTimer = [Diagnostics.Stopwatch]::StartNew()
                                        $maxWaitWlan = if ($useSeams) { 0.5 } else { 20.0 }
                                        do {
                                            try {
                                                $wirelessAfter = & $getWireless $savedIntel
                                                if ($wirelessAfter.WlanDriverResponding) { break }
                                            } catch {}
                                            if (-not $useSeams) { Start-Sleep -Milliseconds 500 } else { break }
                                        } while ($wlanTimer.Elapsed.TotalSeconds -lt $maxWaitWlan)
                                        if (-not ($wirelessAfter -and $wirelessAfter.WlanDriverResponding)) { $wlanTimedOut = $true }
                                    }
                                } catch {
                                    $postErrMsg = $_.Exception.GetBaseException().Message
                                    $postHandbackError = [ordered]@{ Stage = $postHandbackStage; Error = $postErrMsg }
                                    $cleanupErrors.Add("Post-handback error at $($postHandbackStage): $postErrMsg")
                                }
                            }
                        }
                    }
                }

                # Re-verify current Intel device health before deciding cleanup & Option-B eligibility
                $preCleanupWlanResponding = [bool]($wirelessAfter -and $wirelessAfter.WlanDriverResponding)
                if (-not $bindAttempted) {
                    $preCleanupIntelConfirmed = $true
                    $preCleanupHealthReason = 'NotApplicableNeverBound'
                } elseif (-not $preHandbackDecision.SafeToInitiateHandback) {
                    $preCleanupIntelConfirmed = $false
                    $preCleanupHealthReason = 'DeferredUnsafeToHandback'
                } else {
                    try {
                        $preCleanupProps = if ($null -ne $readPropsFn) { & $readPropsFn ([string]$savedIntel.InstanceId) } else { Read-ProbeProperties ([string]$savedIntel.InstanceId) }
                        if (Test-MatchesExpectedIntelBinding -Props $preCleanupProps -SavedIntel $savedIntel) {
                            $preCleanupIntelConfirmed = $true
                            $preCleanupHealthReason = 'VerifiedFreshIntelBinding'
                        } else {
                            $intelRestored = $false
                            $preCleanupIntelConfirmed = $false
                            $preCleanupHealthReason = 'PreCleanupIntelHealthCheckFailed'
                            $cleanupErrors.Add('Pre-cleanup Intel health re-verification failed; retaining package, certificates, and watchdog.')
                        }
                    } catch {
                        $intelRestored = $false
                        $preCleanupIntelConfirmed = $false
                        $preCleanupHealthReason = 'PreCleanupDeviceReadError'
                        $cleanupErrors.Add("Pre-cleanup device property read error: $($_.Exception.GetBaseException().Message)")
                    }
                }

                # P1-1 GATE 3: Evaluate final decision AND shared A-1 cleanup eligibility BEFORE pkg/cert removal!
                $intelHealthyFinal = ($preCleanupIntelConfirmed -and $preCleanupWlanResponding -and $recoveryErrors.Count -eq 0 -and $null -eq $postHandbackError)
                $decision = Resolve-AcpiA1RunDecision -Observation (& $buildObsHash $intelHealthyFinal)
                if ($null -ne $watchdogHandle -and (-not $preservePreBindPartialEvidenceOnly)) {
                    try { Update-SessionWatchdogStage $watchdogHandle -SessionKind 'AcpiA1Probe' -TargetPdoName $boundPdoName -A1ProbeState (& $buildA1State $intelHealthyFinal) } catch {}
                }
                $sharedCleanupGate = if ($null -ne $watchdogHandle) {
                    Test-A1SessionCleanupEligibility -Record $null -ManifestPath ([string]$watchdogHandle.ManifestPath) `
                        -LedgerPath ([string]$watchdogHandle.ActiveOwnerPath) -InstanceId ([string]$savedIntel.InstanceId) -OwnerConfirmedDead $false
                } else {
                    [pscustomobject]@{ IsA1 = $true; CanCommitCleanup = $true; Reason = 'NoWatchdogHandle' }
                }

                $canCommitSessionCleanup = (-not $bindAttempted) -or (
                    $intelHealthyFinal -and
                    (-not $preSubmitPersistenceFailed) -and
                    (-not $preQueryGuardBox.Failed) -and
                    (-not $livePnpGuardBox.Failed) -and
                    (-not $a1RunBox.TransportMethodEnteredNotSent) -and
                    (-not $readyEvidenceMissing) -and
                    (-not $targetPdoConflict) -and
                    (-not $targetEpochConflict) -and
                    (-not $idq.UnknownInFlight) -and
                    ($idq.InFlightSequence -eq 0) -and
                    (-not $decision.PreservePendingRecordsAndWatchdog) -and
                    [bool]$sharedCleanupGate.CanCommitCleanup
                )

                if ($published -and $addedPackage -and $canCommitSessionCleanup) {
                    try {
                        $rmRes = if ($null -ne $removePkgFn) {
                            & $removePkgFn $published $pkgIdStr
                        } else {
                            $trustedPre = Get-TrustedWatchdogGenerationState $watchdogHandle
                            $expectedFinallyId = if ($null -ne $trustedPre -and -not [string]::IsNullOrWhiteSpace([string]$trustedPre.PackageIdentity)) { [string]$trustedPre.PackageIdentity } else { $pkgIdStr }
                            Invoke-VerifiedPackageRemoval -PublishedInf $published -ExpectedIdentity $expectedFinallyId -InspectStoreInfFn $inspectStoreFn
                        }
                        if ($rmRes.Cleaned) {
                            $removedDriverStorePackage = [bool]$rmRes.RemovedNow
                            $packageCleanupResolved = $true
                            Update-SessionWatchdogStage $watchdogHandle -PackageCleaned $true
                        } else {
                            $cleanupErrors.Add("DriverStore cleanup could not verify package identity for ${published} ($($rmRes.Disposition)): $($rmRes.Error)")
                        }
                    } catch {
                        $cleanupErrors.Add("DriverStore cleanup error: $($_.Exception.GetBaseException().Message)")
                    }
                } elseif ($bindAttempted -and $addedPackage -and -not $canCommitSessionCleanup) {
                    $cleanupErrors.Add("DriverStore package $published retained pending safe recovery (Classification=$($decision.Classification), PreservePending=$($decision.PreservePendingRecordsAndWatchdog), SharedGate=$($sharedCleanupGate.Reason)).")
                }

                if ($canCommitSessionCleanup) {
                    try {
                        $removedCertificates = @(Remove-SessionCertificates -AddedEntries $addedCertificates -StoreAdapter $certStoreAdapter)
                        Update-SessionWatchdogStage $watchdogHandle -CertificatesCleaned $true
                    } catch {
                        $cleanupErrors.Add("Certificate cleanup error: $($_.Exception.GetBaseException().Message)")
                    }
                } elseif (@($addedCertificates).Count -gt 0) {
                    $cleanupErrors.Add("Session certificates retained pending safe recovery (Classification=$($decision.Classification), PreservePending=$($decision.PreservePendingRecordsAndWatchdog), SharedGate=$($sharedCleanupGate.Reason)).")
                }

                $canRevokeWatchdog = ($canCommitSessionCleanup -and (-not $addedPackage -or $packageCleanupResolved) -and $cleanupErrors.Count -eq 0)
                if ($null -ne $watchdogHandle -and $canRevokeWatchdog) {
                    $watchdogRevoked = Stop-CrashSafetyWatchdog $watchdogHandle
                }
                $timeline.HostCleanupCompletedUtc = [datetime]::UtcNow.ToString('o')
                $timeline.HostCleanupDurationMs = [int64]$cleanupSw.ElapsedMilliseconds
            }
        }

        if ($abortedSimulatedCrash) {
            return [pscustomobject]@{ Mode = 'SimulatedParentCrash'; ReportPath = $null; Report = $null; WatchdogHandle = $watchdogHandle }
        }

        $runEndUtc = [datetime]::UtcNow
        $diagAudit = Read-AcpiA1DiagnosticAudit -InstanceId ([string]$savedIntel.InstanceId) `
            -StartUtc $runStartUtc -EndUtc $runEndUtc -AuditFn $diagAuditFn

        $cleanupState = if ($canRevokeWatchdog -and $cleanupErrors.Count -eq 0) { 'CleanedAndCompleted' } else { 'CleanupDeferredPendingRecovery' }

        $parsedSummary = if ($null -ne $parsedRecord) {
            [ordered]@{
                PolicyMode = $parsedRecord.PolicyMode; PolicyModeName = $parsedRecord.PolicyModeName
                SeqNo = $parsedRecord.SeqNo; MethodName = $parsedRecord.MethodName
                IoctlCodeHex = $parsedRecord.IoctlCodeHex; InputBytes = $parsedRecord.InputBytes
                InputSignatureHex = $parsedRecord.InputSignatureHex
                TargetHardwareIdVerified = $parsedRecord.TargetHardwareIdVerified
                PdoNameVerified = $parsedRecord.PdoNameVerified
                TargetEpochVerified = $parsedRecord.TargetEpochVerified
                PnpEpoch = $parsedRecord.PnpEpoch
                DeviceInstanceToken = $parsedRecord.DeviceInstanceToken
                ArrivalEpochToken = $parsedRecord.ArrivalEpochToken
                RequestFormatted = $parsedRecord.RequestFormatted
                RequestSubmitted = $parsedRecord.RequestSubmitted
                FrameworkRejectedBeforeForward = $parsedRecord.FrameworkRejectedBeforeForward
                RequestDeadline2sReached = $parsedRecord.RequestDeadline2sReached
                CancelRequestedOrObserved = $parsedRecord.CancelRequestedOrObserved
                ActualCompletionObserved = $parsedRecord.ActualCompletionObserved
                CompletionStatusValid = $parsedRecord.CompletionStatusValid
                FormatNtStatusHex = $parsedRecord.FormatNtStatusHex
                CompletionNtStatusHex = $parsedRecord.CompletionNtStatusHex
                InformationBytes = $parsedRecord.InformationBytes; RawOutputLength = $parsedRecord.RawOutputLength
                SendStartUtc100ns = $parsedRecord.SendStartUtc100ns
                RequestDeadline2sUtc100ns = $parsedRecord.RequestDeadline2sUtc100ns
                CancelObservedUtc100ns = $parsedRecord.CancelObservedUtc100ns
                ActualCompletionUtc100ns = $parsedRecord.ActualCompletionUtc100ns
                PdoNameAscii = $parsedRecord.PdoNameAscii
                TxAuthorized = $false; FirmwareLoaded = $false; DmaExposed = $false
            }
        } else { $null }

        $report = [ordered]@{
            Scope = "Physical AX101 Candidate A-1 UMDF 2.33 read-only WRDD probe ($driverVersion, $ExpectedPolicyMode)"
            Mode = 'HardwareProbe'
            SessionId = $sessionId
            StartedUtc = $runStartUtc.ToString('o')
            EndedUtc = $runEndUtc.ToString('o')
            CanAuthorizeTx = $false
            Package = $packageInfo
            CatalogSha256 = $ExpectedCatalogSha256
            ExpectedPolicyMode = $ExpectedPolicyMode
            ExpectedPolicyModeValue = $expectedPolicyInt
            ObservedPolicyMode = $a1RunBox.ObservedPolicyMode
            PolicyModeMismatch = [bool]$a1RunBox.PolicyModeMismatch
            PolicyConformingWrddEvidence = ($null -ne $decision -and $decision.Classification -ceq 'TargetValidWrdd' -and [bool]$decision.BiosCandidateAccepted -and [bool]$decision.SourceTrusted -and (-not [bool]$a1RunBox.PolicyModeMismatch))
            RunDirectoryAclCheck = $aclCheck
            EnvironmentBefore = $envState
            IntelBefore = $activeIntel
            WirelessBefore = $wirelessBefore
            PublishedProbeInf = $published
            TargetInstanceId = [string]$savedIntel.InstanceId
            TargetPdoName = $boundPdoName
            TargetPdoVerified = $targetPdoVerified
            TargetPdoConflict = ($targetPdoConflict -or $targetEpochConflict)
            TargetEpochConflict = ($targetEpochConflict -or $targetPdoConflict)
            TargetOwnershipVerdict = if ($targetPdoConflict -or $targetEpochConflict) { 'ConfirmedConflict' } else { [string]$a1RunBox.TargetOwnershipVerdict }
            ExpectedDriverVersion = $driverVersion
            ObservedDriverVersion = $a1RunBox.ObservedDriverVersion
            ObservedHardwareIds = @($a1RunBox.ObservedHardwareIds)
            ObservedDriverProvider = $a1RunBox.ObservedDriverProvider
            ObservedHealthPhase = $a1RunBox.ObservedHealthPhase
            ObservedHealthy = $a1RunBox.ObservedHealthy
            ObservedHealthSource = $a1RunBox.ObservedHealthSource
            ObservedProblemCode = $a1RunBox.ObservedProblemCode
            ObservedDevNodeStatus = $a1RunBox.ObservedDevNodeStatus
            ObservedDevNodeStatusHex = $a1RunBox.ObservedDevNodeStatusHex
            ObservedHealthHistory = $a1RunBox.ObservedHealthHistory.ToArray()
            ObservedPnpDiagnostics = $a1RunBox.ObservedPnpDiagnostics.ToArray()
            ZeroTxInvariantViolated = [bool]$a1RunBox.ZeroTxInvariantViolated
            TargetConflictPhase = $targetConflictPhase
            TargetConflictReason = $targetConflictReason
            ReadyEvidenceMissingReason = $readyEvidenceMissingReason
            RawEvidenceArchiveError = $rawEvidenceArchiveError
            ConflictPersistenceError = $a1RunBox.ConflictPersistenceError
            ConflictTombstonePaths = @($a1RunBox.ConflictTombstonePaths)
            PreTransportCommitFailed = [bool]$a1RunBox.PreTransportCommitFailed
            PreTransportCommitError = $a1RunBox.PreTransportCommitError
            WrddPreTransportVerification = $a1RunBox.WrddPreTransportVerification
            PreQueryPersistenceVerification = $preQueryGuardBox.LastVerify
            LivePnpReadSequence = [int]$a1RunBox.LivePnpReadSequence
            LivePnpReadPhase = $a1RunBox.LivePnpReadPhase
            LivePnpPreReadVerification = $a1RunBox.LivePnpPreReadVerification
            PreReadRefusalAbortedBeforeObservation = [bool]$a1RunBox.PreReadRefusalAbortedBeforeObservation
            PreReadRefusalPhase = $a1RunBox.PreReadRefusalPhase
            PreReadRefusalSequence = [int]$a1RunBox.PreReadRefusalSequence
            OuterBudgetExpiredBeforeDispatch = [bool]$a1RunBox.OuterBudgetExpiredBeforeDispatch
            ExpectedWrddSeqNo = [uint32]$a1RunBox.ExpectedWrddSeqNo
            ObservedWrddSeqNo = $a1RunBox.ObservedWrddSeqNo
            WrddReplyOperationMatched = [bool]$a1RunBox.WrddReplyOperationMatched
            WrddReplyOperationMismatchReason = $a1RunBox.WrddReplyOperationMismatchReason
            WrddReplyFlagsConsistent = [bool]$a1RunBox.WrddReplyFlagsConsistent
            WrddReplyFlagsContradictionReason = $a1RunBox.WrddReplyFlagsContradictionReason
            WrddPayloadLengthConsistent = [bool]$a1RunBox.WrddPayloadLengthConsistent
            WrddPayloadLengthMismatchReason = $a1RunBox.WrddPayloadLengthMismatchReason
            QuarantinedEvidenceFile = $a1RunBox.QuarantinedEvidenceFile
            AttributedToBoundTarget = ($targetPdoVerified -and [bool]$a1RunBox.WrddReplyOperationMatched -and [bool]$a1RunBox.WrddReplyFlagsConsistent -and (-not $targetPdoConflict) -and (-not $targetEpochConflict) -and (-not $bindingOwnershipConflict) -and (-not $readyEvidenceMissing))
            InterfacePath = $interfacePath
            IdentityQueryTelemetry = [ordered]@{
                Sequence = [int]$idq.Sequence
                InFlightSequence = [int]$idq.InFlightSequence
                CompletedSequence = [int]$idq.CompletedSequence
                LastPhase = $idq.Phase
                Verdict = $idq.Verdict
                HandlesOpened = [int]$idq.HandlesOpened
                QueryCalls = [int]$idq.Attempts
                QuerySubmitted = [bool]$idq.Submitted
                QueryCompleted = [bool]$idq.Completed
                QueryCompletedCount = [int]$idq.CompletedCount
                CancelAttempted = [bool]$idq.CancelAttempted
                CancelAttempts = [int]$idq.CancelAttempts
                CancelCompleted = [bool]$idq.CancelCompleted
                CancelConfirmed = [int]$idq.CancelConfirmed
                UnknownInFlight = ([bool]$idq.UnknownInFlight -or ($idq.InFlightSequence -gt 0))
                FormatInvalid = [bool]$idq.FormatInvalid
                LastWin32Error = [int]$idq.LastWin32Error
                LastBytesReturned = [uint32]$idq.LastBytesReturned
                LastFailureReason = $idq.LastFailureReason
                StartUtc = $idq.StartUtc
            }
            BoundHandleIdentity = if ($null -ne $boundHandleIdentity) {
                [ordered]@{
                    InterfacePath = $interfacePath
                    PolicyMode = [uint32]$boundHandleIdentity.PolicyMode
                    PnpEpoch = [uint32]$boundHandleIdentity.PnpEpoch
                    DeviceInstanceToken = [uint64]$boundHandleIdentity.DeviceInstanceToken
                    ArrivalEpochToken = [uint64]$boundHandleIdentity.ArrivalEpochToken
                    PdoNameAscii = [string]$boundHandleIdentity.PdoNameAscii
                    ClosedBeforeHandback = $boundHandleClosed
                }
            } else { $null }
            Timeline = $timeline
            FirstBoundPnpObservation = $firstBoundPnpObservation
            BindingPersistenceTrace = $bindingPersistenceTrace
            PreInterfaceWaitPersistenceVerification = $preInterfaceWaitVerify
            BindingEvidenceVerification = $bindingEvidenceCheck
            PreSubmitTargetReVerification = $preSubmitTargetReVerification
            PreSubmitPersistenceVerification = $preSubmitVerify
            PreDispatchTargetReVerification = $preDispatchTargetReVerification
            PreHandbackDecision = $preHandbackDecision
            IoctlTransport = if ($null -ne $ioctlRawResult) {
                $ocRep = & $resolveOuterCancelAndComp
                [ordered]@{
                    InterfaceFound = [bool]$ioctlRawResult.InterfaceFound
                    WrddTransportMethodEntered = [bool]$a1RunBox.WrddTransportMethodEntered
                    WrddUpperIoctlSent = ($wrddUpperIoctlSentCount -gt 0)
                    WrddUpperDispatchState = $a1RunBox.WrddUpperDispatchState
                    WrddUpperTransportEntryObserved = [bool]$a1RunBox.WrddUpperTransportEntryObserved
                    WrddUpperTerminalState = $a1RunBox.WrddUpperTerminalState
                    WrddUpperTerminalWin32Error = [int]$a1RunBox.WrddUpperTerminalWin32Error
                    WrddLowerDispatchState = $a1RunBox.WrddLowerDispatchState
                    OuterBudgetExpiredBeforeDispatch = [bool]$a1RunBox.OuterBudgetExpiredBeforeDispatch
                    OuterBudgetElapsedBeforeDispatchMs = $timeline.OuterBudgetElapsedBeforeDispatchMs
                    OuterBudgetRemainingBeforeDispatchMs = $timeline.OuterBudgetRemainingBeforeDispatchMs
                    EffectiveOuterTimeoutMs = $timeline.OuterBudgetEffectiveTimeoutMs
                    SubmitDurationMs = $timeline.SubmitDurationMs
                    DispatchPermitGranted = [bool]$timeline.DispatchPermitGranted
                    DispatchDecisionOrder = $timeline.DispatchDecisionOrder
                    DispatchDecisionElapsedMs = $timeline.DispatchDecisionElapsedMs
                    DeadlineMonitorArmed = [bool]$timeline.DeadlineMonitorArmed
                    DeadlineMonitorTriggered = [bool]$timeline.DeadlineMonitorTriggered
                    DeadlineMonitorElapsedMs = $timeline.DeadlineMonitorElapsedMs
                    CancelInitiatedDuringSubmit = [bool]$timeline.CancelInitiatedDuringSubmit
                    CancelIoExAttempts = [int]$timeline.CancelIoExAttempts
                    CancelIoExWin32Error = $timeline.CancelIoExWin32Error
                    CancelOutcome = [string]$ocRep.CancelOutcome
                    OuterRequestOutcome = [string]$ocRep.OuterRequestOutcome
                    LateSynchronousCompletionAfterDeadline = [bool]$timeline.LateSynchronousCompletionAfterDeadline
                    OuterIoIncomplete996 = [bool]$ocRep.OuterIoIncomplete996
                    FirstWaitTimeoutMs = $timeline.FirstWaitTimeoutMs
                    FirstWaitSkippedExpiredAfterSubmit = [bool]$timeline.FirstWaitSkippedExpiredAfterSubmit
                    FirstWaitResult = $timeline.FirstWaitResult
                    FirstWaitFailed = [bool]$timeline.FirstWaitFailed
                    FirstWaitWin32Error = $timeline.FirstWaitWin32Error
                    CancelTriggerElapsedMs = $timeline.CancelTriggerElapsedMs
                    CancelWaitResult = $timeline.CancelWaitResult
                    PinnedResourcesHeldInFlight = [bool]$timeline.PinnedResourcesHeldInFlight
                    EventHandleRetainedInFlight = [bool]$timeline.EventHandleRetainedInFlight
                    InFlightLeaseId = [int64]$timeline.InFlightLeaseId
                    BlockingGetOverlappedWaitUsed = [bool]$timeline.BlockingGetOverlappedWaitUsed
                    PolicyModeMismatch = [bool]$a1RunBox.PolicyModeMismatch
                    ObservedPolicyMode = $a1RunBox.ObservedPolicyMode
                    ZeroTxInvariantViolated = [bool]$a1RunBox.ZeroTxInvariantViolated
                    Completed = [bool]$ioctlRawResult.Completed
                    OuterRequestCompleted = [bool]$ocRep.OuterRequestCompleted
                    OuterDeadlineReached = [bool]$ioctlRawResult.OuterDeadlineReached
                    CancelIoExAttempted = [bool]$ocRep.OuterCancelAttempted
                    CancelIoExSucceeded = [bool]$ocRep.OuterCancelCallSucceeded
                    OuterCancelCompleted = [bool]$ocRep.OuterCancelCompleted
                    IdentityReverifyFailed = ((Test-HasProp $ioctlRawResult 'IdentityReverifyFailed') -and [bool]$ioctlRawResult.IdentityReverifyFailed)
                    IdentityQueryUnknownInFlight = ((Test-HasProp $ioctlRawResult 'IdentityQueryUnknownInFlight') -and [bool]$ioctlRawResult.IdentityQueryUnknownInFlight)
                    TargetEpochConflict = ((Test-HasProp $ioctlRawResult 'TargetEpochConflict') -and [bool]$ioctlRawResult.TargetEpochConflict)
                    ConflictReason = if (Test-HasProp $ioctlRawResult 'ConflictReason') { [string]$ioctlRawResult.ConflictReason } else { $null }
                    Win32Error = [int]$ioctlRawResult.Win32Error
                    BytesReturned = [uint32]$ioctlRawResult.BytesReturned
                    HostSendStartUtc100ns = [int64]$ioctlRawResult.HostSendStartUtc100ns
                    HostCancelObservedUtc100ns = [int64]$ioctlRawResult.HostCancelObservedUtc100ns
                    HostReturnUtc100ns = [int64]$ioctlRawResult.HostReturnUtc100ns
                }
            } else { $null }
            ProbeRecord = $parsedSummary
            RawEvidenceFile = $rawEvidenceFile
            Decision = $decision
            ActionCounts = [ordered]@{
                InterfaceWaitAttempts = $interfaceWaitCallsCount
                BoundHandlesOpened = [int]$idq.HandlesOpened
                IdentityQueryCalls = [int]$idq.Attempts
                IdentityQueryCompleted = [int]$idq.CompletedCount
                IdentityQueryCancelAttempts = [int]$idq.CancelAttempts
                IdentityQueryCancelConfirmed = [int]$idq.CancelConfirmed
                IdentityQueryUnknownInFlight = if ($idq.UnknownInFlight) { 1 } else { 0 }
                InterfaceReEnumerationsAfterReady = $interfaceReEnumerationsAfterReady
                HostPreSubmitIntents = $hostPreSubmitIntentsCount
                WrddTransportMethodEntered = if ([bool]$a1RunBox.WrddTransportMethodEntered) { 1 } else { 0 }
                WrddUpperIoctlSent = $wrddUpperIoctlSentCount
                WrddUpperDispatchState = $a1RunBox.WrddUpperDispatchState
                WrddUpperTransportEntryObserved = [bool]$a1RunBox.WrddUpperTransportEntryObserved
                IoctlSubmits = $ioctlSubmitsCount
                LowerWrddDispatches = if ($null -ne $parsedRecord -and $targetPdoVerified -and [bool]$a1RunBox.WrddReplyOperationMatched -and [bool]$a1RunBox.WrddReplyFlagsConsistent -and [bool]$parsedRecord.RequestSubmitted) { 1 } else { 0 }
                UnattributedReplyObserved = if ($null -ne $parsedRecord -and (-not [bool]$a1RunBox.WrddReplyOperationMatched)) { 1 } else { 0 }
                ContradictoryReplyFlagsObserved = if ($null -ne $parsedRecord -and (-not [bool]$a1RunBox.WrddReplyFlagsConsistent)) { 1 } else { 0 }
                PayloadLengthMismatchObserved = if ($null -ne $parsedRecord -and (-not [bool]$a1RunBox.WrddPayloadLengthConsistent)) { 1 } else { 0 }
                WrddLowerDispatchState = $a1RunBox.WrddLowerDispatchState
                HandbackInstalls = $handbackInstallsCount
                LocalSetupFailed = if ($localSetupFailedFlag) { 1 } else { 0 }
                FrameworkRejected = if ($null -ne $parsedRecord -and $targetPdoVerified -and [bool]$a1RunBox.WrddReplyOperationMatched -and [bool]$a1RunBox.WrddReplyFlagsConsistent -and [bool]$parsedRecord.FrameworkRejectedBeforeForward) { 1 } else { 0 }
                LowerCompletionObserved = if ($null -ne $parsedRecord -and $targetPdoVerified -and [bool]$a1RunBox.WrddReplyOperationMatched -and [bool]$a1RunBox.WrddReplyFlagsConsistent -and [bool]$parsedRecord.ActualCompletionObserved) { 1 } else { 0 }
                PackagesRemoved = if ($removedDriverStorePackage) { 1 } else { 0 }
                CertificatesRemoved = @($removedCertificates).Count
                WatchdogRevoked = if ($watchdogRevoked) { 1 } else { 0 }
                ProductionStopRadioCalls = 0
                DiskPendingRetained = if ($cleanupState -ceq 'CleanedAndCompleted') { 0 } else { 1 }
            }
            HandbackOwnershipVerification = $handbackAuth
            WlanRecovery = [ordered]@{
                Succeeded = ($recoveryErrors.Count -eq 0 -and $null -eq $postHandbackError -and $intelRestored -and $preCleanupIntelConfirmed -and $preCleanupWlanResponding)
                IntelBindingRestored = $intelRestored
                NativeHandbackOutcome = $handbackNativeResult
                HandbackInstallApplied = [bool]$handbackInstallApplied
                PostHandbackError = $postHandbackError
                HandbackAuthorizationTrace = $handbackAuthorizationLog.ToArray()
                WlanDriverResponding = $preCleanupWlanResponding
                WlanResponseTimedOut = $wlanTimedOut
                IntelAfter = $intelAfter
                WirelessAfter = $wirelessAfter
                Errors = $recoveryErrors.ToArray()
            }
            CleanupResult = [ordered]@{
                Succeeded = ($cleanupErrors.Count -eq 0 -and $canRevokeWatchdog)
                CleanupState = $cleanupState
                WatchdogRevoked = $watchdogRevoked
                PreCleanupIntelHealthConfirmed = $preCleanupIntelConfirmed
                PreCleanupHealthReason = $preCleanupHealthReason
                AddedDriverStoreRemoved = if ($addedPackage) { $removedDriverStorePackage } else { $null }
                RemovedAddedCertificates = $removedCertificates
                Errors = $cleanupErrors.ToArray()
            }
            DiagnosticAudit = $diagAudit
            SessionErrors = $sessionErrors.ToArray()
            Errors = @($sessionErrors) + @($recoveryErrors) + @($cleanupErrors)
        }

        $reportPath = Join-Path $runDirFull "a1-wrdd-probe-report-$sessionId.json"
        $rFs = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        try {
            $rBytes = [Text.Encoding]::UTF8.GetBytes(($report | ConvertTo-Json -Depth 9))
            $rFs.Write($rBytes, 0, $rBytes.Length)
            $rFs.Flush($true)
        } finally { $rFs.Dispose() }

        return [pscustomobject]@{
            Mode = 'HardwareProbe'
            ReportPath = $reportPath
            Report = $report
            WatchdogHandle = $watchdogHandle
        }
    } finally {
        if ($null -ne $trialCert) { $trialCert.Dispose() }
        $script:HermeticTestBackendActive = $prevHermetic
        $script:HermeticSandboxStateDirectory = $prevSandboxDir
    }
}

function Invoke-AcpiA1WrddProbeMain {
    $p = $script:A1CliParams
    foreach ($reqName in @('PackageDirectory', 'CertificateFile', 'ExpectedCertificateSha256', 'ExpectedCatalogSha256', 'IntelBaseline', 'RunDirectory')) {
        if ([string]::IsNullOrWhiteSpace([string]$p[$reqName])) {
            throw "Mandatory parameter -$reqName is required."
        }
    }
    $res = Invoke-AcpiA1WrddProbeSession `
        -PackageDirectory ([string]$p.PackageDirectory) `
        -CertificateFile ([string]$p.CertificateFile) `
        -ExpectedCertificateSha256 ([string]$p.ExpectedCertificateSha256) `
        -ExpectedCatalogSha256 ([string]$p.ExpectedCatalogSha256) `
        -IntelBaseline ([string]$p.IntelBaseline) `
        -RunDirectory ([string]$p.RunDirectory) `
        -ExpectedPolicyMode ([string]$p.ExpectedPolicyMode) `
        -OuterSessionDeadlineSeconds ([int]$p.OuterSessionDeadlineSeconds) `
        -RunHardwareTest:([bool]$p.RunHardwareTest) `
        -ConfirmLegacyDeviceOwnership:([bool]$p.ConfirmLegacyDeviceOwnership)
    Write-Output "Report saved: $($res.ReportPath)"
    if ($res.Mode -eq 'HardwareProbe' -and @($res.Report.Errors).Count -gt 0) {
        throw ("Candidate A-1 WRDD probe completed with errors (report saved to $($res.ReportPath)): " + ($res.Report.Errors -join ' | '))
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-AcpiA1WrddProbeMain
}
