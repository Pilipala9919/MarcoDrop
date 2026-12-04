// SPDX-License-Identifier: GPL-3.0-only
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace MarcoDrop {
    public enum HandbackAuthorizationKind {
        Deny = 0,
        ReadOnlyAlreadyIntel = 1,
        AuthorizeInstall = 2
    }

    public sealed class HandbackDecision {
        public HandbackAuthorizationKind Kind { get; private set; }
        public long AuthorizedArrivalFileTimeUtc { get; private set; }
        public string Reason { get; private set; }
        private HandbackDecision(HandbackAuthorizationKind kind, long arrivalFt, string reason) {
            Kind = kind;
            AuthorizedArrivalFileTimeUtc = arrivalFt;
            Reason = reason ?? "";
        }
        public static HandbackDecision Deny(string reason = "Denied") {
            return new HandbackDecision(HandbackAuthorizationKind.Deny, 0L, reason);
        }
        public static HandbackDecision ReadOnlyAlreadyIntel(string reason = "HealthyExactIntelReadOnly") {
            return new HandbackDecision(HandbackAuthorizationKind.ReadOnlyAlreadyIntel, 0L, reason);
        }
        public static HandbackDecision AuthorizeInstall(long authorizedArrivalFileTimeUtc = 0L, string reason = "VerifiedWriteOwnership") {
            if (authorizedArrivalFileTimeUtc < 0L) throw new ArgumentOutOfRangeException("authorizedArrivalFileTimeUtc");
            return new HandbackDecision(HandbackAuthorizationKind.AuthorizeInstall, authorizedArrivalFileTimeUtc, reason);
        }
    }

    public sealed class PostTrialBindingSnapshot {
        public string Service, Inf, Provider, Version, Section, Model;
        public bool Healthy;
        public uint DevInst;
        public long? LastArrivalFileTimeUtc;
    }

    public static class IntelHandback {
        private const string Hardware = @"PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11";
        private const uint CompatibleDrivers = 2;
        private const string Setup = "setupapi.dll";
        private const string IdentityProvider = "MarcoDrop UMDF contributors";
        private const string IdentityVersion = "0.1.0.1";
        private const string DiagnosticIdentityVersion = "0.1.0.2";
        private const string OptionalPropertyFixVersion = "0.1.0.3";
        private const string PassiveReadinessVersion = "0.1.0.4";
        private const string ColdClockVersion = "0.1.0.5";
        private const string ResetEvidenceVersion = "0.1.0.6";
        private const string BufferCapabilityVersion = "0.1.0.7";
        private const string GeBufferCapabilityVersion = "0.1.0.8";
        private const string FirmwareStagingVersion = "0.1.0.9";
        private const string UmdfAliveBootVersion = "0.1.0.10";
        private const string UmdfAliveBootFixedVersion = "0.1.0.11";
        private const string UmdfAliveBootAweFixedVersion = "0.1.0.12";
        private const string UmdfAliveBootBitmapVersion = "0.1.0.13";
        private const string UmdfAwdlRadioVersion = "0.1.0.14";
        private const string UmdfAwdlRadioMdu9Version = "0.1.0.15";
        private const string UmdfAwdlRadioNextVersion = "0.1.0.16";
        private const string UmdfAwdlRadioMduaUnifiedVersion = "0.1.0.17";
        private const string UmdfAwdlRadioRecoveryVersion = "0.1.0.18";
        private const string UmdfAwdlRadioOwnershipVersion = "0.1.0.19";
        private const string UmdfAwdlRadioExclusiveLeaseVersion = "0.1.0.20";
        private const string UmdfAwdlRadioUnifiedGateVersion = "0.1.0.21";
        private const string UmdfAwdlRadioPreCommitGateVersion = "0.1.0.22";
        private const string UmdfAwdlRadioSmokeGateVersion = "0.1.0.23";
        private const string UmdfAwdlRadioArrivalConsistencyVersion = "0.1.0.24";
        private const string UmdfAwdlRadioSelfHandbackVersion = "0.1.0.25";
        private const string UmdfAwdlRadioFaultNodeGateVersion = "0.1.0.26";
        private const string UmdfAwdlRadioTypedHandbackAuthVersion = "0.1.0.27";
        private const string UmdfAwdlRadioCanonicalArrivalPinVersion = "0.1.0.28";
        private const string UmdfAwdlRadioRegulatoryHardeningVersion = "0.1.0.29";
        private const string UmdfAwdlRadioWdkAbiHardeningVersion = "0.1.0.30";
        private const string UmdfAwdlRadioV1IntDsmTypeVersion = "0.1.0.31";
        private const string UmdfAwdlRadioA1PrototypeVersion = "0.1.0.32";
        private const string UmdfAwdlRadioA1HostReadyVersion = "0.1.0.33";
        private const string UmdfAwdlRadioA1VerifiedVersion = "0.1.0.34";
        private const string UmdfAwdlRadioA1ParentChainHardenedVersion = "0.1.0.35";
        private const string UmdfAwdlRadioCrossProcessRecoveryVersion = "0.1.0.36";
        private const string UmdfAwdlRadioPreInterfaceRollbackVersion = "0.1.0.37";
        private const string UmdfAwdlRadioPinnedBindStrictInfVersion = "0.1.0.38";
        private const string UmdfAwdlRadioHandleEpochBindingVersion = "0.1.0.39";
        private const string UmdfAwdlRadioConflictQueryGuardVersion = "0.1.0.40";
        private const string UmdfAwdlRadioPerQueryArchiveOrderVersion = "0.1.0.41";
        private const string UmdfAwdlRadioAtomicConflictTombstoneVersion = "0.1.0.42";
        private const string UmdfAwdlRadioTargetVerdictVersionGateVersion = "0.1.0.43";
        private const string UmdfAwdlRadioPnpPendingPolicyWindowVersion = "0.1.0.44";
        private const string UmdfAwdlRadioBudgetSeqContractGuardVersion = "0.1.0.45";
        private const string UmdfAwdlRadioWin32DeadlineFlagGuardVersion = "0.1.0.46";
        private const string UmdfAwdlRadioSubmitMonitorAbortGuardVersion = "0.1.0.47";
        private const string UmdfAwdlRadioDispatchPermitGateVersion = "0.1.0.48";
        private const string UmdfAwdlRadioLease996RetainGateVersion = "0.1.0.49";
        private const string UmdfAwdlRadioForeground996LeaseHandoffVersion = "0.1.0.50";
        private const string UmdfAwdlRadioFirmwareLarCh6Version = "0.1.0.51";
        private const string UmdfAwdlRadioScdQueueEnableFlagVersion = "0.1.0.52";
        private const string UmdfAwdlRadioPeerRotationMdnsVersion = "0.1.0.53";
        private const string UmdfAwdlRadioMultiHopAmsduWarmSessionVersion = "0.1.0.54";
        private const string UmdfAwdlRadioDataPathDirect8770Version = "0.1.0.55";
        private const string UmdfAwdlRadioSlot8MdnsCleanQueueVersion = "0.1.0.56";
        private const string UmdfAwdlRadioSlot8UnicastMdnsVersion = "0.1.0.57";
        private const string UmdfAwdlRadioPostBindNdAndShareSheetRotationVersion = "0.1.0.58";
        private const string UmdfAwdlRadioFixedCh6MulticastSweepVersion = "0.1.0.59";
        private const string UmdfAwdlRadioMultiPeer5GHzVersion = "0.1.0.60";
        private const string UmdfAwdlRadioSameBandMld5GHzVersion = "0.1.0.61";
        private const string UmdfAwdlRadioDualBandPeerSyncUnicastMdnsVersion = "0.1.0.62";
        private const string UmdfAwdlRadioOwlyNeighborEchoAndNsecVersion = "0.1.0.63";
        private const string UmdfAwdlRadioPost3WhsTxAndTlsVersion = "0.1.0.64";
        private const string UmdfAwdlRadioSecondConnNdAndAskVersion = "0.1.0.65";
        private const string UmdfAwdlRadioClockGridAndL2DedupVersion = "0.1.0.66";
        private const string UmdfAwdlRadioVideoThroughputAndAckCoalesceVersion = "0.1.0.67";
        private const string AcpiA1ProbeVersion = "0.2.0.1";
        private const string AcpiA1ProbeAsyncVersion = "0.2.0.2";
        private const string AcpiA1ProbeParentChainVersion = "0.2.0.3";
        private const string AcpiA1ProbeCrossProcessRecoveryVersion = "0.2.0.4";
        private const string AcpiA1ProbePreInterfaceRollbackVersion = "0.2.0.5";
        private const string AcpiA1ProbePinnedBindStrictInfVersion = "0.2.0.6";
        private const string AcpiA1ProbeHandleEpochBindingVersion = "0.2.0.7";
        private const string AcpiA1ProbeConflictQueryGuardVersion = "0.2.0.8";
        private const string AcpiA1ProbePerQueryArchiveOrderVersion = "0.2.0.9";
        private const string AcpiA1ProbeAtomicConflictTombstoneVersion = "0.2.0.10";
        private const string AcpiA1ProbeTargetVerdictVersionGateVersion = "0.2.0.11";
        private const string AcpiA1ProbePnpPendingPolicyWindowVersion = "0.2.0.12";
        private const string AcpiA1ProbeBudgetSeqContractGuardVersion = "0.2.0.13";
        private const string AcpiA1ProbeWin32DeadlineFlagGuardVersion = "0.2.0.14";
        private const string AcpiA1ProbeSubmitMonitorAbortGuardVersion = "0.2.0.15";
        private const string AcpiA1ProbeDispatchPermitGateVersion = "0.2.0.16";
        private const string AcpiA1ProbeLease996RetainGateVersion = "0.2.0.17";
        private const string AcpiA1ProbeForeground996LeaseHandoffVersion = "0.2.0.18";
        private static readonly Guid DriverProperties = new Guid("a8b865dd-2e3d-4094-ad97-e593a70c75d6");
        private static readonly Guid DeviceInstanceProperties = new Guid("83da6326-97a6-4088-9453-a1923f573b29");
        private static readonly Guid NetworkClass = new Guid("4d36e972-e325-11ce-bfc1-08002be10318");
        private const long ArrivalToleranceTicks = 10000L; // 1 ms, matching PowerShell ownership gate
        private static readonly object TrialLock = new object();
        private static Trial activeTrial;

        // Armed just before a cross-class forward install and kept in its process.
        private sealed class Trial {
            public string Instance, ProbeInf, ProbeVersion;
            public uint DevInst;
            public PostTrialBindingSnapshot Intel;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct PropertyKey { public Guid Format; public uint Id; }
        private delegate string CheckBeforeInstall(IntPtr list, ref Device device, out long? nativeArrivalFileTimeUtc);

        [StructLayout(LayoutKind.Sequential)]
        private struct Device { public uint Size; public Guid Class; public uint DevInst; public UIntPtr Reserved; }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        private struct Parameters {
            public uint Size, Flags, FlagsEx;
            public IntPtr Parent, Callback, Context, Queue;
            public UIntPtr ClassReserved;
            public uint Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)] public string DriverPath;
        }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        private struct Driver {
            public uint Size, Type;
            public UIntPtr Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=256)] public string Description, Manufacturer, Provider;
            public uint DateLow, DateHigh;
            public ulong Version;
        }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        private struct Detail {
            public uint Size, DateLow, DateHigh, CompatOffset, CompatLength;
            public UIntPtr Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=256)] public string Section;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)] public string Inf;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=256)] public string Description;
            public ushort FirstId;
        }

        [DllImport(Setup, SetLastError=true)] private static extern IntPtr SetupDiCreateDeviceInfoList(IntPtr deviceClass, IntPtr parent);
        [DllImport(Setup, CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] private static extern bool SetupDiOpenDeviceInfoW(IntPtr list, string id, IntPtr parent, uint flags, ref Device device);
        [DllImport(Setup, CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] private static extern bool SetupDiGetDeviceInstallParamsW(IntPtr list, IntPtr device, ref Parameters parameters);
        [DllImport(Setup, CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] private static extern bool SetupDiSetDeviceInstallParamsW(IntPtr list, IntPtr device, ref Parameters parameters);
        [DllImport(Setup, SetLastError=true)] private static extern bool SetupDiBuildDriverInfoList(IntPtr list, IntPtr device, uint type);
        [DllImport(Setup, CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] private static extern bool SetupDiEnumDriverInfoW(IntPtr list, IntPtr device, uint type, uint index, ref Driver driver);
        [DllImport(Setup, CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] private static extern bool SetupDiGetDriverInfoDetailW(IntPtr list, IntPtr device, ref Driver driver, IntPtr detail, uint size, out uint required);
        [DllImport(Setup, CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] private static extern bool SetupGetInfPublishedNameW(string inf, StringBuilder path, int size, out uint required);
        [DllImport(Setup, CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] private static extern bool SetupDiGetDeviceRegistryPropertyW(IntPtr list, ref Device device, uint property, out uint type, byte[] buffer, uint size, out uint used);
        [DllImport(Setup, CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] private static extern bool SetupDiGetDevicePropertyW(IntPtr list, ref Device device, ref PropertyKey key, out uint type, byte[] buffer, uint size, out uint used, uint flags);
        [DllImport("cfgmgr32.dll", ExactSpelling=true)] private static extern uint CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, uint flags);
        [DllImport(Setup)] private static extern bool SetupDiDestroyDeviceInfoList(IntPtr list);
        [DllImport("newdev.dll", SetLastError=true)] private static extern bool DiInstallDevice(IntPtr parent, IntPtr list, ref Device device, ref Driver selected, uint flags, out bool reboot);

        private static void Check(bool ok, string api) {
            if (!ok) {
                int code = Marshal.GetLastWin32Error();
                throw new Win32Exception(code, api + ": " + new Win32Exception(code).Message);
            }
        }
        private static bool Equal(string a, string b) { return String.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
        private static string ReadString(byte[] bytes, uint used, uint type, uint expectedType) {
            if (type != expectedType || used < 2 || used > bytes.Length || used % 2 != 0) throw new InvalidDataException("Invalid device property.");
            var value = Encoding.Unicode.GetString(bytes, 0, (int)used);
            int end = value.IndexOf('\0');
            if (end < 0 || (expectedType != 7 && end != value.Length - 1)) throw new InvalidDataException("Invalid device string.");
            return value.Substring(0, end);
        }
        private static string FirstProperty(IntPtr list, ref Device device, uint property, uint expectedType, bool allowAbsent = false) {
            var bytes = new byte[4096]; uint type, used;
            bool ok = SetupDiGetDeviceRegistryPropertyW(list, ref device, property, out type, bytes, (uint)bytes.Length, out used);
            if (!ok && allowAbsent && Marshal.GetLastWin32Error() == 13) return null; // ERROR_INVALID_DATA for an unset SPDRP
            Check(ok, "device registry property");
            return ReadString(bytes, used, type, expectedType);
        }
        private static string DriverProperty(IntPtr list, ref Device device, uint id) {
            var key = new PropertyKey { Format = DriverProperties, Id = id };
            var bytes = new byte[4096]; uint type, used;
            bool ok = SetupDiGetDevicePropertyW(list, ref device, ref key, out type, bytes, (uint)bytes.Length, out used, 0);
            if (!ok && Marshal.GetLastWin32Error() == 1168) return null; // ERROR_NOT_FOUND
            Check(ok, "bound driver property " + id);
            if (type == 0 && used == 0) return null;
            return ReadString(bytes, used, type, 0x12); // DEVPROP_TYPE_STRING
        }
        private static long? ArrivalFileTimeUtc(IntPtr list, ref Device device) {
            var key = new PropertyKey { Format = DeviceInstanceProperties, Id = 102 }; // DEVPKEY_Device_LastArrivalDate
            var bytes = new byte[16]; uint type, used;
            bool ok = SetupDiGetDevicePropertyW(list, ref device, ref key, out type, bytes, (uint)bytes.Length, out used, 0);
            if (!ok && Marshal.GetLastWin32Error() == 1168) return null; // ERROR_NOT_FOUND
            Check(ok, "device arrival timestamp");
            if (type == 0 && used == 0) return null;
            if (type != 0x10 || used != 8) throw new InvalidDataException("Invalid device arrival timestamp.");
            long ft = BitConverter.ToInt64(bytes, 0);
            return ft > 0L ? (long?)ft : null;
        }
        private static PostTrialBindingSnapshot CurrentBinding(IntPtr list, ref Device device) {
            uint status, problem;
            if (CM_Get_DevNode_Status(out status, out problem, device.DevInst, 0) != 0) throw new InvalidOperationException("Cannot determine device status.");
            return new PostTrialBindingSnapshot { Service = FirstProperty(list, ref device, 4, 1, true), Inf = DriverProperty(list, ref device, 5),
                Provider = DriverProperty(list, ref device, 9), Version = DriverProperty(list, ref device, 3),
                Section = DriverProperty(list, ref device, 6), Model = DriverProperty(list, ref device, 8),
                Healthy = (status & 8) != 0 && (status & 0x400) == 0 && problem == 0,
                DevInst = device.DevInst, LastArrivalFileTimeUtc = ArrivalFileTimeUtc(list, ref device) };
        }
        private static bool SectionMatchesFamily(string value, string expectedBase) {
            if (String.IsNullOrEmpty(value) || String.IsNullOrEmpty(expectedBase)) return false;
            return Regex.IsMatch(value,
                @"\A" + Regex.Escape(expectedBase) + @"(?:\.NT(?:amd64(?:\.[0-9]+(?:\.[0-9]+)*)?)?)?\z",
                RegexOptions.IgnoreCase);
        }
        private static bool ProbeSectionForVersion(string value, string probeVersion) {
            if (String.IsNullOrEmpty(value) || String.IsNullOrEmpty(probeVersion)) return false;
            string expected;
            try { expected = ResolveIdentitySection(probeVersion); }
            catch { return false; }
            return SectionMatchesFamily(value, expected);
        }
        private static bool Matches(IntPtr list, IntPtr device, ref Driver driver, string published, string section, string model, bool probe, out string mismatch) {
            mismatch = "";
            uint required;
            bool sized = SetupDiGetDriverInfoDetailW(list, device, ref driver, IntPtr.Zero, 0, out required);
            if (!sized && Marshal.GetLastWin32Error() != 122) Check(false, "driver detail size");
            int header = Marshal.SizeOf(typeof(Detail));
            if (required < header || required > 65536) throw new InvalidDataException("Invalid driver detail size.");
            IntPtr buffer = Marshal.AllocHGlobal((int)required);
            try {
                Marshal.WriteInt32(buffer, header);
                Check(SetupDiGetDriverInfoDetailW(list, device, ref driver, buffer, required, out required), "driver detail");
                Detail data = (Detail)Marshal.PtrToStructure(buffer, typeof(Detail));
                if (!(probe ? SectionMatchesFamily(data.Section, section) : Equal(data.Section, section))) { mismatch = "Section: " + data.Section; return false; }
                var file = new StringBuilder(260); uint chars;
                Check(SetupGetInfPublishedNameW(data.Inf, file, file.Capacity, out chars), "published INF");
                // Windows 11 can return a bare published OEM name for an
                // already-published input. Relative paths with directories
                // are never accepted as a system INF.
                string name = file.ToString();
                if (!Equal(name, published) && !Equal(name, Path.GetFileName(published))) {
                    mismatch = "INF: " + name; return false;
                }
                int offset = Marshal.OffsetOf(typeof(Detail), "FirstId").ToInt32();
                if (offset + 2 * (model.Length + 1) > required) { mismatch = "Model data too short"; return false; }
                string first = Marshal.PtrToStringUni(IntPtr.Add(buffer, offset), model.Length + 1);
                if (!Equal(first, model + "\0")) { mismatch = "Model: " + first.TrimEnd('\0'); return false; }
                if (data.CompatOffset != model.Length + 1 && (data.CompatOffset != 0 || data.CompatLength != 0)) {
                    mismatch = "Conflicting model and compatible IDs"; return false;
                }
                return true;
            } finally { Marshal.FreeHGlobal(buffer); }
        }

        private static bool Published(string inf) { return inf != null && Regex.IsMatch(inf, @"\Aoem[0-9]+\.inf\z", RegexOptions.IgnoreCase); }
        private static bool IntelProvider(string value) { return Equal(value, "Intel") || Equal(value, "Intel Corporation"); }
        private static bool IntelModel(string value) { return Equal(value, Hardware) || Equal(value, Hardware.Substring(0, Hardware.LastIndexOf('&'))); }

        private static Func<HandbackDecision> WrapLegacyBooleanCheck(Func<bool> recheckOwner) {
            if (recheckOwner == null) return null;
            return delegate() {
                return recheckOwner()
                    ? HandbackDecision.AuthorizeInstall(0L, "LegacyBooleanCheck")
                    : HandbackDecision.Deny("LegacyBooleanCheckDenied");
            };
        }

        public static string EvaluatePostTrialBinding(PostTrialBindingSnapshot now, PostTrialBindingSnapshot intel,
            string probeInf, string probeVersion, uint trialDevInst) {
            if (now == null || intel == null) throw new InvalidOperationException("Unverified post-trial driver binding.");
            bool isIntel = Equal(now.Service, intel.Service) && Equal(now.Inf, intel.Inf) && Equal(now.Provider, intel.Provider) &&
                Equal(now.Version, intel.Version) && Equal(now.Section, intel.Section) && Equal(now.Model, intel.Model);
            if (isIntel && now.Healthy) return "AlreadyIntel";
            bool isProbe = Equal(now.Service, "WUDFRd") && Equal(now.Inf, probeInf) && Equal(now.Provider, IdentityProvider) &&
                Equal(now.Version, probeVersion) && ProbeSectionForVersion(now.Section, probeVersion) && Equal(now.Model, Hardware);
            if (isIntel || isProbe) return null;
            // A failed PnP installation can leave fields unset on the same
            // faulted devnode, but every present field must belong consistently
            // to EITHER the saved Intel binding OR the active probe binding —
            // NEVER a contradictory hybrid (e.g., A-1 INF/version + Intel section,
            // or A-1 INF/version + wrong probe section family).
            if (now.Healthy || now.DevInst != trialDevInst)
                throw new InvalidOperationException("Unverified post-trial driver binding.");
            bool matchesPartialIntel =
                (String.IsNullOrEmpty(now.Service) || Equal(now.Service, intel.Service)) &&
                (String.IsNullOrEmpty(now.Inf) || Equal(now.Inf, intel.Inf)) &&
                (String.IsNullOrEmpty(now.Provider) || Equal(now.Provider, intel.Provider)) &&
                (String.IsNullOrEmpty(now.Version) || Equal(now.Version, intel.Version)) &&
                (String.IsNullOrEmpty(now.Section) || Equal(now.Section, intel.Section)) &&
                (String.IsNullOrEmpty(now.Model) || Equal(now.Model, intel.Model));
            bool matchesPartialProbe =
                (String.IsNullOrEmpty(now.Service) || Equal(now.Service, "WUDFRd")) &&
                (String.IsNullOrEmpty(now.Inf) || Equal(now.Inf, probeInf)) &&
                (String.IsNullOrEmpty(now.Provider) || Equal(now.Provider, IdentityProvider)) &&
                (String.IsNullOrEmpty(now.Version) || Equal(now.Version, probeVersion)) &&
                (String.IsNullOrEmpty(now.Section) || ProbeSectionForVersion(now.Section, probeVersion)) &&
                (String.IsNullOrEmpty(now.Model) || Equal(now.Model, Hardware));
            if (!matchesPartialIntel && !matchesPartialProbe)
                throw new InvalidOperationException("Unverified post-trial driver binding.");
            return null;
        }

        public static string EvaluateHandbackAuthorizationCommit(HandbackDecision decision, string completedState,
            long? nativeArrivalFileTimeUtc, string phase) {
            bool isInitial = Equal(phase, "Initial");
            if (decision == null ||
                (decision.Kind != HandbackAuthorizationKind.ReadOnlyAlreadyIntel &&
                 decision.Kind != HandbackAuthorizationKind.AuthorizeInstall)) {
                throw new InvalidOperationException(isInitial
                    ? "Initial ownership check failed."
                    : "Device ownership or driver package changed.");
            }
            if (!String.IsNullOrEmpty(completedState)) return completedState;
            if (decision.Kind != HandbackAuthorizationKind.AuthorizeInstall) {
                throw new InvalidOperationException(phase + " authorization only permitted read-only AlreadyIntel confirmation (" +
                    decision.Reason + "); refusing driver installation.");
            }
            if (decision.AuthorizedArrivalFileTimeUtc > 0L) {
                if (!nativeArrivalFileTimeUtc.HasValue || nativeArrivalFileTimeUtc.Value <= 0L) {
                    throw new InvalidOperationException(phase + " native commit check could not read device arrival timestamp after write authorization.");
                }
                if (Math.Abs(nativeArrivalFileTimeUtc.Value - decision.AuthorizedArrivalFileTimeUtc) > ArrivalToleranceTicks) {
                    throw new InvalidOperationException(phase + " native commit check detected device re-arrival after write authorization.");
                }
            }
            return null;
        }

        // Keep the driver node and the exact device in the same SetupAPI set
        // from selection through the final ownership check and DiInstallDevice.
        private static string Select(string instance, string inf, string provider, string version,
            string section, string model, bool probe, bool apply, Func<HandbackDecision> authorizeOwner, CheckBeforeInstall beforeInstall) {
            if (!Environment.Is64BitProcess || instance == null || !instance.StartsWith(Hardware + @"\", StringComparison.OrdinalIgnoreCase) ||
                instance.Length <= Hardware.Length + 1 || !Published(inf) ||
                (!probe && (!IntelProvider(provider) || !IntelModel(model)))) throw new ArgumentException("Unexpected target or driver description.");
            string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", inf);
            IntPtr list = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
            if (list == new IntPtr(-1)) Check(false, "create device list");
            IntPtr node = IntPtr.Zero;
            try {
                var device = new Device { Size = (uint)Marshal.SizeOf(typeof(Device)) };
                Check(SetupDiOpenDeviceInfoW(list, instance, IntPtr.Zero, 0, ref device), "open exact device");
                if (!Equal(FirstProperty(list, ref device, 1, 7), Hardware)) throw new InvalidOperationException("Hardware changed.");
                // A device-specific compatible list can update its setup class.
                // Cross-class preflight uses the classless set's global list. For apply,
                // verify ownership and arm rollback before building the list.
                uint listType = 1; // SPDIT_CLASSDRIVER
                if (apply) {
                    HandbackDecision initialDecision = authorizeOwner != null ? authorizeOwner() : HandbackDecision.Deny("MissingAuthorizationCallback");
                    if (initialDecision == null ||
                        (initialDecision.Kind != HandbackAuthorizationKind.ReadOnlyAlreadyIntel &&
                         initialDecision.Kind != HandbackAuthorizationKind.AuthorizeInstall)) {
                        throw new InvalidOperationException("Initial ownership check failed.");
                    }
                    long? initialNativeArrival;
                    string completed = beforeInstall(list, ref device, out initialNativeArrival);
                    string initialOutcome = EvaluateHandbackAuthorizationCommit(initialDecision, completed, initialNativeArrival, "Initial");
                    if (!String.IsNullOrEmpty(initialOutcome)) return initialOutcome;
                }
                // Intel INFs can have several OS-specific model sections. Always
                // evaluate the target OS decorations against this device node.
                if (apply || !probe) {
                    node = Marshal.AllocHGlobal((int)device.Size);
                    Marshal.StructureToPtr(device, node, false);
                    listType = CompatibleDrivers;
                }
                var p = new Parameters { Size = (uint)Marshal.SizeOf(typeof(Parameters)) };
                Check(SetupDiGetDeviceInstallParamsW(list, node, ref p), "get installation parameters");
                p.Flags |= 0x10000; // DI_ENUMSINGLEINF
                p.FlagsEx |= 0x800; // DI_FLAGSEX_ALLOWEXCLUDEDDRVS; still constrained to the exact published INF
                p.DriverPath = path;
                Check(SetupDiSetDeviceInstallParamsW(list, node, ref p), "limit to one installed INF");
                Check(SetupDiBuildDriverInfoList(list, node, listType), "enumerate candidate drivers");
                int matches = 0; Driver selected = new Driver(); string mismatch = "no matching provider/version";
                for (uint i = 0; ; i++) {
                    var d = new Driver { Size = (uint)Marshal.SizeOf(typeof(Driver)) };
                    if (!SetupDiEnumDriverInfoW(list, node, listType, i, ref d)) {
                        if (Marshal.GetLastWin32Error() == 259) break;
                        Check(false, "enumerate driver");
                    }
                    var v = new Version((int)(d.Version >> 48), (int)((d.Version >> 32) & 65535),
                                        (int)((d.Version >> 16) & 65535), (int)(d.Version & 65535));
                    if (Equal(d.Provider, provider) && v.ToString() == version &&
                        Matches(list, node, ref d, path, section, model, probe, out mismatch)) { selected = d; matches++; }
                }
                if (matches != 1) throw new InvalidOperationException("Found " + matches + " exact driver candidate(s), expected one. " + mismatch);
                if (!apply) return "CandidateVerified";
                device = (Device)Marshal.PtrToStructure(node, typeof(Device));
                HandbackDecision finalDecision = authorizeOwner != null ? authorizeOwner() : HandbackDecision.Deny("MissingAuthorizationCallback");
                if (finalDecision == null ||
                    (finalDecision.Kind != HandbackAuthorizationKind.ReadOnlyAlreadyIntel &&
                     finalDecision.Kind != HandbackAuthorizationKind.AuthorizeInstall)) {
                    throw new InvalidOperationException("Device ownership or driver package changed.");
                }
                if (!Equal(FirstProperty(list, ref device, 1, 7), Hardware)) throw new InvalidOperationException("Physical device changed.");
                long? finalNativeArrival;
                string finalState = beforeInstall(list, ref device, out finalNativeArrival);
                string finalOutcome = EvaluateHandbackAuthorizationCommit(finalDecision, finalState, finalNativeArrival, "Final");
                if (!String.IsNullOrEmpty(finalOutcome)) return finalOutcome;
                bool reboot;
                Check(DiInstallDevice(IntPtr.Zero, list, ref device, ref selected, 0, out reboot), "install selected driver node");
                return reboot ? "RebootRequired" : "InstalledPendingVerification";
            } finally {
                if (node != IntPtr.Zero) Marshal.FreeHGlobal(node);
                SetupDiDestroyDeviceInfoList(list);
            }
        }
        public static string SelectIntelAuthorized(string instance, string inf, string provider, string version,
            string section, string model, bool apply, Func<HandbackDecision> authorizeOwner) {
            return Select(instance, inf, provider, version, section, model, false, apply, authorizeOwner,
                delegate(IntPtr list, ref Device device, out long? nativeArrival) {
                    nativeArrival = ArrivalFileTimeUtc(list, ref device);
                    string service = FirstProperty(list, ref device, 4, 1);
                    if (!Equal(service, "MarcoDropAx101") && !Equal(service, "WUDFRd")) throw new InvalidOperationException("Device ownership changed.");
                    return null;
                });
        }
        public static string SelectIntel(string instance, string inf, string provider, string version,
            string section, string model, bool apply, Func<bool> recheckOwner) {
            return SelectIntelAuthorized(instance, inf, provider, version, section, model, apply, WrapLegacyBooleanCheck(recheckOwner));
        }
        public static string ResolveIdentitySection(string probeVersion) {
            if (probeVersion == IdentityVersion || probeVersion == DiagnosticIdentityVersion ||
                probeVersion == OptionalPropertyFixVersion || probeVersion == PassiveReadinessVersion ||
                probeVersion == ColdClockVersion || probeVersion == ResetEvidenceVersion ||
                probeVersion == BufferCapabilityVersion || probeVersion == GeBufferCapabilityVersion)
                return "Identity";
            if (probeVersion == FirmwareStagingVersion || probeVersion == UmdfAliveBootVersion ||
                probeVersion == UmdfAliveBootFixedVersion || probeVersion == UmdfAliveBootAweFixedVersion ||
                probeVersion == UmdfAliveBootBitmapVersion || probeVersion == UmdfAwdlRadioVersion ||
                probeVersion == UmdfAwdlRadioMdu9Version || probeVersion == UmdfAwdlRadioNextVersion ||
                probeVersion == UmdfAwdlRadioMduaUnifiedVersion || probeVersion == UmdfAwdlRadioRecoveryVersion ||
                probeVersion == UmdfAwdlRadioOwnershipVersion || probeVersion == UmdfAwdlRadioExclusiveLeaseVersion ||
                probeVersion == UmdfAwdlRadioUnifiedGateVersion || probeVersion == UmdfAwdlRadioPreCommitGateVersion ||
                probeVersion == UmdfAwdlRadioSmokeGateVersion || probeVersion == UmdfAwdlRadioArrivalConsistencyVersion ||
                probeVersion == UmdfAwdlRadioSelfHandbackVersion || probeVersion == UmdfAwdlRadioFaultNodeGateVersion ||
                probeVersion == UmdfAwdlRadioTypedHandbackAuthVersion || probeVersion == UmdfAwdlRadioCanonicalArrivalPinVersion ||
                probeVersion == UmdfAwdlRadioRegulatoryHardeningVersion || probeVersion == UmdfAwdlRadioWdkAbiHardeningVersion ||
                probeVersion == UmdfAwdlRadioV1IntDsmTypeVersion || probeVersion == UmdfAwdlRadioA1PrototypeVersion ||
                probeVersion == UmdfAwdlRadioA1HostReadyVersion || probeVersion == UmdfAwdlRadioA1VerifiedVersion ||
                probeVersion == UmdfAwdlRadioA1ParentChainHardenedVersion || probeVersion == UmdfAwdlRadioCrossProcessRecoveryVersion ||
                probeVersion == UmdfAwdlRadioPreInterfaceRollbackVersion || probeVersion == UmdfAwdlRadioPinnedBindStrictInfVersion ||
                probeVersion == UmdfAwdlRadioHandleEpochBindingVersion || probeVersion == UmdfAwdlRadioConflictQueryGuardVersion ||
                probeVersion == UmdfAwdlRadioPerQueryArchiveOrderVersion ||
                probeVersion == UmdfAwdlRadioAtomicConflictTombstoneVersion ||
                probeVersion == UmdfAwdlRadioTargetVerdictVersionGateVersion ||
                probeVersion == UmdfAwdlRadioPnpPendingPolicyWindowVersion ||
                probeVersion == UmdfAwdlRadioBudgetSeqContractGuardVersion ||
                probeVersion == UmdfAwdlRadioWin32DeadlineFlagGuardVersion ||
                probeVersion == UmdfAwdlRadioSubmitMonitorAbortGuardVersion ||
                probeVersion == UmdfAwdlRadioDispatchPermitGateVersion ||
                probeVersion == UmdfAwdlRadioLease996RetainGateVersion ||
                probeVersion == UmdfAwdlRadioForeground996LeaseHandoffVersion ||
                probeVersion == UmdfAwdlRadioFirmwareLarCh6Version ||
                probeVersion == UmdfAwdlRadioScdQueueEnableFlagVersion ||
                probeVersion == UmdfAwdlRadioPeerRotationMdnsVersion ||
                probeVersion == UmdfAwdlRadioMultiHopAmsduWarmSessionVersion ||
                probeVersion == UmdfAwdlRadioDataPathDirect8770Version ||
                probeVersion == UmdfAwdlRadioSlot8MdnsCleanQueueVersion ||
                probeVersion == UmdfAwdlRadioSlot8UnicastMdnsVersion ||
                probeVersion == UmdfAwdlRadioPostBindNdAndShareSheetRotationVersion ||
                probeVersion == UmdfAwdlRadioFixedCh6MulticastSweepVersion ||
                probeVersion == UmdfAwdlRadioMultiPeer5GHzVersion ||
                probeVersion == UmdfAwdlRadioSameBandMld5GHzVersion ||
                probeVersion == UmdfAwdlRadioDualBandPeerSyncUnicastMdnsVersion ||
                probeVersion == UmdfAwdlRadioOwlyNeighborEchoAndNsecVersion ||
                probeVersion == UmdfAwdlRadioPost3WhsTxAndTlsVersion ||
                probeVersion == UmdfAwdlRadioSecondConnNdAndAskVersion ||
                probeVersion == UmdfAwdlRadioClockGridAndL2DedupVersion ||
                probeVersion == UmdfAwdlRadioVideoThroughputAndAckCoalesceVersion)
                return "Firmware";
            if (probeVersion == AcpiA1ProbeVersion || probeVersion == AcpiA1ProbeAsyncVersion ||
                probeVersion == AcpiA1ProbeParentChainVersion || probeVersion == AcpiA1ProbeCrossProcessRecoveryVersion ||
                probeVersion == AcpiA1ProbePreInterfaceRollbackVersion || probeVersion == AcpiA1ProbePinnedBindStrictInfVersion ||
                probeVersion == AcpiA1ProbeHandleEpochBindingVersion || probeVersion == AcpiA1ProbeConflictQueryGuardVersion ||
                probeVersion == AcpiA1ProbePerQueryArchiveOrderVersion ||
                probeVersion == AcpiA1ProbeAtomicConflictTombstoneVersion ||
                probeVersion == AcpiA1ProbeTargetVerdictVersionGateVersion ||
                probeVersion == AcpiA1ProbePnpPendingPolicyWindowVersion ||
                probeVersion == AcpiA1ProbeBudgetSeqContractGuardVersion ||
                probeVersion == AcpiA1ProbeWin32DeadlineFlagGuardVersion ||
                probeVersion == AcpiA1ProbeSubmitMonitorAbortGuardVersion ||
                probeVersion == AcpiA1ProbeDispatchPermitGateVersion ||
                probeVersion == AcpiA1ProbeLease996RetainGateVersion ||
                probeVersion == AcpiA1ProbeForeground996LeaseHandoffVersion)
                return "AcpiA1Probe";
            throw new ArgumentException("Unknown UMDF identity package version.", "probeVersion");
        }
        public static void VerifyCandidateInf(string infPath, out string driverVersion, out string section) {
            if (String.IsNullOrWhiteSpace(infPath) || !File.Exists(infPath))
                throw new FileNotFoundException("Candidate INF file was not found.", infPath);
            string[] lines = File.ReadAllLines(infPath);
            string foundVer = null;
            bool modelMatched = false, installSectionFound = false;
            string expectedSection = null;
            foreach (string rawLine in lines) {
                string line = rawLine.Trim();
                int semi = line.IndexOf(';');
                if (semi >= 0) line = line.Substring(0, semi).Trim();
                if (line.Length == 0) continue;
                var verMatch = Regex.Match(line, @"\ADriverVer\s*=\s*[^,]+,\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\z", RegexOptions.IgnoreCase);
                if (verMatch.Success) {
                    if (foundVer != null) throw new InvalidDataException("Ambiguous DriverVer entries in candidate INF.");
                    foundVer = verMatch.Groups[1].Value;
                    expectedSection = ResolveIdentitySection(foundVer);
                }
            }
            if (foundVer == null) throw new InvalidDataException("Candidate INF is missing a valid DriverVer directive.");
            foreach (string rawLine in lines) {
                string line = rawLine.Trim();
                int semi = line.IndexOf(';');
                if (semi >= 0) line = line.Substring(0, semi).Trim();
                if (line.Length == 0) continue;
                if (Equal(line, "[" + expectedSection + "]") || Equal(line, "[" + expectedSection + ".NT]"))
                    installSectionFound = true;
                var modelMatch = Regex.Match(line, @"\A%[^%]+%\s*=\s*([A-Za-z0-9_.\-]+)\s*,\s*(PCI\\[^\s,]+)\z", RegexOptions.IgnoreCase);
                if (modelMatch.Success) {
                    string infSec = modelMatch.Groups[1].Value;
                    string infHw = modelMatch.Groups[2].Value;
                    if (!Equal(infHw, Hardware))
                        throw new InvalidDataException("Unexpected hardware ID in candidate INF: " + infHw);
                    if (!Equal(infSec, expectedSection) && !Equal(infSec, expectedSection + ".NT"))
                        throw new InvalidDataException("Candidate INF install section '" + infSec + "' does not match expected '" + expectedSection + "' for version " + foundVer + ".");
                    modelMatched = true;
                }
            }
            if (!modelMatched || !installSectionFound)
                throw new InvalidDataException("Candidate INF does not declare a complete '" + expectedSection + "' model and install section for " + Hardware + ".");
            driverVersion = foundVer;
            section = expectedSection;
        }
        public static string SelectIdentity(string instance, string publishedInf, bool apply, Func<bool> recheckOwner) {
            return SelectIdentity(instance, publishedInf, IdentityVersion, apply, recheckOwner);
        }
        public static string SelectIdentity(string instance, string publishedInf, string probeVersion, bool apply, Func<bool> recheckOwner) {
            string section = ResolveIdentitySection(probeVersion);
            lock (TrialLock) {
                if (apply && activeTrial != null) throw new InvalidOperationException("An identity trial is already in progress.");
                return Select(instance, publishedInf, IdentityProvider, probeVersion, section, Hardware, true, apply, WrapLegacyBooleanCheck(recheckOwner),
                    delegate(IntPtr list, ref Device device, out long? nativeArrival) {
                        var intel = CurrentBinding(list, ref device);
                        nativeArrival = intel.LastArrivalFileTimeUtc;
                        if (!intel.Healthy || !Regex.IsMatch(intel.Service ?? "", @"\ANetwtw[0-9]+\z", RegexOptions.IgnoreCase) ||
                            !IntelProvider(intel.Provider) || !Published(intel.Inf) || Equal(intel.Inf, publishedInf) ||
                            !IntelModel(intel.Model) || String.IsNullOrWhiteSpace(intel.Version) || String.IsNullOrWhiteSpace(intel.Section))
                            throw new InvalidOperationException("The active Intel binding changed before the probe installation.");
                        if (activeTrial == null) activeTrial = new Trial { Instance = instance, ProbeInf = publishedInf, ProbeVersion = probeVersion, Intel = intel, DevInst = device.DevInst };
                        else {
                            var saved = activeTrial.Intel;
                            if (!Equal(intel.Service, saved.Service) || !Equal(intel.Inf, saved.Inf) || !Equal(intel.Provider, saved.Provider) ||
                                !Equal(intel.Version, saved.Version) || !Equal(intel.Section, saved.Section) || !Equal(intel.Model, saved.Model) ||
                                activeTrial.DevInst != device.DevInst) throw new InvalidOperationException("The original Intel binding changed during selection.");
                        }
                        return null;
                    });
            }
        }
        private static bool PossibleValue(string value, string first, string second) {
            return String.IsNullOrEmpty(value) || Equal(value, first) || Equal(value, second);
        }
        public static string SelectIntelAfterProbeAuthorized(string instance, string inf, string provider, string version,
            string section, string model, string identityInf, Func<HandbackDecision> authorizeOwner) {
            lock (TrialLock) {
                var trial = activeTrial;
                if (trial == null || !Equal(instance, trial.Instance) || !Equal(identityInf, trial.ProbeInf))
                    throw new InvalidOperationException("This process has no matching probe installation attempt.");
                var intel = trial.Intel;
                if (!Equal(inf, intel.Inf) || !Equal(provider, intel.Provider) || !Equal(version, intel.Version) ||
                    !Equal(section, intel.Section) || !Equal(model, intel.Model)) throw new InvalidOperationException("The saved Intel package differs from the trial.");
                return Select(instance, inf, provider, version, section, model, false, true, authorizeOwner,
                    delegate(IntPtr list, ref Device device, out long? nativeArrival) {
                        var now = CurrentBinding(list, ref device);
                        nativeArrival = now.LastArrivalFileTimeUtc;
                        return EvaluatePostTrialBinding(now, intel, identityInf, trial.ProbeVersion, trial.DevInst);
                    });
            }
        }
        public static string SelectIntelAfterProbe(string instance, string inf, string provider, string version,
            string section, string model, string identityInf, Func<bool> recheckOwner) {
            return SelectIntelAfterProbeAuthorized(instance, inf, provider, version, section, model, identityInf, WrapLegacyBooleanCheck(recheckOwner));
        }
        public static void FinishIdentityTrial(string instance, string identityInf) {
            lock (TrialLock) {
                if (activeTrial == null) return;
                if (!Equal(instance, activeTrial.Instance) || !Equal(identityInf, activeTrial.ProbeInf)) throw new InvalidOperationException("The identity trial differs.");
                activeTrial = null;
            }
        }
    }
}
