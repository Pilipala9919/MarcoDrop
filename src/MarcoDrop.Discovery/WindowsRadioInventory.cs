using System.ComponentModel;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace MarcoDrop.Discovery;

public sealed record WindowsRadioAdapter(
    string Description, string InterfaceState, string? DriverProvider, string? DriverVersion,
    string? HardwareId, string OperationMode, IReadOnlyList<string> SupportedPhys,
    string MonitorCapability, bool? WiFiAwareSupported, IReadOnlyList<string> Notes);

public sealed record WindowsRadioReport(IReadOnlyList<WindowsRadioAdapter> Adapters, IReadOnlyList<string> Notes);

[SupportedOSPlatform("windows")]
public static class WindowsRadioInventory
{
    private const string NetClass = "{4d36e972-e325-11ce-bfc1-08002be10318}";
    private const string Control = @"SYSTEM\CurrentControlSet\Control";
    private const string Unknown = "未知";
    private sealed record NativeRadio(string Model, string State, string Mode, string[] Phys, List<string> Notes);

    // Native WLAN describes the local interface. No operation requests connection attributes,
    // a network scan, location, or a change of radio mode.
    public static WindowsRadioReport Read()
    {
        var notes = new List<string>();
        var native = new Dictionary<Guid, NativeRadio>();
        bool nativeAvailable = false;
        try { nativeAvailable = ReadNativeRadios(native, notes); }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        { notes.Add("本系统缺少 Native Wi-Fi 查询接口。"); }

        var managed = new Dictionary<Guid, NetworkInterface>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && Guid.TryParse(nic.Id, out var id))
                    managed[id] = nic;
        }
        catch (NetworkInformationException ex) { notes.Add($"读取 Windows 网络接口失败（{ex.ErrorCode}）。"); }

        var adapters = new List<WindowsRadioAdapter>();
        // IP Helper can return historical virtual Wi-Fi Direct adapters. After a successful
        // WLAN enumeration, its interface list is authoritative even when the list is empty.
        var ids = nativeAvailable ? native.Keys.ToArray() : native.Keys.Union(managed.Keys).ToArray();
        if (nativeAvailable && ids.Length == 0) notes.Add("Native Wi-Fi 当前未枚举到可用无线接口。");
        if (ids.Length == 0) return new(adapters, notes);
        var monitors = ReadMonitorCapabilities(notes);
        var aware = ReadAwareProperties(notes);
        foreach (var id in ids)
        {
            native.TryGetValue(id, out var radio);
            managed.TryGetValue(id, out var nic);
            var reasons = radio?.Notes ?? ["Native Wi-Fi 未返回此接口的状态和 PHY。"];
            var (provider, version, hardwareId, presentPhysical) = ReadDriver(id, reasons);
            if (radio == null && !presentPhysical) continue;
            var monitor = radio?.Mode == "Network Monitor" ? "支持" : Unknown;
            if (monitor == Unknown && nic != null && monitors.TryGetValue(nic.Name, out var capability))
                monitor = capability;
            if (monitor == Unknown) reasons.Add("Windows 未提供可识别且能匹配到此网卡的监视模式能力。");
            bool? hasAware = aware.TryGetValue(id, out var value) ? value : null;
            if (hasAware == null)
                reasons.Add("此接口未返回可验证的 Wi-Fi Aware 布尔属性。");
            adapters.Add(new(radio?.Model ?? nic!.Description, radio?.State ?? Unknown,
                provider, version, hardwareId, radio?.Mode ?? Unknown, radio?.Phys ?? [],
                monitor, hasAware, reasons));
        }
        return new(adapters, notes);
    }

    private static bool ReadNativeRadios(Dictionary<Guid, NativeRadio> result, List<string> notes)
    {
        var error = WlanOpenHandle(2, 0, out _, out var handle);
        if (error != 0) { notes.Add($"无法打开 Native Wi-Fi（Windows {error}）。"); return false; }
        try
        {
            error = WlanEnumInterfaces(handle, 0, out var list);
            if (error != 0) { notes.Add($"无法列举无线接口（Windows {error}）。"); return false; }
            try
            {
                int count = Marshal.ReadInt32(list);
                int size = Marshal.SizeOf<InterfaceInfo>();
                for (int i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<InterfaceInfo>(list + 8 + checked(i * size));
                    var reasons = new List<string>();
                    var mode = ReadMode(handle, info.Id, reasons);
                    var phys = ReadPhys(handle, info.Id, reasons);
                    var state = info.State switch
                    {
                        0 => "未就绪", 1 => "已连接", 2 => "已建立临时网络", 3 => "正在断开",
                        4 => "未连接", 5 => "正在关联", 6 => "正在查找", 7 => "正在认证", _ => Unknown
                    };
                    result[info.Id] = new(info.Description, state, mode, phys, reasons);
                }
                return true;
            }
            finally { WlanFreeMemory(list); }
        }
        finally { WlanCloseHandle(handle, 0); }
    }

    private static string ReadMode(nint handle, Guid id, List<string> notes)
    {
        const uint currentOperationMode = 12;
        var error = WlanQueryInterface(handle, in id, currentOperationMode, 0, out var size, out var data, 0);
        if (error != 0) { notes.Add($"读取当前工作模式失败（Windows {error}）。"); return Unknown; }
        try
        {
            if (size != 4) return Unknown;
            return unchecked((uint)Marshal.ReadInt32(data)) switch
            {
                0x4 => "Station", 0x80000000 => "Network Monitor", var mode => $"0x{mode:X8}"
            };
        }
        finally { WlanFreeMemory(data); }
    }

    private static string[] ReadPhys(nint handle, Guid id, List<string> notes)
    {
        var error = WlanGetInterfaceCapability(handle, in id, 0, out var data);
        if (error != 0) { notes.Add($"读取支持的 PHY 失败（Windows {error}）。"); return []; }
        try
        {
            // WLAN_INTERFACE_CAPABILITY starts with four DWORD-sized fields, then the count
            // and a fixed 64-entry DOT11_PHY_TYPE array (wlanapi.h).
            int count = Marshal.ReadInt32(data, 16);
            if (count is < 0 or > 64) { notes.Add("Windows 返回的 PHY 数量无效。"); return []; }
            var phys = new string[count];
            for (int i = 0; i < count; i++)
                phys[i] = Marshal.ReadInt32(data, 20 + i * 4) switch
                {
                    0 => Unknown, 1 => "FHSS", 2 => "DSSS", 3 => "IR",
                    4 => "802.11a", 5 => "802.11b", 6 => "802.11g", 7 => "802.11n",
                    8 => "802.11ac", 9 => "802.11ad", 10 => "802.11ax", 11 => "802.11be",
                    var value => $"PHY 0x{value:X8}"
                };
            return phys;
        }
        finally { WlanFreeMemory(data); }
    }

    private static (string? Provider, string? Version, string? HardwareId, bool PresentPhysical) ReadDriver(Guid id, List<string> notes)
    {
        try
        {
            // Match by the local interface GUID and the live PnP device, never by product name.
            using var connection = Registry.LocalMachine.OpenSubKey($@"{Control}\Network\{NetClass}\{id:B}\Connection");
            if (connection?.GetValue("PnpInstanceID") is string instance)
            {
                using var device = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{instance}");
                if (device?.GetValue("Driver") is string key)
                {
                    using var driver = Registry.LocalMachine.OpenSubKey($@"{Control}\Class\{key}");
                    var ids = device.GetValue("HardwareID") as string[] ?? [];
                    // Bus and chipset IDs only. A device instance path can include a serial number.
                    var busId = ids.FirstOrDefault(x => Regex.IsMatch(x,
                        @"^(?:PCI\\VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}(?:&SUBSYS_[0-9A-F]{8})?(?:&REV_[0-9A-F]{2})?|USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(?:&REV_[0-9A-F]{4})?(?:&MI_[0-9A-F]{2})?)$",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant));
                    if (driver != null)
                    {
                        bool physical = driver.GetValue("Characteristics") is int flags && (flags & 4) != 0
                            && CM_Locate_DevNodeW(out _, instance, 0) == 0;
                        return (driver.GetValue("ProviderName") as string, driver.GetValue("DriverVersion") as string, busId, physical);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException) { }
        notes.Add("无法匹配此接口当前使用的驱动记录。");
        return (null, null, null, false);
    }

    private static Dictionary<string, string> ReadMonitorCapabilities(List<string> notes)
    {
        var capabilities = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"), "wlan show wirelesscapabilities")
            {
                WorkingDirectory = Environment.SystemDirectory, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            using var process = Process.Start(start);
            if (process == null) return capabilities;
            using var bytes = new MemoryStream();
            var output = process.StandardOutput.BaseStream.CopyToAsync(bytes);
            var errors = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(3500))
            {
                process.Kill();
                notes.Add("Windows 无线能力查询超时。");
                return capabilities;
            }
            Task.WhenAll(output, errors).GetAwaiter().GetResult();
            if (process.ExitCode != 0) { notes.Add($"Windows 无线能力查询退出（{process.ExitCode}）。"); return capabilities; }
            string? alias = null;
            foreach (var line in DecodeNetsh(bytes.ToArray()).Split('\n'))
            {
                var colon = line.IndexOfAny([':', '：']);
                if (colon < 0) continue;
                var label = line[..colon].Trim();
                var value = line[(colon + 1)..].Trim();
                if (label.Equals("Interface name", StringComparison.OrdinalIgnoreCase) || label == "接口名称")
                    alias = value;
                else if (alias != null && (label.Equals("Network monitor mode", StringComparison.OrdinalIgnoreCase)
                    || label is "网络监视器模式" or "网络监视模式" or "网络监控模式"))
                    capabilities[alias] = value.ToLowerInvariant() switch
                    {
                        "supported" or "支持" or "受支持" => "支持",
                        "not supported" or "不支持" or "不受支持" => "不支持",
                        _ => Unknown
                    };
            }
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException or UnauthorizedAccessException)
        { notes.Add("无法读取 Windows 的无线能力声明。"); }
        return capabilities;
    }

    private static string DecodeNetsh(byte[] output)
    {
        // A hidden netsh can use UTF-8 even when the Windows OEM code page is different.
        if (output.Length >= 2 && (output[1] == 0 || (output[0] == 0xff && output[1] == 0xfe)))
            return Encoding.Unicode.GetString(output);
        try { return new UTF8Encoding(false, true).GetString(output); }
        catch (DecoderFallbackException)
        {
            var oem = CodePagesEncodingProvider.Instance.GetEncoding((int)GetOEMCP()) ?? Encoding.UTF8;
            return oem.GetString(output);
        }
    }

    private static Dictionary<Guid, bool> ReadAwareProperties(List<string> notes)
    {
        // WinRT WiFiAdapter.GetDeviceSelector uses GUID_NDIS_LAN_CLASS and the WiFi.InterfaceGuid property.
        // Only a typed boolean from a present interface with a matching GUID is useful evidence.
        var result = new Dictionary<Guid, bool>();
        var net = new Guid("cac88484-7515-4c03-82e6-71a87abac361");
        var interfaceGuid = new PropertyKey(new("ef1167eb-cbfc-4341-a568-a7c91a68982c"), 2);
        var aware = new PropertyKey(new("9d2e9e67-70d4-4d1a-aefd-113cf6a7dfca"), 2);
        const uint bufferSmall = 0x1a;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var status = CM_Get_Device_Interface_List_SizeW(out var length, in net, null, 0);
            if (status != 0 || length is 0 or > 1_048_576) break;
            var paths = new char[length];
            status = CM_Get_Device_Interface_ListW(in net, null, paths, length, 0);
            if (status == bufferSmall) continue; // A device arrived between the size and list queries.
            if (status != 0) break;
            foreach (var path in new string(paths).Split('\0', StringSplitOptions.RemoveEmptyEntries))
            {
                var value = new byte[16];
                uint size = 16;
                if (CM_Get_Device_Interface_PropertyW(path, in interfaceGuid, out var type, value, ref size, 0) != 0
                    || type != 0xd || size != 16) continue;
                var id = new Guid(value);
                size = 1;
                if (CM_Get_Device_Interface_PropertyW(path, in aware, out type, value, ref size, 0) == 0
                    && type == 0x11 && size == 1 && value[0] is 0 or 0xff)
                    result[id] = value[0] == 0xff;
            }
            return result;
        }
        notes.Add("无法列举用于查询 Wi-Fi Aware 属性的本机设备接口。");
        return result;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct InterfaceInfo
    {
        public Guid Id;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Description;
        public int State;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct PropertyKey(Guid format, uint property)
    {
        private readonly Guid _format = format;
        private readonly uint _property = property;
    }

    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanOpenHandle(uint version, nint reserved, out uint negotiated, out nint handle);
    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanCloseHandle(nint handle, nint reserved);
    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanEnumInterfaces(nint handle, nint reserved, out nint list);
    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanGetInterfaceCapability(nint handle, in Guid id, nint reserved, out nint capability);
    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanQueryInterface(nint handle, in Guid id, uint opcode, nint reserved, out uint size, out nint data, nint opcodeType);
    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern void WlanFreeMemory(nint data);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint GetOEMCP();
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Locate_DevNodeW(out uint node, string instance, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Get_Device_Interface_List_SizeW(out uint length, in Guid cls, string? device, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Get_Device_Interface_ListW(in Guid cls, string? device, [Out] char[] paths, uint length, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Get_Device_Interface_PropertyW(string path, in PropertyKey key, out uint type, [Out] byte[] value, ref uint size, uint flags);
}
