// SPDX-License-Identifier: GPL-3.0-only
using System;
using System.ComponentModel;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace MarcoDrop
{
    internal static class ReadWlanServices
    {
        const string HardwareId = @"PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11";
        const string NetworkClass = "{4d36e972-e325-11ce-bfc1-08002be10318}";
        const string SystemPath = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\";
        static readonly StringComparer IgnoreCase = StringComparer.OrdinalIgnoreCase;

        sealed class Adapter
        {
            internal Guid Id;
            internal string Instance, DriverKey, Provider, Service, DriverVersion;

            internal bool SameBinding(Adapter other)
            {
                return Id == other.Id && IgnoreCase.Equals(Instance, other.Instance)
                    && IgnoreCase.Equals(DriverKey, other.DriverKey) && IgnoreCase.Equals(Provider, other.Provider)
                    && IgnoreCase.Equals(Service, other.Service) && DriverVersion == other.DriverVersion;
            }
        }

        static string ReadValue(string key, string name)
        {
            return Registry.GetValue(SystemPath + key, name, null) as string;
        }

        static Adapter FindAdapter()
        {
            Adapter found = null;
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                Guid id;
                if (nic.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 || !Guid.TryParse(nic.Id, out id)) continue;
                string connection = @"Control\Network\" + NetworkClass + @"\" + id.ToString("B") + @"\Connection";
                string instance = ReadValue(connection, "PnpInstanceID");
                if (instance == null || !instance.StartsWith(HardwareId + @"\", StringComparison.OrdinalIgnoreCase)) continue;

                string device = @"Enum\" + instance;
                var ids = Registry.GetValue(SystemPath + device, "HardwareID", null) as string[];
                string service = ReadValue(device, "Service");
                string driverKey = ReadValue(device, "Driver");
                if (ids == null || !ids.Contains(HardwareId, IgnoreCase) || !IgnoreCase.Equals(ReadValue(device, "ClassGUID"), NetworkClass)
                    || !Regex.IsMatch(service ?? "", @"\ANetwtw[0-9]+\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
                    || !Regex.IsMatch(driverKey ?? "", @"\A" + Regex.Escape(NetworkClass) + @"\\[0-9]{4}\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                    throw new InvalidOperationException("Could not verify the AX101 network driver binding.");

                string driver = @"Control\Class\" + driverKey;
                string provider = ReadValue(driver, "ProviderName");
                string version = ReadValue(driver, "DriverVersion");
                Guid boundId;
                if ((!IgnoreCase.Equals(provider, "Intel") && !IgnoreCase.Equals(provider, "Intel Corporation"))
                    || String.IsNullOrWhiteSpace(version) || !Guid.TryParse(ReadValue(driver, "NetCfgInstanceId"), out boundId) || boundId != id)
                    throw new InvalidOperationException("Intel provider, version or interface identity could not be verified.");
                if (found != null) throw new InvalidOperationException("Multiple target AX101 interfaces matched.");
                found = new Adapter { Id = id, Instance = instance, DriverKey = driverKey, Provider = provider, Service = service, DriverVersion = version };
            }
            if (found == null) throw new InvalidOperationException("The target AX101 was not enumerated.");
            return found;
        }

        static int Main()
        {
            string state = "QueryFailed", version = null, detail = null;
            string[] services = null;
            int? error = null;
            bool elevated = false;
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                    elevated = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                var adapter = FindAdapter();
                version = adapter.DriverVersion;
                Guid[] ids;
                try { ids = WlanServiceInventory.Query(adapter.Id); }
                finally
                {
                    if (!adapter.SameBinding(FindAdapter())) throw new InvalidOperationException("AX101 driver binding changed during query.");
                }
                services = ids.Select(x => x.ToString("D")).ToArray();
                state = services.Length == 0 ? "EmptyServiceList" : "ServicesReported";
            }
            catch (Win32Exception e)
            {
                error = e.NativeErrorCode;
                detail = e.Message;
                if (error == 5) state = "AccessDenied";
                if (error == 50 && detail == "WlanGetSupportedDeviceServices") state = "ServiceQueryUnsupported";
            }
            catch (Exception e) { detail = e.Message; }

            Console.WriteLine(new JavaScriptSerializer().Serialize(new { state, elevated, driverVersion = version, win32Error = error, services, detail }));
            return services == null ? 1 : 0;
        }
    }
}
