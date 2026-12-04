// SPDX-License-Identifier: GPL-3.0-only
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace MarcoDrop {
    public static class WlanServiceInventory {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct InterfaceInfo {
            public Guid Id;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Description;
            public int State;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wlanapi.dll")] private static extern int WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out IntPtr handle);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wlanapi.dll")] private static extern int WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr interfaces);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wlanapi.dll")] private static extern int WlanGetSupportedDeviceServices(IntPtr handle, ref Guid id, out IntPtr services);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr buffer);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wlanapi.dll")] private static extern int WlanCloseHandle(IntPtr handle, IntPtr reserved);

        private static void Check(int code, string operation) {
            if (code != 0) throw new Win32Exception(code, operation);
        }

        // Both wlanapi.h lists start with DWORD count and DWORD index, then inline entries.
        private static int ReadCount(IntPtr list) {
            if (list == IntPtr.Zero) throw new InvalidOperationException("Windows returned a null list.");
            int count = Marshal.ReadInt32(list);
            if (count < 0 || count > 65535) throw new InvalidOperationException("Invalid WLAN list count.");
            return count;
        }

        public static Guid[] Query(Guid target) {
            IntPtr handle, interfaces, services;
            uint negotiated;
            Check(WlanOpenHandle(2, IntPtr.Zero, out negotiated, out handle), "WlanOpenHandle");
            try {
                Check(WlanEnumInterfaces(handle, IntPtr.Zero, out interfaces), "WlanEnumInterfaces");
                try {
                    int matches = 0, count = ReadCount(interfaces), stride = Marshal.SizeOf(typeof(InterfaceInfo));
                    for (int i = 0; i < count; i++) {
                        var entry = (InterfaceInfo)Marshal.PtrToStructure(IntPtr.Add(interfaces, 8 + stride * i), typeof(InterfaceInfo));
                        if (entry.Id == target) matches++;
                    }
                    if (matches != 1) throw new InvalidOperationException("AX101 WLAN interface unavailable or ambiguous.");
                } finally { if (interfaces != IntPtr.Zero) WlanFreeMemory(interfaces); }

                Check(WlanGetSupportedDeviceServices(handle, ref target, out services), "WlanGetSupportedDeviceServices");
                try {
                    var ids = new Guid[ReadCount(services)];
                    for (int i = 0; i < ids.Length; i++) {
                        ids[i] = (Guid)Marshal.PtrToStructure(IntPtr.Add(services, 8 + 16 * i), typeof(Guid));
                    }
                    return ids;
                } finally { if (services != IntPtr.Zero) WlanFreeMemory(services); }
            } finally { WlanCloseHandle(handle, IntPtr.Zero); }
        }
    }
}
