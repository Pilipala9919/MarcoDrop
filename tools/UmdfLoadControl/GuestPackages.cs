// SPDX-License-Identifier: GPL-3.0-only
using System;
using System.ComponentModel;
using System.IO;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace MarcoDrop.LoadControl
{
    public static class Packages
    {
        public sealed class Inventory { public string[] AllIds, Matching; }
        [StructLayout(LayoutKind.Sequential)]
        private struct DeviceInfo { public uint Size; public Guid ClassGuid; public uint DevInst; public IntPtr Reserved; }
        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern IntPtr SetupDiGetClassDevsW(IntPtr cls, string enumerator, IntPtr parent, uint flags);
        [DllImport("setupapi.dll", ExactSpelling=true, SetLastError=true)]
        private static extern bool SetupDiEnumDeviceInfo(IntPtr set, uint index, ref DeviceInfo info);
        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool SetupDiGetDeviceInstanceIdW(IntPtr set, ref DeviceInfo info, StringBuilder id, uint cap, out uint size);
        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool SetupDiGetDeviceRegistryPropertyW(IntPtr set, ref DeviceInfo info, uint prop, out uint type,
            [Out] byte[] data, uint cap, out uint size);
        [DllImport("setupapi.dll", ExactSpelling=true)] private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

        public static Inventory RootInventory(int minor)
        {
            string target = @"ROOT\" + BaseName(minor).ToUpperInvariant();
            var all = new List<string>(); var matching = new List<string>();
            IntPtr set = SetupDiGetClassDevsW(IntPtr.Zero, "ROOT", IntPtr.Zero, 4); // DIGCF_ALLCLASSES, includes phantom devices
            if (set == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                for (uint i=0; ; i++) {
                    var entry = new DeviceInfo { Size=(uint)Marshal.SizeOf(typeof(DeviceInfo)) };
                    if (!SetupDiEnumDeviceInfo(set,i,ref entry)) {
                        int error=Marshal.GetLastWin32Error();
                        if (error==259) break;
                        throw new Win32Exception(error);
                    }
                    var id=new StringBuilder(256); uint bytes, type;
                    if (!SetupDiGetDeviceInstanceIdW(set,ref entry,id,(uint)id.Capacity,out bytes))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    string instance=id.ToString();
                    if (!instance.StartsWith(@"ROOT\",StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Non-root enumeration.");
                    all.Add(instance);
                    byte[] data=new byte[512];
                    if (!SetupDiGetDeviceRegistryPropertyW(set,ref entry,1,out type,data,(uint)data.Length,out bytes)) {
                        int error=Marshal.GetLastWin32Error();
                        if (error==13 || error==1168) continue; // No HardwareIDs
                        if (error!=122 || bytes>65536) throw new Win32Exception(error);
                        data=new byte[bytes];
                        if (!SetupDiGetDeviceRegistryPropertyW(set,ref entry,1,out type,data,(uint)data.Length,out bytes))
                            throw new Win32Exception(Marshal.GetLastWin32Error());
                    }
                    if (type!=7 || bytes%2!=0 || bytes>data.Length) throw new InvalidDataException("Malformed root hardware IDs.");
                    var hw=Encoding.Unicode.GetString(data,0,(int)bytes).Split(new char[]{'\0'},StringSplitOptions.RemoveEmptyEntries);
                    if (Array.Exists(hw,delegate(string h) { return String.Equals(h,target,StringComparison.OrdinalIgnoreCase); })) {
                        if (hw.Length!=1 || !System.Text.RegularExpressions.Regex.IsMatch(instance,@"\AROOT\\[A-Z0-9_&-]+\\[A-Z0-9_&-]+\z",System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                            throw new InvalidDataException("Ambiguous control target.");
                        matching.Add(instance);
                    }
                }
            } finally { SetupDiDestroyDeviceInfoList(set); }
            if (all.Count==0) throw new InvalidDataException("Root enumeration is empty.");
            return new Inventory {AllIds=all.ToArray(),Matching=matching.ToArray()};
        }

        public static string BaseName(int minor)
        {
            if (minor != 33 && minor != 35) throw new ArgumentOutOfRangeException("minor");
            return "MarcoDropLoadControl" + minor;
        }

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetupCopyOEMInfW(string path, IntPtr media, uint mediaType, uint style,
            StringBuilder output, uint capacity, out uint required, IntPtr component);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetupGetInfDriverStoreLocationW(string published, IntPtr platform, IntPtr locale,
            StringBuilder output, uint capacity, out uint required);

        public static string Stage(string directory, int minor, out bool added)
        {
            string path = Path.Combine(directory, BaseName(minor) + ".inf");
            uint required;
            var output = new StringBuilder(260);
            added = SetupCopyOEMInfW(path, IntPtr.Zero, 1, 8, output, (uint)output.Capacity, out required, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            if (!added && error != 80) throw new Win32Exception(error);
            return Path.GetFileName(output.ToString());
        }

        public static string StoreDirectory(string published, int minor)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(published, @"\Aoem[0-9]+\.inf\z",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase)) throw new ArgumentException("Unexpected published INF.");
            var output = new StringBuilder(260);
            uint required;
            if (!SetupGetInfDriverStoreLocationW(published, IntPtr.Zero, IntPtr.Zero, output,
                    (uint)output.Capacity, out required)) throw new Win32Exception(Marshal.GetLastWin32Error());
            string path = output.ToString();
            if (!String.Equals(Path.GetFileName(path), BaseName(minor) + ".inf", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Published INF is not this control.");
            return Path.GetDirectoryName(path);
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CryptCATOpen(string path, uint flags, IntPtr provider, uint version, uint encoding);
        [DllImport("wintrust.dll", ExactSpelling = true)] private static extern bool CryptCATClose(IntPtr catalog);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem,
            string algorithm, IntPtr policy, uint flags);
        [DllImport("wintrust.dll", ExactSpelling = true)] private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file,
            ref uint size, byte[] digest, uint flags);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern IntPtr CryptCATGetMemberInfo(IntPtr catalog, string tag);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern IntPtr CryptCATGetAttrInfo(IntPtr catalog, IntPtr member, string name);
        [StructLayout(LayoutKind.Sequential)]
        private struct CatalogAttribute
        {
            public uint Size; public IntPtr Name; public uint Flags, ValueSize; public IntPtr Value; public uint Reserved;
        }

        public static void CheckMembers(string directory, int minor)
        {
            string name = BaseName(minor);
            IntPtr cat = CryptCATOpen(Path.Combine(directory, name + ".cat"), 4, IntPtr.Zero, 0, 0);
            if (cat == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                IntPtr admin;
                if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                try {
                    foreach (string ext in new string[] { ".inf", ".dll" }) {
                        string memberName = name + ext;
                        byte[] digest = new byte[32]; uint size = 32;
                        using (var file = File.OpenRead(Path.Combine(directory, memberName))) {
                            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file.SafeFileHandle, ref size, digest, 0))
                                throw new Win32Exception(Marshal.GetLastWin32Error());
                        }
                        if (size != 32) throw new InvalidDataException("Unexpected catalog digest length.");
                        var member = CryptCATGetMemberInfo(cat, BitConverter.ToString(digest).Replace("-", ""));
                        if (member == IntPtr.Zero) throw new InvalidDataException("Catalog does not cover " + memberName);
                        var attr = CryptCATGetAttrInfo(cat, member, "File");
                        if (attr == IntPtr.Zero) throw new InvalidDataException("Missing catalog member name.");
                        var value = (CatalogAttribute)Marshal.PtrToStructure(attr, typeof(CatalogAttribute));
                        if (value.Value == IntPtr.Zero || value.ValueSize != (memberName.Length + 1) * 2 ||
                            !String.Equals(Marshal.PtrToStringUni(value.Value, (int)value.ValueSize / 2), memberName + "\0",
                                StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Catalog member name mismatch.");
                    }
                } finally { CryptCATAdminReleaseContext(admin, 0); }
            } finally { CryptCATClose(cat); }
        }
    }
}
