// SPDX-License-Identifier: GPL-3.0-only
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace MarcoDrop
{
    public static class IdentityCatalog
    {
        private const string Library = "wintrust.dll";
        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CryptCATOpen(string path, uint flags, IntPtr provider, uint version, uint encoding);
        [DllImport(Library, ExactSpelling = true)]
        private static extern bool CryptCATClose(IntPtr catalog);
        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem,
            string hashAlgorithm, IntPtr strongHashPolicy, uint flags);
        [DllImport(Library, ExactSpelling = true)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
        [DllImport(Library, ExactSpelling = true, SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file,
            ref uint hashSize, [Out] byte[] hash, uint flags);
        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CryptCATGetMemberInfo(IntPtr catalog, string referenceTag);
        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CryptCATGetAttrInfo(IntPtr catalog, IntPtr member, string name);
        [DllImport(Library, ExactSpelling = true)]
        private static extern IntPtr CryptCATEnumerateMember(IntPtr catalog, IntPtr previous);

        [StructLayout(LayoutKind.Sequential)]
        private struct CatalogAttribute
        {
            public uint Size;
            public IntPtr Name;
            public uint Flags;
            public uint ValueSize;
            public IntPtr Value;
            public uint Reserved;
        }

        private static string MemberName(IntPtr catalog, IntPtr member)
        {
            IntPtr attribute = CryptCATGetAttrInfo(catalog, member, "File");
            if (attribute == IntPtr.Zero) throw new InvalidDataException("Catalog member has no File name.");
            var data = (CatalogAttribute)Marshal.PtrToStructure(attribute, typeof(CatalogAttribute));
            if (data.Value == IntPtr.Zero || data.ValueSize < 4 || data.ValueSize > 512 || (data.ValueSize & 1) != 0)
                throw new InvalidDataException("Invalid catalog member name.");
            string value = Marshal.PtrToStringUni(data.Value, (int)(data.ValueSize / 2));
            if (value.IndexOf('\0') != value.Length - 1) throw new InvalidDataException("Invalid catalog member name.");
            return value.Substring(0, value.Length - 1);
        }

        // Windows uses the file type's catalog hash; a PE's Authenticode hash
        // differs from a byte-for-byte hash. Check both when an Intel pin exists.
        private static void CheckMember(IntPtr catalog, IntPtr admin, string path, string sha256)
        {
            byte[] digest = new byte[32];
            uint size = (uint)digest.Length;
            using (FileStream file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, file.SafeFileHandle, ref size, digest, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot compute Windows catalog hash.");
                if (sha256 != null) {
                    file.Position = 0;
                    using (var sha = SHA256.Create()) {
                        if (BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "") != sha256)
                            throw new InvalidDataException("File differs from published Intel input: " + Path.GetFileName(path));
                    }
                }
            }
            if (size != digest.Length) throw new InvalidDataException("Unexpected catalog hash size.");
            string tag = BitConverter.ToString(digest).Replace("-", "");
            IntPtr member = CryptCATGetMemberInfo(catalog, tag);
            string name = Path.GetFileName(path);
            if (member == IntPtr.Zero) throw new InvalidDataException("Catalog does not cover this file: " + name);
            if (!String.Equals(MemberName(catalog, member), name, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Catalog member name differs: " + name);
        }

        public static void CheckFiles(string catalogPath, string directory)
        {
            CheckPackage(catalogPath, directory, false);
        }

        public static void CheckFirmwareFiles(string catalogPath, string directory)
        {
            CheckPackage(catalogPath, directory, true);
        }

        public static void CheckAcpiA1ProbeFiles(string catalogPath, string directory)
        {
            string[] names = new[] { "MarcoDropAx101AcpiProbe.inf", "MarcoDropAx101AcpiProbe.dll" };
            IntPtr catalog = CryptCATOpen(catalogPath, 4, IntPtr.Zero, 0, 0);
            if (catalog == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot open catalog.");
            try
            {
                IntPtr admin;
                if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot select SHA-256 catalog hashing.");
                try
                {
                    CheckMember(catalog, admin, Path.Combine(directory, names[0]), null);
                    CheckMember(catalog, admin, Path.Combine(directory, names[1]), null);
                    IntPtr member = IntPtr.Zero;
                    while ((member = CryptCATEnumerateMember(catalog, member)) != IntPtr.Zero)
                    {
                        string name = MemberName(catalog, member);
                        if (!Array.Exists(names, n => String.Equals(n, name, StringComparison.OrdinalIgnoreCase)))
                            throw new InvalidDataException("Unexpected A-1 probe catalog member: " + name);
                    }
                }
                finally { CryptCATAdminReleaseContext(admin, 0); }
            }
            finally { CryptCATClose(catalog); }
        }

        private static void CheckPackage(string catalogPath, string directory, bool firmware)
        {
            string[] names = firmware ? new[] {"MarcoDropAx101Firmware.inf", "MarcoDropAx101Firmware.dll",
                "iwlwifi-so-a0-hr-b0-89.ucode", "LICENCE.iwlwifi_firmware"} :
                new[] {"MarcoDropAx101Identity.inf", "MarcoDropAx101Identity.dll"};
            IntPtr catalog = CryptCATOpen(catalogPath, 4, IntPtr.Zero, 0, 0); // OPEN_EXISTING
            if (catalog == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot open catalog.");
            try
            {
                IntPtr admin;
                if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot select SHA-256 catalog hashing.");
                try
                {
                    CheckMember(catalog, admin, Path.Combine(directory, names[0]), null);
                    CheckMember(catalog, admin, Path.Combine(directory, names[1]), null);
                    if (firmware) {
                        CheckMember(catalog, admin, Path.Combine(directory, names[2]),
                            "AC8744414535EDA690ADEC05EA812DE15DEAAEB9AED575506A9268419A0E0158");
                        CheckMember(catalog, admin, Path.Combine(directory, names[3]),
                            "16D5040C7CF851FC693B7542E20870935B99802533EA1BFD231C377A2305E5C5");
                        // Inf2Cat may emit multiple hash formats for a single named file.
                        IntPtr member = IntPtr.Zero;
                        while ((member = CryptCATEnumerateMember(catalog, member)) != IntPtr.Zero) {
                            string name = MemberName(catalog, member);
                            if (!Array.Exists(names, n => String.Equals(n, name, StringComparison.OrdinalIgnoreCase)))
                                throw new InvalidDataException("Unexpected firmware catalog member: " + name);
                        }
                    }
                }
                finally { CryptCATAdminReleaseContext(admin, 0); }
            }
            finally { CryptCATClose(catalog); }
        }
    }
}
