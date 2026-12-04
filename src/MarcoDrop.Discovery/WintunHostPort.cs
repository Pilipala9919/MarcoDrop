using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace MarcoDrop.Discovery;

/// <summary>Private x64 Wintun transport for the temporary, project-owned adapter.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WintunHostPort : IAx101HostPort
{
    // AMD64 DLL from WireGuard's published Wintun 0.14.1 ZIP (sha256 07c25618…2f24ef51).
    private const string PinnedHash = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";
    private nint library, adapter, session;
    private bool addressOwned;
    private ulong adapterLuid;
    internal byte[] LocalAddressBytes { get; private set; } = [];
    internal int InterfaceIndex { get; private set; }
    private AddressRow row;
    private readonly byte[] writeScratch = new byte[IAx101HostPort.MaxPacketBytes];
    private readonly CloseHandle closeAdapter, endSession;
    private readonly ReceivePacket receive;
    private readonly ReleasePacket release, send;
    private readonly AllocatePacket allocate;

    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)]
    private delegate nint CreateAdapter(string name, string tunnelType, in Guid requestedId);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void CloseHandle(nint handle);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void GetLuid(nint handle, out ulong luid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] private delegate nint StartSession(nint handle, uint capacity);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] private delegate nint ReceivePacket(nint handle, out uint size);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void ReleasePacket(nint handle, nint packet);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] private delegate nint AllocatePacket(nint handle, uint size);

    internal static WintunHostPort Open(byte[] localAddress)
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("The independent AX101 backend requires Windows x64.");
        string path = Path.Combine(AppContext.BaseDirectory, "wintun.dll");
        // Reject substitution between the digest check and loading, and resolve imports in System32.
        using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!Convert.ToHexString(SHA256.HashData(file)).Equals(PinnedHash, StringComparison.Ordinal))
            throw new InvalidDataException("Expected the official Wintun 0.14.1 AMD64 DLL beside the radio host.");
        nint module = LoadLibraryEx(path, 0, 0x800); // LOAD_LIBRARY_SEARCH_SYSTEM32
        if (module == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        WintunHostPort port;
        try { port = new WintunHostPort(module); }
        catch { NativeLibrary.Free(module); throw; }
        try
        {
            port.Create(localAddress);
            return port;
        }
        catch { port.Dispose(); throw; }
    }

    private WintunHostPort(nint module)
    {
        library = module;
        closeAdapter = Export<CloseHandle>("WintunCloseAdapter");
        endSession = Export<CloseHandle>("WintunEndSession");
        receive = Export<ReceivePacket>("WintunReceivePacket");
        release = Export<ReleasePacket>("WintunReleaseReceivePacket");
        allocate = Export<AllocatePacket>("WintunAllocateSendPacket");
        send = Export<ReleasePacket>("WintunSendPacket");
    }

    private T Export<T>(string name) where T : Delegate =>
        Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, name));

    private void Create(byte[] address)
    {
        var create = Export<CreateAdapter>("WintunCreateAdapter");
        var getLuid = Export<GetLuid>("WintunGetAdapterLUID");
        var start = Export<StartSession>("WintunStartSession");
        adapter = create(AwdlInterfaces.Ax101Name, "MarcoDrop", AwdlInterfaces.Ax101Id);
        if (adapter == 0) throw new Ax101AdapterCreationException(Marshal.GetLastPInvokeError());
        getLuid(adapter, out ulong luid);
        adapterLuid = luid;
        LocalAddressBytes = address.ToArray();
        Check(ConvertInterfaceLuidToGuid(in luid, out var guid));
        var alias = new StringBuilder(257);
        Check(ConvertInterfaceLuidToAlias(in luid, alias, 257));
        if (guid != AwdlInterfaces.Ax101Id || alias.ToString() != AwdlInterfaces.Ax101Name)
            throw new IOException("The created adapter does not match the MarcoDrop AX101 identity.");
        Check(ConvertInterfaceLuidToIndex(in luid, out uint index));
        if (index == 0) throw new IOException("Windows did not assign an interface index.");
        InterfaceIndex = checked((int)index);
        session = start(adapter, 4 * 1024 * 1024);
        if (session == 0) throw new Win32Exception(Marshal.GetLastPInvokeError(), "Cannot open the AX101 IPv6 ring.");
        // Disable DAD and NUD on this private virtual L3 interface: manual EUI-64
        // link-local addresses map 1:1 to AWDL peer MACs (owly NET-2), and Wintun has
        // PhysicalAddressLength == 0 (so Windows multicast NS lacks RFC 4861 §7.1.1 SLLA).
        // Also clamp MTU to 1450 so TCP selects an MSS that fits a single AWDL data frame.
        var ipInterface = new IpInterfaceRow { Family = 23, Luid = luid };
        Check(GetIpInterfaceEntry(ref ipInterface));
        if (ipInterface.Mtu < 1280) throw new IOException("The dedicated adapter cannot carry minimum-size IPv6 datagrams.");
        uint desiredMtu = ipInterface.Mtu > 1450 ? 1450u : ipInterface.Mtu;
        ipInterface.DadTransmits = 0;
        ipInterface.Mtu = desiredMtu;
        ipInterface.UseNeighborUnreachabilityDetection = 0;
        ipInterface.RouterDiscoveryBehavior = 0; // RouterDiscoveryDisabled
        uint setStatus = SetIpInterfaceEntry(in ipInterface);
        if (setStatus != 0)
        {
            ipInterface = new IpInterfaceRow { Family = 23, Luid = luid };
            Check(GetIpInterfaceEntry(ref ipInterface));
            ipInterface.DadTransmits = 0;
            ipInterface.Mtu = desiredMtu;
            Check(SetIpInterfaceEntry(in ipInterface));
        }

        InitializeUnicastIpAddressEntry(out row);
        row.Family = 23; // AF_INET6
        row.AddressFirst = BinaryPrimitives.ReadUInt64LittleEndian(address);
        row.AddressLast = BinaryPrimitives.ReadUInt64LittleEndian(address.AsSpan(8));
        row.SocketScope = index;
        row.Luid = luid;
        row.PrefixOrigin = row.SuffixOrigin = 1; // IpPrefixOriginManual / IpSuffixOriginManual
        row.PrefixLength = 64;
        row.SkipAsSource = 0;
        Check(CreateUnicastIpAddressEntry(in row));
        addressOwned = true;
        RemoveOtherIpv6Addresses(luid, row.AddressFirst, row.AddressLast);
    }

    private static void RemoveOtherIpv6Addresses(ulong luid, ulong keepFirst, ulong keepLast)
    {
        if (GetUnicastIpAddressTable(23, out nint table) != 0 || table == 0) return;
        try
        {
            uint count = unchecked((uint)Marshal.ReadInt32(table));
            for (uint i = 0; i < count; i++)
            {
                var entry = Marshal.PtrToStructure<AddressRow>(IntPtr.Add(table, 8 + checked((int)i * 80)));
                if (entry.Family == 23 && entry.Luid == luid &&
                    (entry.AddressFirst != keepFirst || entry.AddressLast != keepLast))
                {
                    _ = DeleteUnicastIpAddressEntry(in entry);
                }
            }
        }
        finally { FreeMibTable(table); }
    }

    public int ReadFromWindows(byte[] storage, int offset)
    {
        nint packet = receive(session, out uint size);
        if (packet == 0)
        {
            int e = Marshal.GetLastPInvokeError();
            if (e == 259) return 0; // ERROR_NO_MORE_ITEMS
            throw new Win32Exception(e, "Cannot read the AX101 tunnel.");
        }
        try
        {
            return CopyRingPacket(packet, size, storage, offset);
        }
        finally { release(session, packet); }
    }

    internal static int CopyRingPacket(nint packet, uint size, byte[] storage, int offset)
    {
        if (size is < 40 or > IAx101HostPort.MaxPacketBytes || (uint)offset > storage.Length || size > storage.Length - offset)
            return 0;
        Marshal.Copy(packet, storage, offset, (int)size);
        return (int)size;
    }

    public bool WriteToWindows(ReadOnlyMemory<byte> packet)
    {
        if (packet.Length is < 40 or > IAx101HostPort.MaxPacketBytes) return false;
        if (!MemoryMarshal.TryGetArray(packet, out var segment))
        {
            packet.Span.CopyTo(writeScratch);
            segment = new ArraySegment<byte>(writeScratch, 0, packet.Length);
        }
        nint buffer = allocate(session, (uint)packet.Length);
        if (buffer == 0)
        {
            int e = Marshal.GetLastPInvokeError();
            if (e == 111) return false; // ERROR_BUFFER_OVERFLOW
            throw new Win32Exception(e, "Cannot write to the AX101 tunnel.");
        }
        Marshal.Copy(segment.Array!, segment.Offset, buffer, segment.Count);
        send(session, buffer);
        return true;
    }

    internal void DrainPendingOutbound()
    {
        if (session == 0) return;
        try
        {
            for (int i = 0; i < 256; i++)
            {
                nint packet = receive(session, out _);
                if (packet == 0) break;
                release(session, packet);
            }
        }
        catch (Win32Exception) { }
    }

    internal bool IsHealthy(ReadOnlySpan<byte> expectedLocalAddress)
    {
        if (session == 0 || adapter == 0 || !LocalAddressBytes.AsSpan().SequenceEqual(expectedLocalAddress))
            return false;
        var rowCheck = new IpInterfaceRow { Family = 23, Luid = adapterLuid };
        return GetIpInterfaceEntry(ref rowCheck) == 0;
    }

    public void Dispose()
    {
        // Close only the adapter returned by this object's CreateAdapter. Wintun removes it on close.
        if (session != 0) { endSession(session); session = 0; }
        if (addressOwned) { _ = DeleteUnicastIpAddressEntry(in row); addressOwned = false; }
        if (adapter != 0) { closeAdapter(adapter); adapter = 0; }
        if (library != 0) { NativeLibrary.Free(library); library = 0; }
    }

    private static void Check(uint status)
    {
        if (status != 0) throw new Win32Exception(unchecked((int)status));
    }

    // MIB_UNICASTIPADDRESS_ROW & MIB_IPINTERFACE_ROW, Windows x64 SDK netioapi.h + ws2ipdef.h.
    [StructLayout(LayoutKind.Explicit, Size = 80)]
    private struct AddressRow
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(8)] public ulong AddressFirst;
        [FieldOffset(16)] public ulong AddressLast;
        [FieldOffset(24)] public uint SocketScope;
        [FieldOffset(32)] public ulong Luid;
        [FieldOffset(40)] public uint InterfaceIndex;
        [FieldOffset(44)] public uint PrefixOrigin;
        [FieldOffset(48)] public uint SuffixOrigin;
        [FieldOffset(60)] public byte PrefixLength;
        [FieldOffset(61)] public byte SkipAsSource;
    }

    [StructLayout(LayoutKind.Explicit, Size = 168)]
    private struct IpInterfaceRow
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(8)] public ulong Luid;
        [FieldOffset(45)] public byte UseNeighborUnreachabilityDetection;
        [FieldOffset(52)] public int RouterDiscoveryBehavior;
        [FieldOffset(56)] public uint DadTransmits;
        [FieldOffset(144)] public uint SitePrefixLength;
        [FieldOffset(152)] public uint Mtu;
    }

    [DllImport("kernel32", EntryPoint = "LoadLibraryExW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint LoadLibraryEx(string path, nint file, uint flags);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern uint ConvertInterfaceLuidToGuid(in ulong luid, out Guid guid);
    [DllImport("iphlpapi", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint ConvertInterfaceLuidToAlias(in ulong luid, StringBuilder alias, nuint length);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern uint ConvertInterfaceLuidToIndex(in ulong luid, out uint index);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern void InitializeUnicastIpAddressEntry(out AddressRow address);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern uint CreateUnicastIpAddressEntry(in AddressRow address);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern uint DeleteUnicastIpAddressEntry(in AddressRow address);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern uint GetUnicastIpAddressTable(ushort family, out nint table);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern void FreeMibTable(nint memory);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern uint GetIpInterfaceEntry(ref IpInterfaceRow row);
    [DllImport("iphlpapi", ExactSpelling = true)]
    private static extern uint SetIpInterfaceEntry(in IpInterfaceRow row);
}

/// <summary>Reuses the single MarcoDrop-AX101 Wintun adapter across peer rotations within one discovery session.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WintunSessionPool : IDisposable
{
    private readonly object _gate = new();
    private WintunHostPort? _shared;
    private bool _disposed;

    internal Ax101HostConnection OpenOrReuse(Ax101Traffic traffic)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_shared is null || !_shared.IsHealthy(traffic.LocalAddress))
            {
                _shared?.Dispose();
                _shared = WintunHostPort.Open(traffic.LocalAddress);
            }
            else
            {
                _shared.DrainPendingOutbound();
            }
            return new Ax101HostConnection(new LeasePort(_shared), _shared.InterfaceIndex);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _shared?.Dispose();
            _shared = null;
        }
    }

    private sealed class LeasePort(WintunHostPort inner) : IAx101HostPort
    {
        private int _closed;

        public int ReadFromWindows(byte[] storage, int offset) => Volatile.Read(ref _closed) == 0 ? inner.ReadFromWindows(storage, offset) : 0;
        public bool WriteToWindows(ReadOnlyMemory<byte> packet) => Volatile.Read(ref _closed) == 0 && inner.WriteToWindows(packet);
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _closed, 1) == 0)
                inner.DrainPendingOutbound();
        }
    }
}
