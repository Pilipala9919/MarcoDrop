using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace MarcoDrop.Discovery;

// Windows owns the mDNS socket alongside its DNS-SD registration service. Keep
// the request, name and handle alive until the matching subscription stops.
[SupportedOSPlatform("windows")]
internal sealed class ScopedMdnsQuery : IDisposable
{
    private static readonly ConcurrentDictionary<nint, ScopedMdnsQuery> Active = new();
    private static long sequence;
    private static readonly Callback Receive = OnResult;
    private readonly Action<AirDropPeerBrowser.Answer> answer;
    private readonly Action<int> error;
    private nint name, request, handle, id;
    private bool started;

    private ScopedMdnsQuery(Action<AirDropPeerBrowser.Answer> answer, Action<int> error) =>
        (this.answer, this.error) = (answer, error);

    internal static ScopedMdnsQuery Start(int index, string owner, ushort type,
        Action<AirDropPeerBrowser.Answer> answer, Action<int> error)
    {
        if (index <= 0) throw new ArgumentOutOfRangeException(nameof(index));
        var query = new ScopedMdnsQuery(answer, error);
        try
        {
            query.id = (nint)Interlocked.Increment(ref sequence);
            query.name = Marshal.StringToHGlobalUni(owner + ".");
            query.handle = Marshal.AllocHGlobal(Marshal.SizeOf<Handle>());
            Marshal.Copy(new byte[Marshal.SizeOf<Handle>()], 0, query.handle, Marshal.SizeOf<Handle>());
            var input = new Request { Version = 1, Name = query.name, Type = type, InterfaceIndex = (uint)index,
                Callback = Marshal.GetFunctionPointerForDelegate(Receive), Context = query.id };
            query.request = Marshal.AllocHGlobal(Marshal.SizeOf<Request>());
            Marshal.StructureToPtr(input, query.request, false);
            if (!Active.TryAdd(query.id, query)) throw new InvalidOperationException("mDNS 查询标识重复。");
            int status = DnsStartMulticastQuery(query.request, query.handle);
            if (status != 0) throw new Win32Exception(status, $"无法在所选接口上查询 {owner}（Windows {status}）。");
            query.started = true;
            return query;
        }
        catch { query.Dispose(); throw; }
    }

    public void Dispose()
    {
        if (started)
        {
            int status = DnsStopMulticastQuery(handle);
            // Windows can still own the pointers if stopping fails.
            if (status != 0) throw new Win32Exception(status, "Windows 无法停止 mDNS 查询。");
            started = false;
        }
        Active.TryRemove(id, out _);
        if (request != 0) { Marshal.FreeHGlobal(request); request = 0; }
        if (handle != 0) { Marshal.FreeHGlobal(handle); handle = 0; }
        if (name != 0) { Marshal.FreeHGlobal(name); name = 0; }
    }

    private static void OnResult(nint context, nint handle, nint resultPointer)
    {
        if (resultPointer == 0) return;
        var result = Marshal.PtrToStructure<Result>(resultPointer);
        try
        {
            if (!Active.TryGetValue(context, out var query)) return;
            if (result.Status != 0)
            {
                if (result.Status is not (9501 or 9003 or 995 or 1223)) query.error(result.Status);
                return;
            }
            VisitRecords(result.Records, query.answer);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (Active.TryGetValue(context, out var query)) query.error(13); // ERROR_INVALID_DATA
        }
        finally { if (result.Records != 0) DnsFree(result.Records, 1); }
    }

    internal static void VisitRecords(nint next, Action<AirDropPeerBrowser.Answer> emit)
    {
        for (int i = 0; next != 0 && i < 128; i++)
        {
            var header = Marshal.PtrToStructure<RecordHeader>(next);
            var data = next + Marshal.SizeOf<RecordHeader>();
            next = header.Next;
            var charset = (header.Flags >> 3) & 3;
            string? ReadName(nint pointer) => pointer == 0 ? null : charset switch
            {
                2 => Marshal.PtrToStringUTF8(pointer), 3 => Marshal.PtrToStringAnsi(pointer),
                _ => Marshal.PtrToStringUni(pointer)
            };
            var owner = ReadName(header.Name);
            if (string.IsNullOrEmpty(owner)) continue;
            var ttl = (header.Flags & 4) != 0 ? 0 : header.Ttl;
            switch (header.Type)
            {
                case AirDropPeerBrowser.Ptr:
                case AirDropPeerBrowser.Srv:
                    if (header.Length < IntPtr.Size + (header.Type == AirDropPeerBrowser.Srv ? 6 : 0)) break;
                    var target = ReadName(Marshal.ReadIntPtr(data));
                    if (!string.IsNullOrEmpty(target))
                        emit(new(owner, header.Type, target,
                            header.Type == AirDropPeerBrowser.Srv ? (ushort)Marshal.ReadInt16(data, IntPtr.Size + 4) : 0, ttl));
                    break;
                case AirDropPeerBrowser.Aaaa:
                    if (header.Length < 16) break;
                    var bytes = new byte[16];
                    Marshal.Copy(data, bytes, 0, 16);
                    emit(new(owner, header.Type, new IPAddress(bytes).ToString(), 0, ttl));
                    break;
                case AirDropPeerBrowser.Txt:
                    if (header.Length < IntPtr.Size) break;
                    int count = Marshal.ReadInt32(data);
                    int slots = (header.Length - IntPtr.Size) / IntPtr.Size;
                    for (int n = 0; n < Math.Min(count, slots) && n < 64; n++)
                    {
                        var txt = ReadName(Marshal.ReadIntPtr(data, IntPtr.Size * (n + 1)));
                        if (txt?.StartsWith("flags=", StringComparison.OrdinalIgnoreCase) == true)
                            emit(new(owner, header.Type, txt[6..], 0, ttl));
                    }
                    break;
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Request
    {
        public uint Version, RefCount;
        public nint Name;
        public ushort Type;
        public ulong Options;
        public uint InterfaceIndex;
        public nint Callback, Context;
        public uint Reserved, Retries;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Handle
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Name;
        public ushort Type;
        public nint Subscription, Params;
        public uint StateLow, StateHigh;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Result
    {
        public uint Version;
        public int Status;
        public ulong Options;
        public nint Records, Reserved;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct RecordHeader
    {
        public nint Next, Name;
        public ushort Type, Length;
        public uint Flags, Ttl, Reserved;
    }
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void Callback(nint context, nint handle, nint result);
    [DllImport("dnsapi", ExactSpelling = true)]
    private static extern int DnsStartMulticastQuery(nint request, nint handle);
    [DllImport("dnsapi", ExactSpelling = true)]
    private static extern int DnsStopMulticastQuery(nint handle);
    [DllImport("dnsapi", ExactSpelling = true)]
    private static extern void DnsFree(nint memory, int freeType);
}
