using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Net;
using Microsoft.Win32.SafeHandles;

namespace MarcoDrop.Discovery;

internal interface IAx101DiscoveryLease : IDisposable
{
    bool Renew();
    IAx101IpDevice? IpDevice => null;
}

/// <summary>One explicit desktop session. Disposing the handle withdraws the request;
/// the driver independently expires a renewal after ten seconds if the UI stalls.</summary>
public sealed class Ax101DiscoveryControl : IDisposable
{
    private readonly Func<IAx101DiscoveryLease?> open;
    private readonly Func<long> now;
    private readonly Func<Ax101Traffic, Ax101HostConnection>? openHost;
    private readonly bool useSessionPool;
    private readonly object dataLock = new();
    private readonly Dictionary<IPAddress, long> recentDiscoveries = new();
    internal const int InboundDiscoverLifetimeMs = 120_000;
    private volatile Ax101HostState data = Ax101HostState.Waiting;
    private CancellationTokenSource? dataCancel;
    private Task dataTask = Task.CompletedTask;
    private IAx101DiscoveryLease? lease;
    private bool requested, disposed;
    private long nextAttempt, acknowledgedAt;

    public bool HasAcknowledgedRequest => lease is not null && now() - acknowledgedAt < 10000;

    public event EventHandler? LinkChanged;
    public Action<string>? DiagnosticLog { get; set; }
    public string? LinkError => data.Error;
    public bool HasPeerProof(ulong token) =>
        data.Binding is { Stage: Ax101LinkStage.Proven } binding && binding.Token == token;
    public Task Shutdown => dataTask;

    [SupportedOSPlatform("windows")]
    public ulong BindingFor(AwdlInterface adapter)
    {
        var state = data;
        if (state.Binding is not { } binding || adapter.Index != state.InterfaceIndex ||
            !AwdlInterfaces.IsAx101(adapter.Id, adapter.Name)) return 0;
        return adapter.Address.GetAddressBytes().AsSpan().SequenceEqual(MarcoDrop.Awdl.AwdlLink.LinkLocal(binding.Local))
            ? binding.Token : 0;
    }

    [SupportedOSPlatform("windows")]
    public IPAddress? PeerAddressFor(AwdlInterface adapter, ulong bindingToken)
    {
        var state = data;
        if (bindingToken == 0 || state.Binding is not { } binding || binding.Token != bindingToken ||
            adapter.Index != state.InterfaceIndex || !adapter.Address.IsIPv6LinkLocal || adapter.Address.ScopeId != adapter.Index ||
            !AwdlInterfaces.IsAx101(adapter.Id, adapter.Name) ||
            !adapter.Address.GetAddressBytes().AsSpan().SequenceEqual(MarcoDrop.Awdl.AwdlLink.LinkLocal(binding.Local))) return null;
        if (binding.Peer == Ax101Traffic.MultiPeerSentinelMac) return null;
        return new IPAddress(MarcoDrop.Awdl.AwdlLink.LinkLocal(binding.Peer), adapter.Index);
    }

    [SupportedOSPlatform("windows")]
    public Action? CaptureRemoteDiscover(AwdlInterface adapter, IPAddress peer)
    {
        lock (dataLock)
        {
            var state = data;
            if (state.Traffic is not { } traffic || state.Binding is not { } binding || BindingFor(adapter) == 0 ||
                !adapter.Address.IsIPv6LinkLocal || adapter.Address.ScopeId != adapter.Index ||
                !peer.IsIPv6LinkLocal || peer.ScopeId != adapter.Index ||
                !traffic.AcceptsReceiver(peer.GetAddressBytes())) return null;
            var address = new IPAddress(peer.GetAddressBytes(), peer.ScopeId);
            // A listener may outlive the binding while the TLS exchange is in flight.
            return () =>
            {
                lock (dataLock)
                {
                    if (!ReferenceEquals(data.Traffic, traffic) || data.Binding?.Token != binding.Token ||
                        data.InterfaceIndex != adapter.Index) return;
                    if (recentDiscoveries.Count >= 16 && !recentDiscoveries.ContainsKey(address))
                        recentDiscoveries.Remove(recentDiscoveries.MinBy(entry => entry.Value).Key);
                    recentDiscoveries[address] = now();
                }
            };
        }
    }

    [SupportedOSPlatform("windows")]
    internal IReadOnlyList<AirDropPeer> MergeDiscoveries(AwdlInterface adapter, ulong token, Ax101Traffic traffic,
        IReadOnlyList<AirDropPeer> advertised)
    {
        var result = advertised.DistinctBy(service => service.Endpoint).ToList();
        var endpoints = result.Select(service => service.Endpoint).ToHashSet();
        lock (dataLock)
        {
            if (token == 0 || !ReferenceEquals(data.Traffic, traffic) || BindingFor(adapter) != token)
                throw new Ax101BindingLostException();
            long oldest = now() - InboundDiscoverLifetimeMs;
            foreach (var entry in recentDiscoveries.OrderByDescending(entry => entry.Value).ToArray())
            {
                if (entry.Value <= oldest) { recentDiscoveries.Remove(entry.Key); continue; }
                var endpoint = new IPEndPoint(entry.Key, AwdlInterfaces.Ax101DirectDiscoverPort);
                if (endpoints.Add(endpoint)) result.Add(new(entry.Key.ToString(), endpoint));
            }
        }
        return result;
    }

    [SupportedOSPlatform("windows")]
    public ReceiverBrowse StartReceiverBrowse(AwdlInterface adapter, ulong bindingToken, string? localInstanceId = null,
        Action<string>? diagnosticLog = null)
    {
        var state = data;
        if (bindingToken == 0 || state.Traffic is not { } traffic || BindingFor(adapter) != bindingToken ||
            state.Binding?.Token != bindingToken || adapter.Address.ScopeId != adapter.Index) throw new Ax101BindingLostException();
        diagnosticLog ??= DiagnosticLog;
        var session = traffic.MdnsBrowser.Start(adapter.Index, diagnosticLog, localInstanceId);
        return new ReceiverBrowse(session, advertised => MergeDiscoveries(adapter, bindingToken, traffic, advertised), diagnosticLog);
    }

    public sealed class ReceiverBrowse : IDisposable
    {
        private readonly Ax101MdnsBrowser.Session session;
        private readonly Func<IReadOnlyList<AirDropPeer>, IReadOnlyList<AirDropPeer>> merge;
        private readonly Action<string>? diagnosticLog;
        private readonly object countsLock = new();
        private (int Mdns, int Inbound)? previous;
        internal ReceiverBrowse(Ax101MdnsBrowser.Session session, Func<IReadOnlyList<AirDropPeer>, IReadOnlyList<AirDropPeer>> merge,
            Action<string>? diagnosticLog) => (this.session, this.merge, this.diagnosticLog) = (session, merge, diagnosticLog);
        public IReadOnlyList<AirDropPeer> Snapshot()
        {
            var mdns = session.Snapshot();
            var result = merge(mdns);
            var counts = (Mdns: mdns.Count, Inbound: result.Count - mdns.Count);
            lock (countsLock)
            {
                if (counts != previous)
                {
                    previous = counts;
                    Ax101MdnsBrowser.Report(diagnosticLog, $"发件发现候选（mDNS {counts.Mdns}，近期入站 Discover 补充 {counts.Inbound}）。");
                }
            }
            return result;
        }
        public void Dispose() => session.Dispose();
    }

    [SupportedOSPlatform("windows")]
    public async Task<IReadOnlyList<AirDropPeer>> BrowseReceiversAsync(AwdlInterface adapter, ulong bindingToken, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var search = StartReceiverBrowse(adapter, bindingToken);
        await Task.Delay(TimeSpan.FromSeconds(12), cancellationToken).ConfigureAwait(false);
        return search.Snapshot();
    }

    [SupportedOSPlatform("windows")]
    public IDisposable OpenOutbound(AwdlInterface adapter, ulong bindingToken, IPEndPoint peerService, int localTcpPort)
    {
        if (localTcpPort is < 1024 or > 65535 || localTcpPort == AwdlInterfaces.Ax101ReceiverPort || peerService.Port == 0)
            throw new ArgumentOutOfRangeException(nameof(localTcpPort));
        var state = data;
        var radio = lease?.IpDevice;
        if (state.Traffic is not { } traffic || radio == null) throw new Ax101BindingLostException();
        lock (traffic)
        {
            if (!ReferenceEquals(data.Traffic, traffic) || BindingFor(adapter) != bindingToken)
                throw new Ax101BindingLostException();
            byte[]? scopedRemoteBytes = null;
            if (traffic.IsMultiPeer)
            {
                if (!peerService.Address.IsIPv6LinkLocal || peerService.Address.ScopeId != adapter.Index)
                    throw new Ax101BindingLostException();
                byte[] candidateBytes = peerService.Address.GetAddressBytes();
                if (!traffic.IsValidRemotePeerAddress(candidateBytes))
                    throw new Ax101BindingLostException();
                scopedRemoteBytes = candidateBytes;
            }
            else if (!peerService.Address.Equals(PeerAddressFor(adapter, bindingToken)))
            {
                throw new Ax101BindingLostException();
            }
            if (traffic.Outbound.Id != 0) throw new InvalidOperationException("上一条发送连接仍在使用此接口。");
            var selection = radio.SelectOutbound(bindingToken, (ushort)localTcpPort, (ushort)peerService.Port);
            traffic.Outbound = new(selection, (ushort)localTcpPort, (ushort)peerService.Port, scopedRemoteBytes);
            return new OutboundConnection(radio, traffic, bindingToken, selection);
        }
    }

    private sealed class OutboundConnection(IAx101IpDevice radio, Ax101Traffic traffic, ulong token, ulong selection) : IDisposable
    {
        public void Dispose()
        {
            lock (traffic)
            {
                if (traffic.Outbound.Id != selection) return;
                traffic.Outbound = default;
                try { radio.ReleaseOutbound(token, selection); }
                catch (Ax101BindingLostException) { }
                catch (ObjectDisposedException) { }
            }
        }
    }

    [SupportedOSPlatform("windows")]
    public Ax101DiscoveryControl() : this(OpenPresent, () => Environment.TickCount64, Ax101IpPump.OpenHost, true) { }

    internal Ax101DiscoveryControl(Func<IAx101DiscoveryLease?> open, Func<long> now,
        Func<Ax101Traffic, Ax101HostConnection>? openHost = null)
        : this(open, now, openHost, false) { }

    private Ax101DiscoveryControl(Func<IAx101DiscoveryLease?> open, Func<long> now,
        Func<Ax101Traffic, Ax101HostConnection>? openHost, bool useSessionPool)
        => (this.open, this.now, this.openHost, this.useSessionPool) = (open, now, openHost, useSessionPool);

    public void SetRequested(bool value)
    {
        if (disposed || requested == value) return;
        requested = value;
        if (value) { nextAttempt = now(); Tick(); }
        else Release();
    }

    public void Tick()
    {
        if (disposed || !requested) return;
        long current = now();
        if (current < nextAttempt) return;
        nextAttempt = current + 2500;
        lease ??= open();
        if (lease is null) return;
        if (!lease.Renew()) { Release(); return; }
        acknowledgedAt = current;
        if (dataCancel == null && lease.IpDevice is { } radio && openHost != null)
            StartData(radio, openHost);
    }

    // Desktop requests/renewals are serialized by its dispatcher. Connection workers
    // may overlap with cancellation, but Wintun adapter ownership cannot overlap.
    private void StartData(IAx101IpDevice radio, Func<Ax101Traffic, Ax101HostConnection> factory)
    {
        var cancel = new CancellationTokenSource();
        lock (dataLock) dataCancel = cancel;
        Task previous = dataTask;
        bool poolEnabled = useSessionPool;
        dataTask = Task.Run(async () =>
        {
            IDisposable? poolOwner = null;
            try
            {
                await previous.ConfigureAwait(false);
                cancel.Token.ThrowIfCancellationRequested();
                Func<Ax101Traffic, Ax101HostConnection> pumpFactory = factory;
                if (poolEnabled && OperatingSystem.IsWindows())
                {
                    var pool = new WintunSessionPool();
                    poolOwner = pool;
                    pumpFactory = pool.OpenOrReuse;
                }
                var pump = new Ax101IpPump(radio, pumpFactory, state => Publish(cancel, state),
                    diagLog: msg => DiagnosticLog?.Invoke(msg));
                await pump.RunAsync(cancel.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
            catch (Exception ex) { Publish(cancel, new(null, 0, $"AX101 IPv6 接口已停止。{ex.Message}")); }
            finally { poolOwner?.Dispose(); }
        });
    }

    private void Publish(CancellationTokenSource owner, Ax101HostState next)
    {
        lock (dataLock)
        {
            if (!ReferenceEquals(owner, dataCancel) || data == next) return;
            if (!ReferenceEquals(data.Traffic, next.Traffic) || data.Binding?.Token != next.Binding?.Token ||
                data.InterfaceIndex != next.InterfaceIndex) recentDiscoveries.Clear();
            data = next;
        }
        LinkChanged?.Invoke(this, EventArgs.Empty);
    }

    private void Release()
    {
        lock (dataLock)
        {
            var old = dataCancel;
            dataCancel = null;
            recentDiscoveries.Clear();
            data = Ax101HostState.Waiting;
            old?.Cancel();
            if (old != null)
                _ = dataTask.ContinueWith(_ => old.Dispose(), CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
        lease?.Dispose();
        lease = null;
    }

    public void Dispose()
    {
        disposed = true; requested = false;
        Release();
    }

    private static readonly Guid interfaceId = new("7ff1c64e-227a-4f6f-98b1-4478534bf0e1");
    private static readonly PropertyKey instanceKey = new(new("78c34fc8-104a-4aca-9ea4-524d52996e57"), 256);
    private static readonly PropertyKey serviceKey = new(new("a45c254e-df1c-4efd-8020-67d146a850e0"), 6);
    private static readonly PropertyKey providerKey = new(new("a8b865dd-2e3d-4094-ad97-e593a70c75d6"), 9);
    private const string target = @"PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11\";

    internal static bool IsTarget(string instance, string service, string? provider = null) =>
        instance.StartsWith(target, StringComparison.OrdinalIgnoreCase) && instance.Length > target.Length &&
        !instance.AsSpan(target.Length).Contains('\\') &&
        (string.Equals(service, "MarcoDropAx101", StringComparison.OrdinalIgnoreCase) ||
         (string.Equals(service, "WUDFRd", StringComparison.OrdinalIgnoreCase) &&
          string.Equals(provider, "MarcoDrop UMDF contributors", StringComparison.OrdinalIgnoreCase)));

    private static string ReadString(uint status, uint type, uint bytes, byte[] value)
    {
        if (status != 0 || type != 0x12 || bytes < 4 || bytes > value.Length || (bytes & 1) != 0 ||
            value[(int)bytes-2] != 0 || value[(int)bytes-1] != 0) return "";
        string text = Encoding.Unicode.GetString(value, 0, (int)bytes - 2);
        return text.Contains('\0') ? "" : text;
    }

    [SupportedOSPlatform("windows")]
    private static IAx101DiscoveryLease? OpenPresent()
    {
        if (CM_Get_Device_Interface_List_SizeW(out uint length, in interfaceId, null, 0) != 0 ||
            length is < 2 or > 32768) return null;
        char[] paths = new char[length];
        if (CM_Get_Device_Interface_ListW(in interfaceId, null, paths, length, 0) != 0) return null;
        string? selected = null;
        byte[] value = new byte[1024];
        foreach (string path in new string(paths).Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            uint size = (uint)value.Length;
            uint result = CM_Get_Device_Interface_PropertyW(path, in instanceKey, out uint type, value, ref size, 0);
            string instance = ReadString(result, type, size, value);
            if (!instance.StartsWith(target, StringComparison.OrdinalIgnoreCase) ||
                CM_Locate_DevNodeW(out uint node, instance, 0) != 0) continue;
            size = (uint)value.Length;
            result = CM_Get_DevNode_PropertyW(node, in serviceKey, out type, value, ref size, 0);
            string service = ReadString(result, type, size, value);
            string? provider = null;
            if (string.Equals(service, "WUDFRd", StringComparison.OrdinalIgnoreCase))
            {
                size = (uint)value.Length;
                result = CM_Get_DevNode_PropertyW(node, in providerKey, out type, value, ref size, 0);
                provider = ReadString(result, type, size, value);
            }
            if (!IsTarget(instance, service, provider)) continue;
            if (selected is not null) return null;
            selected = path;
        }
        if (selected is null) return null;
        // The device interface path is opaque and returned by Configuration Manager.
        SafeFileHandle handle = CreateFileW(selected,0x40000000,3,0,3,0,0);
        if (!handle.IsInvalid) return new NativeLease(handle);
        handle.Dispose();
        return null;
    }

    private sealed class NativeLease(SafeFileHandle handle) : IAx101DiscoveryLease
    {
        public IAx101IpDevice IpDevice { get; } = new Ax101IpDevice(handle);
        // FILE_DEVICE_UNKNOWN, function 0x80a, METHOD_BUFFERED, FILE_WRITE_DATA.
        public bool Renew() => DeviceIoControl(handle,0x0022a028,0,0,0,0,out uint bytes,0) && bytes == 0;
        public void Dispose() => handle.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct PropertyKey(Guid format, uint id)
    {
        private readonly Guid formatId = format;
        private readonly uint propertyId = id;
    }

    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint CM_Locate_DevNodeW(out uint node, string instance, uint flags);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint CM_Get_Device_Interface_List_SizeW(out uint length, in Guid cls, string? instance, uint flags);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint CM_Get_Device_Interface_ListW(in Guid cls, string? instance, [Out] char[] paths, uint length, uint flags);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint CM_Get_Device_Interface_PropertyW(string path, in PropertyKey key, out uint type, [Out] byte[] data, ref uint size, uint flags);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint CM_Get_DevNode_PropertyW(uint node, in PropertyKey key, out uint type, [Out] byte[] data, ref uint size, uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, nint security,
        uint disposition, uint attributes, nint template);
    [DllImport("kernel32.dll", ExactSpelling=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code, nint input, uint inputSize,
        nint output, uint outputSize, out uint returned, nint overlapped);
}
