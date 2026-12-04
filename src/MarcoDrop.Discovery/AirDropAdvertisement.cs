using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace MarcoDrop.Discovery;

/// <summary>A Windows DNS-SD registration paired with a scoped direct mDNS responder on one AWDL interface.</summary>
[SupportedOSPlatform("windows")]
public sealed class AirDropAdvertisement : IAsyncDisposable
{
    // MDNS-5 (owly proven on iOS 26.x): URL (0x001) | MIXED_TYPES (0x008) | DISCOVER_MAYBE (0x080) = 0x089 (137).
    // Clears undocumented upper bits (0x100/0x200) so iOS sharingd uses classic HTTPS /Discover instead of _asquic._udp.
    private const string ReceiverFlags = "137";
    private readonly ServiceInstance? _instance;
    private readonly int _index;
    private readonly DirectMdnsResponder? _directResponder;
    private readonly SemaphoreSlim _stop = new(1, 1);

    private AirDropAdvertisement(ServiceInstance? instance, int index, DirectMdnsResponder? directResponder)
    {
        _instance = instance;
        _index = index;
        _directResponder = directResponder;
    }

    public static Task<AirDropAdvertisement> StartAsync(
        AwdlInterface adapter, string instanceId, int port,
        CancellationToken cancellationToken = default, Action<string>? log = null)
        => StartScopedAsync(adapter, instanceId, port, AwdlInterfaces.FindAvailable, cancellationToken, log);

    internal static async Task<AirDropAdvertisement> StartScopedAsync(AwdlInterface adapter, string instanceId, int port,
        Func<IReadOnlyList<AwdlInterface>> eligible, CancellationToken cancellationToken, Action<string>? log = null)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentException.ThrowIfNullOrWhiteSpace(instanceId);
        if (port is <= 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (instanceId.Length > 63 || instanceId[0] == '-' || instanceId[^1] == '-'
            || !instanceId.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
            throw new ArgumentException("服务实例 ID 必须是单个有效的 DNS 标签。", nameof(instanceId));

        cancellationToken.ThrowIfCancellationRequested();
        var current = eligible().FirstOrDefault(candidate => candidate == adapter)
            ?? throw new InvalidOperationException("专用 AWDL 接口已离线，无法发布接收服务。");

        bool isAx101 = AwdlInterfaces.IsAx101(current.Id, current.Name);
        var serviceName = instanceId + "._airdrop._tcp.local";
        var hostName = isAx101 ? "MarcoDrop.local" :
            IPGlobalProperties.GetIPGlobalProperties().HostName.Split('.')[0] + ".local";

        DirectMdnsResponder? direct = null;
        if (current.Address.IsIPv6LinkLocal)
        {
            direct = DirectMdnsResponder.TryStart(current, instanceId, hostName, checked((ushort)port), ReceiverFlags, isAx101, log);
        }
        ServiceInstance? instance = null;
        if (!isAx101)
        {
            instance = NativeDns.DnsServiceConstructInstance(serviceName, hostName,
                0, current.Address.GetAddressBytes(), (ushort)port, 0, 0, 1, ["flags"], [ReceiverFlags]);
            if (instance.IsInvalid)
            {
                if (direct is not null) await direct.DisposeAsync().ConfigureAwait(false);
                throw new InvalidOperationException("Windows 无法创建 DNS-SD 服务实例。");
            }
        }
        var advertisement = new AirDropAdvertisement(instance, current.Index, direct);
        try
        {
            if (instance is not null)
                await advertisement.ChangeRegistrationAsync(true).ConfigureAwait(false);
        }
        catch
        {
            if (direct is not null) await direct.DisposeAsync().ConfigureAwait(false);
            instance?.Dispose();
            throw;
        }

        if (cancellationToken.IsCancellationRequested)
        {
            await advertisement.DisposeAsync().ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
        }
        return advertisement;
    }

    public void SetPeer(IPAddress? peerAddress) => _directResponder?.SetPeer(peerAddress);

    public void SetTransferBusy(bool busy) => _directResponder?.SetTransferBusy(busy);

    public void NotePeerDiscovered() => _directResponder?.NotePeerDiscovered();

    public void AnnounceNow(IPAddress? peerAddress = null)
    {
        if (peerAddress is not null) _directResponder?.SetPeer(peerAddress);
        _directResponder?.TriggerBurst();
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_directResponder is not null) await _directResponder.DisposeAsync().ConfigureAwait(false);
            if (_instance is null || _instance.IsClosed) return;
            await ChangeRegistrationAsync(false).ConfigureAwait(false);
            _instance.Dispose();
        }
        finally
        {
            _stop.Release();
        }
    }

    internal static byte[] BuildServiceResponse(
        string instanceId, string hostName, IPAddress address, ushort port, string flags, bool alive)
    {
        uint serviceTtl = alive ? 4500u : 0u;
        uint hostTtl = alive ? 120u : 0u;
        const ushort classIn = 0x0001;
        const ushort classFlush = 0x8001;
        const ushort typePtr = 12, typeTxt = 16, typeAaaa = 28, typeSrv = 33, typeNsec = 47;

        const string serviceType = "_airdrop._tcp.local";
        string instanceName = instanceId + "." + serviceType;
        string normalizedHost = hostName.TrimEnd('.');
        byte[] serviceBytes = EncodeDnsName(serviceType);
        byte[] instanceBytes = EncodeDnsName(instanceName);
        byte[] hostBytes = EncodeDnsName(normalizedHost);
        byte[] txtBytes = Encoding.UTF8.GetBytes("flags=" + flags);
        byte[] addrBytes = new byte[16];
        if (!address.TryWriteBytes(addrBytes, out int written) || written != 16)
            throw new ArgumentException("IPv6 address required for AirDrop mDNS AAAA record.", nameof(address));

        // NSEC bitmap window 0 covering types 28 (AAAA) and 47 (NSEC), declaring no IPv4 A record exists.
        ReadOnlySpan<byte> nsecTypes = [0, 6, 0, 0, 0, 0x08, 0, 0x01];

        using var ms = new MemoryStream(256);
        Span<byte> hdr = stackalloc byte[12];
        hdr.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], 0x8400); // Authoritative response
        BinaryPrimitives.WriteUInt16BigEndian(hdr[6..8], 4);      // 4 answer records (PTR, SRV, TXT, AAAA)
        BinaryPrimitives.WriteUInt16BigEndian(hdr[10..12], (ushort)(alive ? 1 : 0)); // 1 additional uncompressed NSEC when alive
        ms.Write(hdr);

        void WriteRecordHeader(byte[] owner, ushort rtype, ushort rclass, uint ttl, int rdataLen)
        {
            ms.Write(owner);
            Span<byte> fixedFields = stackalloc byte[10];
            BinaryPrimitives.WriteUInt16BigEndian(fixedFields[0..2], rtype);
            BinaryPrimitives.WriteUInt16BigEndian(fixedFields[2..4], rclass);
            BinaryPrimitives.WriteUInt32BigEndian(fixedFields[4..8], ttl);
            BinaryPrimitives.WriteUInt16BigEndian(fixedFields[8..10], checked((ushort)rdataLen));
            ms.Write(fixedFields);
        }

        // 1. PTR _airdrop._tcp.local -> <instance>._airdrop._tcp.local
        WriteRecordHeader(serviceBytes, typePtr, classIn, serviceTtl, instanceBytes.Length);
        ms.Write(instanceBytes);

        // 2. SRV 0 0 <port> <host>
        WriteRecordHeader(instanceBytes, typeSrv, classFlush, hostTtl, 6 + hostBytes.Length);
        Span<byte> srvFields = stackalloc byte[6];
        srvFields.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(srvFields[4..6], port);
        ms.Write(srvFields);
        ms.Write(hostBytes);

        // 3. TXT flags=<ReceiverFlags>
        WriteRecordHeader(instanceBytes, typeTxt, classFlush, serviceTtl, 1 + txtBytes.Length);
        ms.WriteByte(checked((byte)txtBytes.Length));
        ms.Write(txtBytes);

        // 4. AAAA <link-local IPv6>
        WriteRecordHeader(hostBytes, typeAaaa, classFlush, hostTtl, addrBytes.Length);
        ms.Write(addrBytes);

        // 5. Additional NSEC <host> -> (AAAA, NSEC) with uncompressed Next Domain Name per RFC 4034 §4.1.1 / Apple DNSCommon.c
        if (alive)
        {
            WriteRecordHeader(hostBytes, typeNsec, classFlush, hostTtl, hostBytes.Length + nsecTypes.Length);
            ms.Write(hostBytes);
            ms.Write(nsecTypes);
        }

        return ms.ToArray();
    }

    internal static byte[] BuildPtrQueryResponse(
        string instanceId, string hostName, IPAddress address, ushort port, string flags)
    {
        byte[] packet = BuildServiceResponse(instanceId, hostName, address, port, flags, alive: true);
        // RFC 6762 §6 / owly Service::answer: PTR in Answer (1), SRV + TXT + AAAA + NSEC in Additional (4)
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), 4);
        return packet;
    }

    internal static byte[] BuildHostResponse(
        string hostName, IPAddress address, bool alive, ushort queryId = 0, bool negativePrimary = false)
    {
        uint hostTtl = alive ? 120u : 0u;
        const ushort classFlush = 0x8001;
        const ushort typeAaaa = 28, typeNsec = 47;

        string normalizedHost = hostName.TrimEnd('.');
        byte[] hostBytes = EncodeDnsName(normalizedHost);
        byte[] addrBytes = new byte[16];
        if (!address.TryWriteBytes(addrBytes, out int written) || written != 16)
            throw new ArgumentException("IPv6 address required for AirDrop mDNS AAAA record.", nameof(address));

        ReadOnlySpan<byte> nsecTypes = [0, 6, 0, 0, 0, 0x08, 0, 0x01];

        using var ms = new MemoryStream(160);
        Span<byte> hdr = stackalloc byte[12];
        hdr.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], queryId);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], 0x8400);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[6..8], 1);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[10..12], (ushort)(alive ? 1 : 0));
        ms.Write(hdr);

        void WriteRecordHeader(byte[] owner, ushort rtype, ushort rclass, uint ttl, int rdataLen)
        {
            ms.Write(owner);
            Span<byte> fixedFields = stackalloc byte[10];
            BinaryPrimitives.WriteUInt16BigEndian(fixedFields[0..2], rtype);
            BinaryPrimitives.WriteUInt16BigEndian(fixedFields[2..4], rclass);
            BinaryPrimitives.WriteUInt32BigEndian(fixedFields[4..8], ttl);
            BinaryPrimitives.WriteUInt16BigEndian(fixedFields[8..10], checked((ushort)rdataLen));
            ms.Write(fixedFields);
        }

        if (negativePrimary && alive)
        {
            // Direct negative answer for QTYPE=A/HTTPS: uncompressed NSEC in Answer, AAAA in Additional
            WriteRecordHeader(hostBytes, typeNsec, classFlush, hostTtl, hostBytes.Length + nsecTypes.Length);
            ms.Write(hostBytes);
            ms.Write(nsecTypes);

            WriteRecordHeader(hostBytes, typeAaaa, classFlush, hostTtl, addrBytes.Length);
            ms.Write(addrBytes);
        }
        else
        {
            WriteRecordHeader(hostBytes, typeAaaa, classFlush, hostTtl, addrBytes.Length);
            ms.Write(addrBytes);

            if (alive)
            {
                WriteRecordHeader(hostBytes, typeNsec, classFlush, hostTtl, hostBytes.Length + nsecTypes.Length);
                ms.Write(hostBytes);
                ms.Write(nsecTypes);
            }
        }

        return ms.ToArray();
    }

    internal static bool TryMatchQuery(ReadOnlySpan<byte> packet, IReadOnlySet<string> targetNames, out string matchedNames) =>
        TryInspectQuery(packet, targetNames, out matchedNames, out _);

    internal static bool TryInspectQuery(
        ReadOnlySpan<byte> packet, IReadOnlySet<string> targetNames, out string matchedNames, out string decodedSummary) =>
        TryInspectQuery(packet, targetNames, out matchedNames, out decodedSummary, out _);

    internal static bool TryInspectQuery(
        ReadOnlySpan<byte> packet, IReadOnlySet<string> targetNames,
        out string matchedNames, out string decodedSummary, out bool wantsUnicast) =>
        TryInspectQuery(packet, targetNames, out matchedNames, out decodedSummary, out wantsUnicast, out _);

    internal static bool TryInspectQuery(
        ReadOnlySpan<byte> packet, IReadOnlySet<string> targetNames,
        out string matchedNames, out string decodedSummary, out bool wantsUnicast, out bool negativeHostQuery)
    {
        matchedNames = "";
        decodedSummary = "";
        wantsUnicast = false;
        negativeHostQuery = false;
        if (packet.Length < 12) return false;
        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        if ((flags & 0x8000) != 0) return false; // Ignore responses
        ushort questions = BinaryPrimitives.ReadUInt16BigEndian(packet[4..6]);
        if (questions == 0 || questions > 32) return false;

        int offset = 12;
        List<string>? matches = null;
        List<string>? seen = null;
        bool sawHostAaaa = false;
        bool sawHostNonAaaa = false;
        for (int i = 0; i < questions; i++)
        {
            if (!AirDropPeerBrowser.TryDecodeDnsName(packet, offset, out string name, out int afterName) || afterName + 4 > packet.Length)
                break;
            ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(afterName, 2));
            ushort qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(afterName + 2, 2));
            offset = afterName + 4;
            string lower = name.TrimEnd('.').ToLowerInvariant();
            if (seen is null) seen = new List<string>(4);
            if (seen.Count < 6) seen.Add($"{lower}/{FormatQType(qtype)}");
            if (targetNames.Contains(lower))
            {
                if ((qclass & 0x8000) != 0) wantsUnicast = true;
                if (!lower.Contains("_airdrop._tcp.local", StringComparison.Ordinal) &&
                    !lower.Contains("_services._dns-sd._udp.local", StringComparison.Ordinal))
                {
                    if (qtype is 28 or 255) sawHostAaaa = true;
                    else sawHostNonAaaa = true;
                }
                matches ??= new List<string>(2);
                if (!matches.Contains(lower)) matches.Add(lower);
            }
        }
        if (seen is null || seen.Count == 0) return false;
        decodedSummary = string.Join(", ", seen);
        if (matches is null || matches.Count == 0) return false;
        negativeHostQuery = sawHostNonAaaa && !sawHostAaaa;
        matchedNames = string.Join(", ", matches);
        return true;
    }

    private static string FormatQType(ushort qtype) => qtype switch
    {
        1 => "A",
        12 => "PTR",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        47 => "NSEC",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => qtype.ToString()
    };

    private static byte[] EncodeDnsName(string name)
    {
        using var ms = new MemoryStream(name.Length + 2);
        foreach (string label in name.TrimEnd('.').Split('.'))
        {
            byte[] raw = Encoding.UTF8.GetBytes(label);
            if (raw.Length is 0 or > 63) throw new ArgumentException($"Invalid DNS label '{label}'.", nameof(name));
            ms.WriteByte((byte)raw.Length);
            ms.Write(raw);
        }
        ms.WriteByte(0);
        return ms.ToArray();
    }

    private async Task ChangeRegistrationAsync(bool register)
    {
        if (_instance is null) return;
        var completion = new TaskCompletionSource<uint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var context = GCHandle.Alloc(completion);
        var request = Marshal.AllocHGlobal(Marshal.SizeOf<NativeDns.Request>());
        try
        {
            var data = new NativeDns.Request
            {
                Version = 1,
                InterfaceIndex = checked((uint)_index),
                ServiceInstance = _instance.DangerousGetHandle(),
                Callback = Marshal.GetFunctionPointerForDelegate(NativeDns.Completion),
                Context = GCHandle.ToIntPtr(context)
            };
            Marshal.StructureToPtr(data, request, false);
            // A canceled native registration need not call our callback. Let it
            // finish normally, then handle managed cancellation by deregistering.
            uint status = register
                ? NativeDns.DnsServiceRegister(request, 0)
                : NativeDns.DnsServiceDeRegister(request, 0);
            if (status == NativeDns.DnsRequestPending)
            {
                status = await completion.Task.ConfigureAwait(false);
            }
            if (status != 0)
            {
                var reason = new Win32Exception((int)status).Message;
                throw new Win32Exception((int)status, $"Windows DNS-SD 操作失败（{status}）：{reason}");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(request);
            context.Free();
            GC.KeepAlive(_instance);
        }
    }

    private sealed class DirectMdnsResponder : IAsyncDisposable
    {
        private static readonly IPAddress MdnsGroup = IPAddress.Parse("ff02::fb");
        private readonly Socket _socket;
        private readonly IPEndPoint _multicastTarget;
        private readonly byte[] _alivePacket;
        private readonly byte[] _ptrReplyPacket;
        private readonly byte[] _hostAlivePacket;
        private readonly byte[] _hostNegativePacket;
        private readonly byte[] _instHostAlivePacket;
        private readonly byte[] _instHostNegativePacket;
        private readonly byte[] _goodbyePacket;
        private readonly string _hostNameLower;
        private readonly string _instHostLower;
        private readonly HashSet<string> _targetNames;
        private readonly int _index;
        private readonly IPAddress _localUnscoped;
        private readonly bool _fixedSingleChannel;
        private readonly Action<string>? _log;
        private readonly CancellationTokenSource _stop = new();
        private readonly SemaphoreSlim _wakeSignal = new(0, 1);
        private readonly Task _sendTask;
        private readonly Task _recvTask;
        private readonly object _sendLock = new();
        private IPEndPoint? _peerTarget;
        private long _lastMulticastTicks;
        private long _lastUnicastTicks;
        private long _quietBurstUntilTicks;
        private int _burstRequested = 1;
        private int _transferBusy;
        private int _loggedQueries;
        private int _loggedUnmatchedQueries;
        private int _loggedSendErrors;

        private DirectMdnsResponder(
            Socket socket, int index, IPAddress localUnscoped, bool fixedSingleChannel,
            byte[] alivePacket, byte[] ptrReplyPacket,
            byte[] hostAlivePacket, byte[] hostNegativePacket,
            byte[] instHostAlivePacket, byte[] instHostNegativePacket,
            byte[] goodbyePacket, string hostNameLower, string instHostLower,
            HashSet<string> targetNames, Action<string>? log)
        {
            _socket = socket;
            _index = index;
            _localUnscoped = localUnscoped;
            _fixedSingleChannel = fixedSingleChannel;
            _multicastTarget = new IPEndPoint(new IPAddress(MdnsGroup.GetAddressBytes(), index), 5353);
            _alivePacket = alivePacket;
            _ptrReplyPacket = ptrReplyPacket;
            _hostAlivePacket = hostAlivePacket;
            _hostNegativePacket = hostNegativePacket;
            _instHostAlivePacket = instHostAlivePacket;
            _instHostNegativePacket = instHostNegativePacket;
            _goodbyePacket = goodbyePacket;
            _hostNameLower = hostNameLower;
            _instHostLower = instHostLower;
            _targetNames = targetNames;
            _log = log;
            _sendTask = Task.Run(() => PeriodicAnnounceAsync(_stop.Token));
            _recvTask = Task.Run(() => ListenQueriesAsync(_socket, _stop.Token));
        }

        internal static DirectMdnsResponder? TryStart(
            AwdlInterface adapter, string instanceId, string hostName, ushort port,
            string flags, bool strict, Action<string>? log)
        {
            string instHost = instanceId + ".local";
            byte[] alivePacket = BuildServiceResponse(instanceId, hostName, adapter.Address, port, flags, alive: true);
            byte[] ptrReplyPacket = BuildPtrQueryResponse(instanceId, hostName, adapter.Address, port, flags);
            byte[] hostAlivePacket = BuildHostResponse(hostName, adapter.Address, alive: true, negativePrimary: false);
            byte[] hostNegativePacket = BuildHostResponse(hostName, adapter.Address, alive: true, negativePrimary: true);
            byte[] instHostAlivePacket = BuildHostResponse(instHost, adapter.Address, alive: true, negativePrimary: false);
            byte[] instHostNegativePacket = BuildHostResponse(instHost, adapter.Address, alive: true, negativePrimary: true);
            byte[] goodbyePacket = BuildServiceResponse(instanceId, hostName, adapter.Address, port, flags, alive: false);
            string hostNameLower = hostName.TrimEnd('.').ToLowerInvariant();
            string instHostLower = instHost.ToLowerInvariant();
            byte[] rawAddr = adapter.Address.GetAddressBytes();
            var scopedLocal = new IPAddress(rawAddr, adapter.Index);
            var localUnscoped = new IPAddress(rawAddr);
            var targetNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "_airdrop._tcp.local",
                "_services._dns-sd._udp.local",
                (instanceId + "._airdrop._tcp.local").ToLowerInvariant(),
                hostNameLower,
                "marcodrop.local",
                instHostLower
            };

            Socket? socket = null;
            try
            {
                socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp)
                {
                    ExclusiveAddressUse = false,
                    DualMode = false,
                    MulticastLoopback = false
                };
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                socket.Bind(new IPEndPoint(IPAddress.IPv6Any, 5353));
                socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership,
                    new IPv6MulticastOption(MdnsGroup, adapter.Index));
                socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface, adapter.Index);
                socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, 255);
                socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.HopLimit, 255);
                try
                {
                    socket.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)31, IPAddress.HostToNetworkOrder(adapter.Index));
                }
                catch (SocketException) { }

                try { log?.Invoke($"直连 mDNS 响应器已启动（[::]:5353 / if={adapter.Index}, {scopedLocal} -> ff02::fb:5353, host={hostName}, port={port}, flags={flags}）"); } catch { }
                return new DirectMdnsResponder(socket, adapter.Index, localUnscoped, strict,
                    alivePacket, ptrReplyPacket, hostAlivePacket, hostNegativePacket,
                    instHostAlivePacket, instHostNegativePacket, goodbyePacket,
                    hostNameLower, instHostLower, targetNames, log);
            }
            catch (SocketException) when (!strict)
            {
                socket?.Dispose();
                return null;
            }
            catch (Win32Exception) when (!strict)
            {
                socket?.Dispose();
                return null;
            }
            catch
            {
                socket?.Dispose();
                throw;
            }
        }

        private void SendPacket(byte[] packet, IPEndPoint? destination = null, int minGapMs = 100)
        {
            lock (_sendLock)
            {
                long now = Environment.TickCount64;
                ref long lastTicks = ref (destination is not null ? ref _lastUnicastTicks : ref _lastMulticastTicks);
                if (minGapMs > 0 && lastTicks != 0 && now - lastTicks < minGapMs) return;
                try
                {
                    _socket.SendTo(packet, destination ?? _multicastTarget);
                    lastTicks = now;
                }
                catch (SocketException ex)
                {
                    if (Interlocked.Increment(ref _loggedSendErrors) <= 4)
                    {
                        try { _log?.Invoke($"直连 mDNS 发送失败（{(destination ?? _multicastTarget)}: {ex.SocketErrorCode}）"); } catch { }
                    }
                }
                catch (ObjectDisposedException) { }
            }
        }

        internal void SetPeer(IPAddress? peerAddress)
        {
            if (peerAddress is not null && peerAddress.IsIPv6LinkLocal)
            {
                var scoped = new IPAddress(peerAddress.GetAddressBytes(), _index);
                Volatile.Write(ref _peerTarget, new IPEndPoint(scoped, 5353));
            }
            else
            {
                Volatile.Write(ref _peerTarget, null);
            }
        }

        internal void SetTransferBusy(bool busy) => Volatile.Write(ref _transferBusy, busy ? 1 : 0);

        internal void NotePeerDiscovered() =>
            Volatile.Write(ref _quietBurstUntilTicks, Environment.TickCount64 + 45_000);

        private async Task SendBurstRoundAsync(CancellationToken token)
        {
            SendPacket(_alivePacket, minGapMs: 0);
            await Task.Delay(150, token).ConfigureAwait(false);
            SendPacket(_alivePacket, minGapMs: 0);
        }

        internal void TriggerBurst()
        {
            if (_stop.IsCancellationRequested) return;
            Volatile.Write(ref _burstRequested, 1);
            try
            {
                if (_wakeSignal.CurrentCount == 0) _wakeSignal.Release();
            }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private async Task PeriodicAnnounceAsync(CancellationToken token)
        {
            try
            {
                if (_fixedSingleChannel)
                {
                    while (!token.IsCancellationRequested)
                    {
                        if (Volatile.Read(ref _transferBusy) != 0)
                        {
                            await _wakeSignal.WaitAsync(250, token).ConfigureAwait(false);
                            continue;
                        }
                        if (Environment.TickCount64 < Volatile.Read(ref _quietBurstUntilTicks))
                        {
                            // Peer already completed /Discover and is selecting MarcoDrop to send /Ask + /Upload.
                            // Keep unsolicited 16-packet bursts quiet so the 5 GHz TX ring stays clear for TCP;
                            // ListenQueriesAsync still answers any explicit marcodrop.local / _airdrop query immediately.
                            _ = Interlocked.Exchange(ref _burstRequested, 0);
                            await _wakeSignal.WaitAsync(1000, token).ConfigureAwait(false);
                            continue;
                        }
                        bool hasPeer = Volatile.Read(ref _peerTarget) is not null;
                        bool burstWanted = Interlocked.Exchange(ref _burstRequested, 0) != 0;
                        if (hasPeer || burstWanted)
                        {
                            // Cover all 16 AWDL slots of one 1.048 s cycle (16 x 64 ms = 1.024 s) via ff02::fb multicast,
                            // then pause 3 s (owly pause=3s) so the TX ring stays clear for TCP /Discover.
                            for (int i = 0; i < 16 && !token.IsCancellationRequested &&
                                Volatile.Read(ref _transferBusy) == 0 &&
                                Environment.TickCount64 >= Volatile.Read(ref _quietBurstUntilTicks); i++)
                            {
                                SendPacket(_alivePacket, minGapMs: 0);
                                await Task.Delay(64, token).ConfigureAwait(false);
                            }
                            if (Volatile.Read(ref _transferBusy) == 0 && Interlocked.Exchange(ref _burstRequested, 0) == 0)
                                await _wakeSignal.WaitAsync(3000, token).ConfigureAwait(false);
                        }
                        else
                        {
                            SendPacket(_alivePacket, minGapMs: 0);
                            await _wakeSignal.WaitAsync(320, token).ConfigureAwait(false);
                        }
                    }
                    return;
                }

                await SendBurstRoundAsync(token).ConfigureAwait(false);
                while (!token.IsCancellationRequested)
                {
                    await _wakeSignal.WaitAsync(450, token).ConfigureAwait(false);
                    _ = Interlocked.Exchange(ref _burstRequested, 0);
                    await SendBurstRoundAsync(token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
            catch (ObjectDisposedException) { }
        }

        private async Task ListenQueriesAsync(Socket socket, CancellationToken token)
        {
            byte[] buffer = new byte[4096];
            var anyRemote = new IPEndPoint(IPAddress.IPv6Any, 0);
            try
            {
                while (!token.IsCancellationRequested)
                {
                    SocketReceiveFromResult result;
                    try
                    {
                        result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, anyRemote, token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
                    catch (SocketException) { continue; }
                    catch (ObjectDisposedException) { break; }

                    if (result.RemoteEndPoint is not IPEndPoint remote) continue;
                    HandleQueryDatagram(buffer, result.ReceivedBytes, remote);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        }

        private void HandleQueryDatagram(byte[] buffer, int receivedBytes, IPEndPoint remote)
        {
            if (!remote.Address.IsIPv6LinkLocal || (remote.Address.ScopeId != _index && remote.Address.ScopeId != 0)) return;
            var remoteUnscoped = new IPAddress(remote.Address.GetAddressBytes());
            if (remoteUnscoped.Equals(_localUnscoped)) return;
            bool matchedQuery = TryInspectQuery(
                buffer.AsSpan(0, receivedBytes), _targetNames,
                out string matched, out string summary, out bool wantsUnicast, out bool negativeHostQuery);
            if (matchedQuery)
            {
                if (Interlocked.Increment(ref _loggedQueries) <= 32)
                {
                    try { _log?.Invoke($"收到对端 mDNS 查询（{remote.Address}:{remote.Port} -> {summary}, match={matched}, QU={wantsUnicast}）"); } catch { }
                }
                SetPeer(remoteUnscoped);
                var replyTarget = remote.Address.ScopeId == _index
                    ? remote
                    : new IPEndPoint(new IPAddress(remoteUnscoped.GetAddressBytes(), _index), remote.Port);
                bool pureHostQuery = !matched.Contains("_airdrop._tcp.local", StringComparison.Ordinal) &&
                    !matched.Contains("_services._dns-sd._udp.local", StringComparison.Ordinal);
                bool asksInstHost = matched.Contains(_instHostLower, StringComparison.Ordinal) &&
                    _instHostLower != _hostNameLower;
                byte[] primaryPacket = !pureHostQuery
                    ? _ptrReplyPacket
                    : (asksInstHost
                        ? (negativeHostQuery ? _instHostNegativePacket : _instHostAlivePacket)
                        : (negativeHostQuery ? _hostNegativePacket : _hostAlivePacket));

                // RFC 6762 §6.7 & §15 + Apple mDNSResponder: send unicast ONLY when QU=true or legacy port != 5353;
                // standard QM queries on port 5353 must be answered via ff02::fb multicast so mDNSResponder accepts them.
                if (remote.Port != 5353 && receivedBytes >= 2)
                {
                    byte[] legacyReply = (byte[])primaryPacket.Clone();
                    legacyReply[0] = buffer[0];
                    legacyReply[1] = buffer[1];
                    SendPacket(legacyReply, replyTarget, minGapMs: 0);
                }
                else if (wantsUnicast)
                {
                    SendPacket(primaryPacket, replyTarget, minGapMs: 0);
                }
                SendPacket(primaryPacket, minGapMs: 0);
                if (!pureHostQuery && Environment.TickCount64 >= Volatile.Read(ref _quietBurstUntilTicks))
                {
                    TriggerBurst();
                }
                _ = Task.Run(async () =>
                {
                    var token = _stop.Token;
                    try
                    {
                        await Task.Delay(24, token).ConfigureAwait(false);
                        if (wantsUnicast && remote.Port == 5353)
                            SendPacket(primaryPacket, replyTarget, minGapMs: 0);
                        SendPacket(primaryPacket, minGapMs: 0);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                    catch (ObjectDisposedException) { }
                });
            }
            else if (receivedBytes >= 12 && (buffer[2] & 0x80) == 0)
            {
                if (Interlocked.Increment(ref _loggedUnmatchedQueries) <= 8)
                {
                    string qText = string.IsNullOrEmpty(summary) ? "unparsed" : summary;
                    try { _log?.Invoke($"收到非匹配对端 mDNS 包（{remote.Address}:{remote.Port}, {receivedBytes}B: {qText}）"); } catch { }
                }
                if (Volatile.Read(ref _transferBusy) == 0 &&
                    Environment.TickCount64 >= Volatile.Read(ref _quietBurstUntilTicks))
                {
                    SendPacket(_alivePacket, minGapMs: 50);
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync().ConfigureAwait(false);
            SendPacket(_goodbyePacket, minGapMs: 0);
            try { _socket.Close(); } catch { }
            try { await Task.WhenAll(_sendTask, _recvTask).ConfigureAwait(false); } catch { }
            _socket.Dispose();
            _wakeSignal.Dispose();
            _stop.Dispose();
        }
    }
}

internal sealed class ServiceInstance : SafeHandleZeroOrMinusOneIsInvalid
{
    public ServiceInstance() : base(true) { }
    protected override bool ReleaseHandle()
    {
        NativeDns.DnsServiceFreeInstance(handle);
        return true;
    }
}

internal static class NativeDns
{
    internal const uint DnsRequestPending = 9506;
    [StructLayout(LayoutKind.Sequential)]
    internal struct Request
    {
        internal uint Version, InterfaceIndex;
        internal nint ServiceInstance, Callback, Context, Credentials;
        internal int UnicastEnabled;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    internal delegate void RegisterCompletion(uint status, nint context, nint instance);
    internal static readonly RegisterCompletion Completion = (status, context, instance) =>
    {
        // Windows hands the application a separately allocated copy for each callback.
        if (instance != 0) DnsServiceFreeInstance(instance);
        var completion = (TaskCompletionSource<uint>)GCHandle.FromIntPtr(context).Target!;
        completion.TrySetResult(status);
    };

    [DllImport("dnsapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern ServiceInstance DnsServiceConstructInstance(string name, string host,
        nint ip4, byte[] ip6, ushort port, ushort priority, ushort weight, uint propertyCount,
        [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] keys,
        [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] values);

    [DllImport("dnsapi.dll", ExactSpelling = true)]
    internal static extern uint DnsServiceRegister(nint request, nint cancel);
    [DllImport("dnsapi.dll", ExactSpelling = true)]
    internal static extern uint DnsServiceDeRegister(nint request, nint cancel);
    [DllImport("dnsapi.dll", ExactSpelling = true)]
    internal static extern void DnsServiceFreeInstance(nint instance);
}
