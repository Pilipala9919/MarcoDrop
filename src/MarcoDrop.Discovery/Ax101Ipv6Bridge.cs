using System.Buffers.Binary;
using System.Runtime.Versioning;
using MarcoDrop.Awdl;

namespace MarcoDrop.Discovery;

internal interface IAx101HostPort : IDisposable
{
    const int MaxPacketBytes = 2288;
    int ReadFromWindows(byte[] storage, int offset);
    bool WriteToWindows(ReadOnlyMemory<byte> packet);
}

/// <summary>IPv6 exchange between one AWDL peer and the dedicated MarcoDrop Windows interface.</summary>
public sealed class Ax101Ipv6Bridge : IAwdlIpv6Port
{
    private readonly IAx101HostPort host;
    private readonly Ax101Traffic traffic;
    private readonly object gate = new();
    private readonly byte[] pending = new byte[IAx101HostPort.MaxPacketBytes];
    private int pendingLength;
    private long queuedAt;
    private bool disposed;

    internal Ax101Ipv6Bridge(IAx101HostPort host, Ax101Traffic traffic) =>
        (this.host, this.traffic) = (host, traffic);

    /// <summary>Create the dedicated adapter for a radio-owned peer. Explicit hardware-host operation.</summary>
    [SupportedOSPlatform("windows")]
    public static Ax101Ipv6Bridge Open(ulong localMac, ulong peerMac)
    {
        var traffic = new Ax101Traffic(localMac, peerMac);
        return new Ax101Ipv6Bridge(WintunHostPort.Open(traffic.LocalAddress), traffic);
    }

    public bool TryForwardToRadio(AwdlLink link, long nowUs)
    {
        ArgumentNullException.ThrowIfNull(link);
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (nowUs < 0) throw new ArgumentOutOfRangeException(nameof(nowUs));
            if (pendingLength != 0 && (nowUs < queuedAt || nowUs - queuedAt >= AwdlPeerClock.MaxElapsedMicroseconds))
                pendingLength = 0;
            if (pendingLength == 0)
            {
                int length = host.ReadFromWindows(pending, 0);
                if (length == 0 || !traffic.Allows(pending.AsSpan(0,length), fromPeer: false)) return false;
                pendingLength = length;
                queuedAt = nowUs;
            }
            if (!link.TrySendIpv6(pending.AsSpan(0,pendingLength), nowUs)) return false;
            pendingLength = 0;
            return true;
        }
    }

    public int DeliverFromRadio(AwdlLink link, ReadOnlyMemory<byte> mpdu, AwdlChannel channel, long nowUs)
    {
        ArgumentNullException.ThrowIfNull(link);
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (!link.TryReceive(mpdu, channel, nowUs, out var packets)) return 0;
            int delivered = 0;
            foreach (var packet in packets)
                if (traffic.Allows(packet.Span, fromPeer: true) && host.WriteToWindows(packet)) delivered++;
            return delivered;
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            pendingLength = 0;
            host.Dispose();
        }
    }
}

internal sealed class Ax101Traffic
{
    internal const ulong MultiPeerSentinelMac = 0x02_ff_ff_ff_ff_feUL;
    internal readonly record struct Selection(ulong Id, ushort Local, ushort Remote, byte[]? RemoteAddress = null);
    // Shared with the discovery controller. This selection belongs to this
    // interface lifetime; a new peer gets a new Ax101Traffic.
    internal Selection Outbound;
    private readonly record struct DnsQuestion(int Port, ushort Id, long Placed);
    private readonly DnsQuestion[] recentDns = new DnsQuestion[8];
    private int nextDns;
    private readonly Dictionary<string, int> receiverHosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ulong localMac;
    internal readonly byte[] LocalAddress;
    internal Ax101MdnsBrowser MdnsBrowser { get; }
    private readonly byte[] peerAddress;
    private readonly bool isMultiPeer;
    private static readonly byte[] Mdns = System.Net.IPAddress.Parse("ff02::fb").GetAddressBytes();
    private static readonly byte[] SolicitedPrefix = System.Net.IPAddress.Parse("ff02::1:ff00:0").GetAddressBytes();

    internal Ax101Traffic(ulong localMac, ulong peerMac)
    {
        if (localMac == peerMac) throw new ArgumentException("The AWDL peer must differ from the local station.");
        this.localMac = localMac;
        LocalAddress = AwdlLink.LinkLocal(localMac);
        peerAddress = AwdlLink.LinkLocal(peerMac);
        isMultiPeer = peerMac == MultiPeerSentinelMac;
        MdnsBrowser = new(this);
    }

    internal bool IsMultiPeer => isMultiPeer;

    internal static bool IsAwdlAddress(ReadOnlySpan<byte> ip) => ip.Length == 16 && ip[0] == 0xfe && ip[1] == 0x80 &&
        ip[2..8].IndexOfAnyExcept((byte)0) < 0 && (ip[8] & 1) == 0 && ip[11] == 0xff && ip[12] == 0xfe;

    internal bool IsValidRemotePeerAddress(ReadOnlySpan<byte> ip) =>
        IsAwdlAddress(ip) && !ip.SequenceEqual(LocalAddress) && !ip.SequenceEqual(AwdlLink.LinkLocal(MultiPeerSentinelMac));

    internal bool AcceptsReceiver(ReadOnlySpan<byte> ip) =>
        isMultiPeer ? IsValidRemotePeerAddress(ip) : ip.SequenceEqual(peerAddress);

    internal void WatchReceiverHost(string name, bool active)
    {
        lock (this)
        {
            int count = receiverHosts.GetValueOrDefault(name);
            if (active) receiverHosts[name] = count + 1;
            else if (count > 1) receiverHosts[name] = count - 1;
            else receiverHosts.Remove(name);
        }
    }

    internal bool TryBuildLocalNeighborAdvertisement(ReadOnlySpan<byte> packet, out byte[] reply)
    {
        reply = [];
        if (packet.Length < 64 || (packet[0] >> 4) != 6 || packet[6] != 58 || packet[7] != 255 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[4..]) != packet.Length - 40 ||
            packet[40] != 135 || packet[41] != 0 || !packet[8..24].SequenceEqual(LocalAddress))
            return false;
        var target = packet.Slice(48, 16);
        if (isMultiPeer ? !IsValidRemotePeerAddress(target) : !target.SequenceEqual(peerAddress))
            return false;
        var destination = packet.Slice(24, 16);
        bool validDest = destination.SequenceEqual(target) ||
            (destination[..13].SequenceEqual(SolicitedPrefix.AsSpan(0, 13)) &&
             destination[13..].SequenceEqual(target[13..]));
        if (!validDest) return false;

        var na = new byte[64];
        na[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(na.AsSpan(4, 2), 24);
        na[6] = 58;
        na[7] = 255;
        target.CopyTo(na.AsSpan(8, 16));
        LocalAddress.CopyTo(na.AsSpan(24, 16));
        na[40] = 136; // Neighbor Advertisement
        na[44] = 0x60; // Solicited | Override
        target.CopyTo(na.AsSpan(48, 16));
        ushort sum = ComputeTransportChecksum(na);
        BinaryPrimitives.WriteUInt16BigEndian(na.AsSpan(42, 2), sum);
        reply = na;
        return true;
    }

    internal int UpgradeOutboundNeighborSolicitation(Span<byte> storage, int length)
    {
        if (length != 64 || storage.Length < 72 || (storage[0] >> 4) != 6 || storage[6] != 58 || storage[7] != 255 ||
            storage[40] != 135 || storage[41] != 0 || !storage.Slice(8, 16).SequenceEqual(LocalAddress))
            return length;
        var upgraded = storage[..72];
        BinaryPrimitives.WriteUInt16BigEndian(upgraded[4..], 32);
        upgraded[42] = 0;
        upgraded[43] = 0;
        upgraded[64] = 1; // Source Link-Layer Address
        upgraded[65] = 1; // 8 bytes
        upgraded[66] = (byte)(localMac >> 40);
        upgraded[67] = (byte)(localMac >> 32);
        upgraded[68] = (byte)(localMac >> 24);
        upgraded[69] = (byte)(localMac >> 16);
        upgraded[70] = (byte)(localMac >> 8);
        upgraded[71] = (byte)localMac;
        ushort sum = ComputeTransportChecksum(upgraded);
        BinaryPrimitives.WriteUInt16BigEndian(upgraded[42..], sum);
        return upgraded.Length;
    }

    internal static bool VerifyTransportChecksum(ReadOnlySpan<byte> packet) =>
        packet.Length >= 48 && (packet[0] >> 4) == 6 &&
        BinaryPrimitives.ReadUInt16BigEndian(packet[4..]) == packet.Length - 40 &&
        (packet[6] != 17 || BinaryPrimitives.ReadUInt16BigEndian(packet[46..]) != 0) &&
        ComputeTransportChecksum(packet) == 0;

    internal static ushort ComputeTransportChecksum(ReadOnlySpan<byte> packet)
    {
        int payloadLen = packet.Length - 40;
        uint acc = 0;
        for (int i = 8; i < 40; i += 2)
            acc += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(i, 2));
        acc += (uint)(payloadLen >> 16) + (uint)(payloadLen & 0xffff);
        acc += packet[6];
        int endEven = 40 + (payloadLen & ~1);
        for (int i = 40; i < endEven; i += 2)
            acc += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(i, 2));
        if ((payloadLen & 1) != 0)
            acc += (uint)(packet[^1] << 8);
        while ((acc >> 16) != 0)
            acc = (acc & 0xffff) + (acc >> 16);
        return (ushort)~acc;
    }

    // Only the receiver, selected outbound socket, DNS-SD and neighbor discovery on this link.
    // The AWDL link itself already validates the radio's source, destination and BSSID.
    internal bool Allows(ReadOnlySpan<byte> packet, bool fromPeer)
    {
        lock (this) return AllowsLocked(packet, fromPeer);
    }

    internal ulong SelectedId(ReadOnlySpan<byte> packet, bool fromPeer)
    {
        if (packet.Length < 60 || packet[6] != 6) return 0;
        lock (this)
        {
            if (Outbound.Id == 0 ||
                BinaryPrimitives.ReadUInt16BigEndian(packet[(fromPeer ? 42 : 40)..]) != Outbound.Local ||
                BinaryPrimitives.ReadUInt16BigEndian(packet[(fromPeer ? 40 : 42)..]) != Outbound.Remote)
                return 0;
            if (Outbound.RemoteAddress is { } expectedPeer)
            {
                var remoteIp = fromPeer ? packet[8..24] : packet[24..40];
                if (!remoteIp.SequenceEqual(expectedPeer)) return 0;
            }
            return Outbound.Id;
        }
    }

    private bool AllowsLocked(ReadOnlySpan<byte> packet, bool fromPeer)
    {
        if (packet.Length is < 40 or > 2288 || packet[0] >> 4 != 6 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[4..]) != packet.Length - 40 || packet[7] == 0) return false;
        ReadOnlySpan<byte> source;
        ReadOnlySpan<byte> target;
        var destination = packet[24..40];
        bool unicast;
        var payload = packet[40..];
        if (isMultiPeer)
        {
            if (fromPeer)
            {
                if (!IsValidRemotePeerAddress(packet[8..24])) return false;
                source = packet[8..24];
                target = LocalAddress;
                unicast = destination.SequenceEqual(target);
            }
            else
            {
                if (!packet[8..24].SequenceEqual(LocalAddress)) return false;
                source = LocalAddress;
                if (destination[0] != 0xff)
                {
                    if (!IsValidRemotePeerAddress(destination)) return false;
                    target = destination;
                    unicast = true;
                }
                else
                {
                    unicast = false;
                    if (packet[6] == 58 && payload.Length >= 24 && payload[0] == 135)
                    {
                        if (!IsValidRemotePeerAddress(payload[8..24])) return false;
                        target = payload[8..24];
                    }
                    else
                    {
                        target = peerAddress;
                    }
                }
            }
        }
        else
        {
            source = fromPeer ? peerAddress : LocalAddress;
            target = fromPeer ? LocalAddress : peerAddress;
            if (!packet[8..24].SequenceEqual(source)) return false;
            unicast = destination.SequenceEqual(target);
        }
        switch (packet[6])
        {
            case 6:
                if (!unicast || payload.Length < 20) return false;
                int headerBytes = (payload[12] >> 4) * 4;
                if (headerBytes < 20 || headerBytes > payload.Length) return false;
                ushort receiverPort = BinaryPrimitives.ReadUInt16BigEndian(payload[(fromPeer ? 2 : 0)..]);
                return receiverPort == AwdlInterfaces.Ax101ReceiverPort ||
                    receiverPort == AwdlInterfaces.Ax101DirectDiscoverPort ||
                    SelectedId(packet, fromPeer) != 0;
            case 17:
                if (payload.Length < 20 || BinaryPrimitives.ReadUInt16BigEndian(payload[4..]) != payload.Length ||
                    (!unicast && !destination.SequenceEqual(Mdns))) return false;
                int from = BinaryPrimitives.ReadUInt16BigEndian(payload);
                int to = BinaryPrimitives.ReadUInt16BigEndian(payload[2..]);
                // Legacy unicast mDNS queries use an ephemeral source port; the reply reverses it.
                // Outbound port-5353 mDNS responses must carry this adapter's own link-local AAAA
                // so Windows Dnscache / browser multicast cache cannot overwrite our AirDrop records.
                if (to == 5353)
                {
                    if (!fromPeer)
                    {
                        if (from >= 1024 && from != 5353 && (payload[10] & 0x80) == 0 &&
                            BinaryPrimitives.ReadUInt16BigEndian(payload[12..]) != 0)
                        {
                            MatchDnsQuestion(from, payload, remember: true);
                            return true;
                        }
                        return from == 5353 && IsLocalAirDropMdnsPayload(payload[8..], LocalAddress);
                    }
                    return true;
                }
                return unicast && from == 5353 && (!fromPeer || (to >= 1024 && (payload[10] & 0x80) != 0 &&
                    MatchDnsQuestion(to, payload, remember: false)));
            case 58:
                if (packet[7] != 255 || payload.Length < 24 || payload[1] != 0) return false;
                if (payload[0] == 136) return unicast && payload[8..24].SequenceEqual(source);
                return payload[0] == 135 && payload[8..24].SequenceEqual(target) &&
                    (unicast || (destination[..13].SequenceEqual(SolicitedPrefix.AsSpan(0, 13)) &&
                    destination[13..].SequenceEqual(target[13..])));
            default:
                return false;
        }
    }

    private bool IsLocalAirDropMdnsPayload(ReadOnlySpan<byte> dns, ReadOnlySpan<byte> localAddress)
    {
        if (dns.Length < 21) return false;
        if ((dns[2] & 0x80) == 0)
        {
            if (ContainsAirDropLabel(dns)) return true;
            // The default DNS client uses 5353 for the AAAA follow-up too. Admit
            // just the single IN/AAAA question requested for this browse's SRV target.
            return receiverHosts.Count != 0 && BinaryPrimitives.ReadUInt16BigEndian(dns[2..]) == 0 &&
                BinaryPrimitives.ReadUInt16BigEndian(dns[4..]) == 1 && dns[6..12].IndexOfAnyExcept((byte)0) < 0 &&
                AirDropPeerBrowser.TryDecodeDnsName(dns, 12, out var host, out int end) &&
                end + 4 == dns.Length && BinaryPrimitives.ReadUInt16BigEndian(dns[end..]) == AirDropPeerBrowser.Aaaa &&
                (BinaryPrimitives.ReadUInt16BigEndian(dns[(end + 2)..]) & 0x7fff) == 1 && receiverHosts.ContainsKey(host);
        }
        return dns[12..].IndexOf(localAddress) >= 0 &&
            (ContainsAirDropLabel(dns) || StartsWithAirDropHostOwner(dns[12..]));
    }

    private static bool StartsWithAirDropHostOwner(ReadOnlySpan<byte> body)
    {
        if (body.Length >= 20 && body[0] == 12 && body[13] == 5 && body[19] == 0 &&
            EqualsAsciiIgnoreCase(body.Slice(14, 5), "local"u8))
        {
            for (int i = 1; i <= 12; i++)
            {
                byte c = body[i];
                bool hex = (c >= (byte)'0' && c <= (byte)'9') ||
                    (c >= (byte)'a' && c <= (byte)'f') ||
                    (c >= (byte)'A' && c <= (byte)'F');
                if (!hex) return false;
            }
            return true;
        }
        return body.Length >= 17 && body[0] == 9 && body[10] == 5 && body[16] == 0 &&
            EqualsAsciiIgnoreCase(body.Slice(1, 9), "marcodrop"u8) &&
            EqualsAsciiIgnoreCase(body.Slice(11, 5), "local"u8);
    }

    private static bool EqualsAsciiIgnoreCase(ReadOnlySpan<byte> a, ReadOnlySpan<byte> lowerExpected)
    {
        if (a.Length != lowerExpected.Length) return false;
        for (int i = 0; i < a.Length; i++)
        {
            byte c = a[i];
            if (c >= (byte)'A' && c <= (byte)'Z') c = (byte)(c + ('a' - 'A'));
            if (c != lowerExpected[i]) return false;
        }
        return true;
    }

    private static bool ContainsAirDropLabel(ReadOnlySpan<byte> dns)
    {
        if (dns.Length < 21) return false;
        ReadOnlySpan<byte> body = dns[12..];
        ReadOnlySpan<byte> airDropLower = "\b_airdrop"u8;
        for (int i = 0; i <= body.Length - airDropLower.Length; i++)
        {
            if (body[i] != 8 || body[i + 1] != (byte)'_') continue;
            bool match = true;
            for (int j = 2; j < airDropLower.Length; j++)
            {
                byte c = body[i + j];
                if (c >= (byte)'A' && c <= (byte)'Z') c = (byte)(c + ('a' - 'A'));
                if (c != airDropLower[j]) { match = false; break; }
            }
            if (match) return true;
        }
        return false;
    }

    private bool MatchDnsQuestion(int port, ReadOnlySpan<byte> udp, bool remember)
    {
        ushort id = BinaryPrimitives.ReadUInt16BigEndian(udp[8..]);
        long now = Environment.TickCount64;
        for (int i = 0; i < recentDns.Length; i++)
        {
            var q = recentDns[i];
            if (q.Port != port || q.Id != id) continue;
            if (remember) recentDns[i] = new(port, id, now);
            return remember || now - q.Placed < 10_000;
        }
        if (!remember) return false;
        recentDns[nextDns] = new(port, id, now);
        nextDns = (nextDns + 1) % recentDns.Length;
        return true;
    }
}
