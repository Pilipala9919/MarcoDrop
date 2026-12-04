using System.Buffers.Binary;

namespace MarcoDrop.Awdl;

public readonly record struct AwdlTuneConfirmation(AwdlChannel Channel, long CompletedAtUs);

/// <summary>One radio generation, exclusively owned by the link, using one monotonic clock in microseconds.</summary>
public interface IAwdlLinkRadio
{
    /// <summary>Whether the device can currently use this exact primary channel and operating class for TX.</summary>
    bool Supports(AwdlChannel channel);
    /// <summary>Return the applied channel and completion time only after the radio has confirmed the change.</summary>
    bool TryTune(AwdlChannel requested, long nowUs, out AwdlTuneConfirmation confirmation);
    /// <summary>Accept only on the packet's channel and before its deadline, even if hardware queues the frame.</summary>
    bool TrySend(AwdlLinkTransmission packet);
}

/// <summary>A link-produced 802.11 AWDL IPv6 data frame without FCS, ready for the selected radio.</summary>
public sealed class AwdlLinkTransmission
{
    internal AwdlLinkTransmission(byte[] frame, AwdlChannel channel, long validUntilUs)
        => (Frame, Channel, ValidUntilUs) = (frame, channel, validUntilUs);
    public ReadOnlyMemory<byte> Frame { get; }
    public AwdlChannel Channel { get; }
    public long ValidUntilUs { get; }
}

public enum AwdlLinkState { Unconfirmed, Discovery, PeerWindow, OutOfOrder }

/// <summary>Single-peer, serialized data link following a synchronized peer's advertised slots.
/// Supply MPDUs after FCS verification, without radiotap, FCS or capture padding. Create a new
/// link if the radio resets or changes owners. Election and action advertisement belong to the
/// control plane.</summary>
public sealed class AwdlLink
{
    public const ulong Bssid = 0x002500ff9473;
    private const ulong Broadcast = 0xffffffffffff;
    private const int DataPrefixLength = 16;
    private const long Tu = 1024;
    private readonly ulong localMac, peerMac;
    private readonly byte[] localIp, peerIp;
    private readonly AwdlChannel discoveryChannel;
    private readonly IAwdlLinkRadio radio;
    private AwdlSchedule? schedule;
    private long scheduleAt, clock = -1;
    private ushort sequence;

    public AwdlLink(ulong localMac, ulong peerMac, AwdlChannel discoveryChannel, IAwdlLinkRadio radio)
    {
        ArgumentNullException.ThrowIfNull(radio);
        if (!IsStation(localMac)) throw new ArgumentOutOfRangeException(nameof(localMac));
        if (!IsStation(peerMac) || localMac == peerMac) throw new ArgumentOutOfRangeException(nameof(peerMac));
        if (!ExplicitChannel(discoveryChannel) || !radio.Supports(discoveryChannel))
            throw new ArgumentException("The radio must support the discovery channel.", nameof(discoveryChannel));
        this.localMac = localMac;
        this.peerMac = peerMac;
        this.discoveryChannel = discoveryChannel;
        this.radio = radio;
        localIp = LinkLocal(localMac);
        peerIp = LinkLocal(peerMac);
    }

    public AwdlChannel? ConfirmedChannel { get; private set; }
    internal long RadioTimeUs => clock;

    // A discovery-only radio has already tuned and received an action before a peer link exists.
    internal void StartOnConfirmedDiscoveryChannel(AwdlChannel channel, long nowUs)
    {
        if (clock >= 0 || nowUs < 0 || channel != discoveryChannel)
            throw new InvalidOperationException("The link must start on its confirmed discovery channel.");
        clock = nowUs;
        ConfirmedChannel = channel;
    }

    /// <summary>Absolute next advertised slot boundary or expiry. A radio loop can wake on this
    /// timer even when no frames arrive. A new announcement also invalidates the previous timer.</summary>
    public long? NextBoundaryAtUs
    {
        get
        {
            long elapsed = clock - scheduleAt;
            if (schedule == null || elapsed < 0 || elapsed >= AwdlPeerClock.MaxElapsedMicroseconds ||
                !AwdlPeerClock.TryPredict(schedule, elapsed, out _, out long left)) return null;
            long delta = Math.Min(left, AwdlPeerClock.MaxElapsedMicroseconds - elapsed);
            return clock <= long.MaxValue - delta ? clock + delta : null;
        }
    }

    /// <summary>For control planes that have already validated the AWDL action header, BSSID and peer.</summary>
    public bool ObserveSchedule(ulong sender, AwdlSchedule announcement, AwdlChannel receivedOn, long receivedAtUs)
    {
        if (sender != peerMac || receivedAtUs < 0 || receivedAtUs < clock || receivedOn != ConfirmedChannel ||
            !AwdlPeerClock.TryPredict(announcement, 0, out _, out _)) return false;
        schedule = announcement;
        scheduleAt = clock = receivedAtUs;
        return true;
    }

    public bool TryObserveAction(ReadOnlyMemory<byte> mpdu, AwdlChannel receivedOn, long receivedAtUs)
    {
        var header = mpdu.Span;
        if (!ReadHeader(header, out var subtype, out int size, out var destination) ||
            subtype != 0xd0 || (destination != localMac && destination != Broadcast)) return false;
        return AwdlSchedule.TryReadAction(header[size..], out var decoded) &&
               ObserveSchedule(peerMac, decoded, receivedOn, receivedAtUs);
    }

    /// <summary>Reconcile the radio with the current slot. An unavailable, ambiguous or expired
    /// slot selects the discovery channel for listening. A failed change may be retried.</summary>
    public AwdlLinkState Advance(long nowUs)
    {
        if (nowUs < 0 || nowUs < clock) return AwdlLinkState.OutOfOrder;
        clock = nowUs;
        bool peerWindow = Predict(nowUs, out var requested, out _);
        if (!peerWindow) requested = discoveryChannel;
        if (!radio.Supports(requested))
        {
            ConfirmedChannel = null;
            return AwdlLinkState.Unconfirmed;
        }
        if (ConfirmedChannel != requested)
        {
            ConfirmedChannel = null;
            if (!radio.TryTune(requested, nowUs, out var applied) || applied.CompletedAtUs < nowUs)
                return AwdlLinkState.Unconfirmed;
            clock = applied.CompletedAtUs;
            if (applied.Channel != requested) return AwdlLinkState.Unconfirmed;
            ConfirmedChannel = requested;
            // A slow change may land after the slot ends. Keep the observed channel, but
            // permit TX only after reconciling the schedule at completion time.
            peerWindow = Predict(clock, out var current, out _);
            if ((peerWindow ? current : discoveryChannel) != requested) return AwdlLinkState.Unconfirmed;
        }
        return peerWindow ? AwdlLinkState.PeerWindow : AwdlLinkState.Discovery;
    }

    public bool TrySendIpv6(ReadOnlySpan<byte> datagram, long nowUs)
    {
        if (!EndpointPacket(datagram, localIp, peerIp, peerMac, out var destination) ||
            Advance(nowUs) != AwdlLinkState.PeerWindow || !Predict(clock, out var channel, out long left)) return false;
        // OWL schedule.c and Owly SPEC AWDL-16. Following a changing sequence uses a 3 TU
        // guard for unicast, 16 TU on multicast slots 0 and 10. A node that stays on one
        // channel (AWDL-12) sends multicast in any shared slot it serves with a 3 TU guard.
        bool multicast = destination != peerMac;
        bool singleChannel = multicast && IsSingleChannelRadio();
        long guard = (multicast && !singleChannel ? 16 : 3) * Tu;
        long sinceStart = schedule!.SlotDurationMicroseconds - left;
        if (sinceStart < guard || left <= guard) return false;
        long elapsed = clock - scheduleAt;
        if (multicast && !singleChannel)
        {
            long slot = (schedule.AwCounter / schedule.PresenceMode +
                (schedule.SlotDurationMicroseconds - schedule.TimeToBoundaryMicroseconds + elapsed) /
                    schedule.SlotDurationMicroseconds) % schedule.Channels.Count;
            if (slot is not (0 or 10)) return false;
        }
        long budget = Math.Min(left - guard, AwdlPeerClock.MaxElapsedMicroseconds - elapsed);
        if (clock > long.MaxValue - budget) budget = long.MaxValue - clock;
        if (budget <= 0) return false;
        byte[] bytes = new byte[24 + DataPrefixLength + datagram.Length];
        bytes[0] = 0x08;
        WriteMac(bytes.AsSpan(4), destination);
        WriteMac(bytes.AsSpan(10), localMac);
        WriteMac(bytes.AsSpan(16), Bssid);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(22), (ushort)((sequence & 0xfff) << 4));
        ReadOnlySpan<byte> prefix = [0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4];
        prefix.CopyTo(bytes.AsSpan(24));
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(34), sequence);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(38), 0x86dd);
        datagram.CopyTo(bytes.AsSpan(40));
        if (!radio.TrySend(new AwdlLinkTransmission(bytes, channel, clock + budget))) return false;
        sequence = unchecked((ushort)(sequence + 1));
        return true;
    }

    /// <summary>Datagrams borrow the caller's MPDU. Validate an entire aggregate before delivery.</summary>
    public bool TryReceive(ReadOnlyMemory<byte> mpdu, AwdlChannel receivedOn, long receivedAtUs,
        out IReadOnlyList<ReadOnlyMemory<byte>> datagrams)
    {
        datagrams = Array.Empty<ReadOnlyMemory<byte>>();
        if (receivedAtUs < 0 || receivedAtUs < clock || receivedOn != ConfirmedChannel ||
            !ReadHeader(mpdu.Span, out int subtype, out int headerSize, out ulong destination) ||
            subtype is not (0x08 or 0x88)) return false;
        var body = mpdu[headerSize..];
        bool aggregate = subtype == 0x88 && (mpdu.Span[24] & 0x80) != 0;
        if (aggregate)
        {
            if (!AwdlData.TryReadAmsdu(body, out var packets)) return false;
            int offset = 0;
            foreach (var ip in packets)
            {
                var subframe = body.Span[offset..];
                if (!EndpointPacket(ip.Span, peerIp, localIp, localMac, out var target) ||
                    (destination != localMac && destination != target) ||
                    ReadMac(subframe) != target || ReadMac(subframe[6..]) != peerMac) return false;
                offset += (14 + BinaryPrimitives.ReadUInt16BigEndian(subframe[12..]) + 3) & ~3;
            }
            datagrams = packets;
        }
        else
        {
            if (!AwdlData.TryReadMsdu(body, out var ip) ||
                !EndpointPacket(ip.Span, peerIp, localIp, localMac, out var target) ||
                destination != target) return false;
            datagrams = [ip];
        }
        clock = receivedAtUs;
        return true;
    }

    private bool IsSingleChannelRadio()
    {
        int primaries = 0;
        if (radio.Supports(new AwdlChannel(6, 81, null))) primaries++;
        if (radio.Supports(new AwdlChannel(44, 115, null)) || radio.Supports(new AwdlChannel(44, 128, null))) primaries++;
        if (radio.Supports(new AwdlChannel(149, 124, null)) || radio.Supports(new AwdlChannel(149, 125, null)) ||
            radio.Supports(new AwdlChannel(149, 128, null))) primaries++;
        return primaries == 1 && radio.Supports(discoveryChannel);
    }

    private bool Predict(long timeUs, out AwdlChannel channel, out long left)
    {
        channel = default;
        left = 0;
        return schedule != null && timeUs >= scheduleAt && timeUs - scheduleAt < AwdlPeerClock.MaxElapsedMicroseconds &&
               AwdlPeerClock.TryPredict(schedule, timeUs - scheduleAt, out channel, out left) &&
               ExplicitChannel(channel) && radio.Supports(channel);
    }

    private bool ReadHeader(ReadOnlySpan<byte> frame, out int subtype, out int size, out ulong destination)
    {
        subtype = size = 0;
        destination = 0;
        if (frame.Length < 24 || (BinaryPrimitives.ReadUInt16LittleEndian(frame) & 0x4703) != 0 ||
            (frame[22] & 0x0f) != 0 || ReadMac(frame[10..]) != peerMac || ReadMac(frame[16..]) != Bssid) return false;
        subtype = frame[0] & 0xfc;
        destination = ReadMac(frame[4..]);
        size = subtype == 0x88 ? 26 : 24;
        if ((frame[1] & 0x80) != 0 && subtype is 0x88 or 0xd0) size += 4;
        return frame.Length > size;
    }

    private static bool EndpointPacket(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> sourceIp,
        ReadOnlySpan<byte> targetIp, ulong unicast, out ulong target)
    {
        target = 0;
        if (packet.Length is < 40 or > (2304 - DataPrefixLength) || packet[0] >> 4 != 6 ||
            packet.Length - 40 != BinaryPrimitives.ReadUInt16BigEndian(packet[4..]) ||
            !packet.Slice(8, 16).SequenceEqual(sourceIp)) return false;
        var ip = packet[24..40];
        if (ip.SequenceEqual(targetIp)) target = unicast;
        else if (ip[0] == 0xff && (ip[1] & 0x0f) == 2)
            target = 0x333300000000UL | BinaryPrimitives.ReadUInt32BigEndian(ip[12..]);
        return target != 0;
    }

    private static bool ExplicitChannel(AwdlChannel ch) =>
        ch.Number != 0 && ch.OperatingClass is > 0 && !ch.LegacyFlags.HasValue;
    private static bool IsStation(ulong mac) =>
        mac != 0 && mac < Broadcast && (mac & 0x010000000000) == 0;
    private static ulong ReadMac(ReadOnlySpan<byte> bytes) =>
        ((ulong)BinaryPrimitives.ReadUInt32BigEndian(bytes) << 16) | BinaryPrimitives.ReadUInt16BigEndian(bytes[4..]);
    private static void WriteMac(Span<byte> bytes, ulong mac)
    {
        BinaryPrimitives.WriteUInt32BigEndian(bytes, (uint)(mac >> 16));
        BinaryPrimitives.WriteUInt16BigEndian(bytes[4..], (ushort)mac);
    }
    public static byte[] LinkLocal(ulong mac)
    {
        if (!IsStation(mac)) throw new ArgumentOutOfRangeException(nameof(mac));
        byte[] ip = new byte[16];
        ip[0] = 0xfe; ip[1] = 0x80;
        ip[8] = (byte)((mac >> 40) ^ 2); ip[9] = (byte)(mac >> 32); ip[10] = (byte)(mac >> 24);
        ip[11] = 0xff; ip[12] = 0xfe;
        ip[13] = (byte)(mac >> 16); ip[14] = (byte)(mac >> 8); ip[15] = (byte)mac;
        return ip;
    }
}
