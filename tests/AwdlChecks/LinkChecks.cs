using System.Buffers.Binary;
using MarcoDrop.Awdl;

internal static class LinkChecks
{
    private const ulong A = 0x020000000001, B = 0x020000000002;
    private static readonly AwdlChannel Home = new(6, 81, null), Five = new(44, 128, null);
    private static readonly byte[] LocalIp = Convert.FromHexString("fe80000000000000000000fffe000001");
    private static readonly byte[] PeerIp = Convert.FromHexString("fe80000000000000000000fffe000002");
    private static readonly byte[] MdnsIp = Convert.FromHexString("ff0200000000000000000000000000fb");

    private sealed class Radio : IAwdlLinkRadio
    {
        internal bool FailTune, WrongChannel, FailSend;
        internal long Latency;
        internal int Tuned;
        internal AwdlLinkTransmission? Last;
        public bool Supports(AwdlChannel channel) => channel == Home || channel == Five;
        public bool TryTune(AwdlChannel requested, long nowUs, out AwdlTuneConfirmation confirmation)
        {
            Tuned++;
            confirmation = new(WrongChannel ? new AwdlChannel(1, 81, null) : requested, nowUs + Latency);
            return !FailTune;
        }
        public bool TrySend(AwdlLinkTransmission frame)
        {
            if (FailSend) return false;
            Last = frame;
            return true;
        }
    }

    public static void Run()
    {
        var radio = new Radio();
        var sender = new AwdlLink(A, B, Home, radio);
        var peerRadio = new Radio();
        var peer = new AwdlLink(B, A, Home, peerRadio);
        byte[] announcement = Action(A, B);
        Check(!sender.TryObserveAction(announcement, Home, 0), "requires actual initial channel");
        Check(sender.Advance(0) == AwdlLinkState.Discovery && peer.Advance(0) == AwdlLinkState.Discovery, "initial tune");
        var foreignBss = announcement.ToArray(); foreignBss[20] ^= 1;
        Check(!sender.TryObserveAction(foreignBss, Home, 0), "foreign BSS action");
        var foreignPeer = announcement.ToArray(); foreignPeer[15] ^= 1;
        Check(!sender.TryObserveAction(foreignPeer, Home, 0), "foreign source action");
        Check(sender.TryObserveAction(announcement, Home, 0) && peer.TryObserveAction(Action(B, A), Home, 0), "learn schedules");
        Check(sender.Advance(1) == AwdlLinkState.PeerWindow && radio.Tuned == 2 && sender.ConfirmedChannel == Five, "scheduled tune");
        Check(sender.NextBoundaryAtUs == 65_536, "next scheduling timer");
        Check(peer.Advance(1) == AwdlLinkState.PeerWindow, "peer tuned");
        byte[] packet = Ipv6(LocalIp, PeerIp);
        Check(!sender.TrySendIpv6(packet, 3071) && radio.Last == null, "enter guard");
        radio.FailSend = true;
        Check(!sender.TrySendIpv6(packet, 3072) && radio.Last == null, "radio refused TX");
        radio.FailSend = false;
        Check(sender.TrySendIpv6(packet, 3072) && radio.Tuned == 2, "retry after backpressure");
        var unicast = radio.Last!;
        Check(unicast.Channel == Five && unicast.ValidUntilUs == 65_536 - 3072 &&
            unicast.Frame.Span[..24].SequenceEqual(Convert.FromHexString("08000000020000000002020000000001002500ff94730000")),
            "fixed header, first sequence and deadline");
        Check(peer.TryReceive(unicast.Frame, Five, 3100, out var packets) && packets.Count == 1 &&
            packets[0].Span.SequenceEqual(packet), "two-peer receive");
        Check(!peer.TryReceive(unicast.Frame, Home, 3101, out _) &&
              !peer.TryReceive(unicast.Frame, Five, 100, out _), "RX wrong channel or stale callback");
        var bad = unicast.Frame.ToArray(); bad[16] ^= 1;
        Check(!peer.TryReceive(bad, Five, 3101, out _), "foreign BSSID data");
        bad = unicast.Frame.ToArray(); bad[4] ^= 1;
        Check(!peer.TryReceive(bad, Five, 3101, out _), "wrong outer destination");
        bad = unicast.Frame.ToArray(); bad[10] ^= 2;
        Check(!peer.TryReceive(bad, Five, 3101, out _), "wrong outer source");
        bad = unicast.Frame.ToArray(); bad[1] = 0x40;
        Check(!peer.TryReceive(bad, Five, 3101, out _), "protected frame");
        bad = unicast.Frame.ToArray(); bad[48] = 0x20;
        Check(!peer.TryReceive(bad, Five, 3101, out _), "IPv6 origin");
        var offLink = Ipv6(LocalIp, PeerIp); offLink[24] = 0x20;
        Check(!sender.TrySendIpv6(offLink, 3200), "no off-link forwarding");
        Check(!sender.TrySendIpv6(Ipv6(PeerIp, LocalIp), 3200), "no source impersonation");

        byte[] aggregate = Aggregate(unicast.Frame);
        Check(peer.TryReceive(aggregate, Five, 3200, out packets) && packets.Count == 2 &&
            packets.All(p => p.Span.SequenceEqual(packet)), "aggregate delivery");
        int lastSubframeStart = aggregate.Length - (14 + unicast.Frame.Length - 24);
        aggregate[lastSubframeStart + 6] ^= 2; // second subframe's source
        Check(!peer.TryReceive(aggregate, Five, 3201, out packets) && packets.Count == 0, "atomic aggregate address validation");

        var multicast = Ipv6(LocalIp, MdnsIp);
        Check(!sender.TrySendIpv6(multicast, 16_383), "multicast start guard");
        Check(sender.TrySendIpv6(multicast, 16_384), "multicast in slot zero");
        var mdns = radio.Last!;
        Check(mdns.ValidUntilUs == 49_152 && mdns.Frame.Span[4..10].SequenceEqual(Convert.FromHexString("3333000000fb")) &&
            peer.TryReceive(mdns.Frame, Five, 16_385, out packets), "mDNS group mapping");
        Check(!sender.TrySendIpv6(packet, 65_535), "unicast end guard");
        Check(sender.Advance(65_536) == AwdlLinkState.PeerWindow && sender.ConfirmedChannel == Home, "next slot retune");
        Check(!sender.TrySendIpv6(multicast, 65_536 + 16_384), "multicast outside slot 0/10");
        Check(sender.TrySendIpv6(packet, 90_000), "unicast on second channel");
        Check(sender.Advance(131_072) == AwdlLinkState.Discovery && !sender.TrySendIpv6(packet, 135_000),
            "idle slot remains listening without TX");
        Check(sender.Advance(AwdlPeerClock.MaxElapsedMicroseconds) == AwdlLinkState.Discovery, "schedule expiration");
        Check(sender.NextBoundaryAtUs == null, "expired timer removed");
        Check(!sender.TryObserveAction(announcement, Home, 0), "discard old schedule");
        TuneFailures(announcement, packet);
        SingleChannelSlot8Discovery();
    }

    private sealed class SingleChannel6Radio : IAwdlLinkRadio
    {
        internal AwdlLinkTransmission? Last;
        public bool Supports(AwdlChannel channel) => channel == Home;
        public bool TryTune(AwdlChannel requested, long nowUs, out AwdlTuneConfirmation confirmation)
        {
            confirmation = new(requested, nowUs);
            return requested == Home;
        }
        public bool TrySend(AwdlLinkTransmission frame)
        {
            if (frame.Channel != Home) return false;
            Last = frame;
            return true;
        }
    }

    private static void SingleChannelSlot8Discovery()
    {
        // iOS 26.x iPhone 16-slot schedule: slots 0, 2, 10 = 44/128; slot 8 = 6/81 (awCounter = 32 -> slot 8).
        var singleRadio = new SingleChannel6Radio();
        var singleLink = new AwdlLink(A, B, Home, singleRadio);
        var multiRadio = new Radio();
        var multiLink = new AwdlLink(A, B, Home, multiRadio);
        byte[] ios26Slot8Action = ActionIos26Slot8(A, B);
        byte[] mdnsQuery = Ipv6(LocalIp, MdnsIp);
        byte[] unicast = Ipv6(LocalIp, PeerIp);

        Check(singleLink.Advance(0) == AwdlLinkState.Discovery &&
              singleLink.TryObserveAction(ios26Slot8Action, Home, 0), "single-channel observe slot 8 MIF");
        Check(multiLink.Advance(0) == AwdlLinkState.Discovery &&
              multiLink.TryObserveAction(ios26Slot8Action, Home, 0), "multi-channel observe slot 8 MIF");

        // Guard interval checks in slot 8: < 3072 us start guard and <= 3072 us end guard stay silent.
        Check(!singleLink.TrySendIpv6(mdnsQuery, 3071) && singleRadio.Last == null,
            "single-channel slot 8 multicast start guard");
        Check(singleLink.TrySendIpv6(mdnsQuery, 3072) && singleRadio.Last != null &&
              singleRadio.Last.Channel == Home && singleRadio.Last.ValidUntilUs == 65_536 - 3072,
            "single-channel slot 8 multicast permitted with 3 TU guard");
        singleRadio.Last = null;
        Check(!singleLink.TrySendIpv6(mdnsQuery, 65_536 - 3072) && singleRadio.Last == null,
            "single-channel slot 8 multicast end guard");

        // Multi-channel policy still restricts multicast to slots 0 and 10 (blocks slot 8), while unicast works.
        Check(!multiLink.TrySendIpv6(mdnsQuery, 20_000) && multiRadio.Last == null,
            "multi-channel still blocks multicast in slot 8");
        Check(multiLink.TrySendIpv6(unicast, 20_000) && multiRadio.Last?.Channel == Home,
            "multi-channel still allows unicast in slot 8");

        // Unpermitted 5 GHz slot 10 (at +2 * 65536 us from slot 8) returns single-channel link to passive Home listen without TX.
        Check(singleLink.Advance(2 * 65_536 + 20_000) == AwdlLinkState.Discovery &&
              singleLink.ConfirmedChannel == Home &&
              !singleLink.TrySendIpv6(mdnsQuery, 2 * 65_536 + 20_000) &&
              !singleLink.TrySendIpv6(unicast, 2 * 65_536 + 20_000),
            "single-channel stays quiet during peer 44/128 slot 10");
    }

    private static void TuneFailures(byte[] announcement, byte[] packet)
    {
        var radio = new Radio();
        var link = new AwdlLink(A, B, Home, radio);
        Check(link.Advance(0) == AwdlLinkState.Discovery && link.TryObserveAction(announcement, Home, 0), "acquire initial slot");
        radio.FailTune = true;
        Check(!link.TrySendIpv6(packet, 6000) && link.ConfirmedChannel == null && radio.Last == null, "reject failed tune");
        radio.FailTune = false; radio.WrongChannel = true;
        Check(!link.TrySendIpv6(packet, 7000) && link.ConfirmedChannel == null, "reject mismatched tune confirmation");
        radio.WrongChannel = false; radio.Latency = -1;
        Check(!link.TrySendIpv6(packet, 8000), "reject stale tune confirmation");
        radio.Latency = 60_000;
        Check(!link.TrySendIpv6(packet, 9000) && link.ConfirmedChannel == Five && radio.Last == null,
            "tune completed after slot expired");
        Check(link.Advance(68_999) == AwdlLinkState.OutOfOrder, "honor tune completion timestamp");
        radio.Latency = 0;
        Check(link.TrySendIpv6(packet, 70_000) && radio.Last?.Channel == Home, "recover on current slot");
    }

    private static byte[] Action(ulong destination, ulong source)
    {
        byte[] data = new byte[24 + 16 + 3 + 33 + 6 + 32];
        data[0] = 0xd0;
        Mac(data.AsSpan(4), destination); Mac(data.AsSpan(10), source); Mac(data.AsSpan(16), AwdlLink.Bssid);
        Convert.FromHexString("7f0017f2081003").CopyTo(data, 24);
        int tag = 40, sync = tag + 3, channels = sync + 33;
        data[tag] = 4;
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(tag + 1), 33 + 6 + 32);
        data[sync + 1] = 64; data[sync + 5] = 16; data[sync + 27] = 4;
        data[channels] = 15; data[channels + 1] = 3; data[channels + 3] = 3;
        data[channels + 4] = data[channels + 5] = 255;
        data[channels + 6] = 44; data[channels + 7] = 128;
        data[channels + 8] = 6; data[channels + 9] = 81;
        return data;
    }

    private static byte[] ActionIos26Slot8(ulong destination, ulong source)
    {
        byte[] data = new byte[24 + 16 + 3 + 33 + 6 + 32];
        data[0] = 0xd0;
        Mac(data.AsSpan(4), destination); Mac(data.AsSpan(10), source); Mac(data.AsSpan(16), AwdlLink.Bssid);
        Convert.FromHexString("7f0017f2081003").CopyTo(data, 24);
        int tag = 40, sync = tag + 3, channels = sync + 33;
        data[tag] = 4;
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(tag + 1), 33 + 6 + 32);
        data[sync + 1] = 64; data[sync + 5] = 16; data[sync + 27] = 4;
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(sync + 29), 32); // slot 8 (32 / 4 == 8)
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(sync + 31), 32);
        data[channels] = 15; data[channels + 1] = 3; data[channels + 3] = 3;
        data[channels + 4] = data[channels + 5] = 255;
        data[channels + 6 + 2 * 0] = 44;  data[channels + 7 + 2 * 0] = 128;
        data[channels + 6 + 2 * 2] = 44;  data[channels + 7 + 2 * 2] = 128;
        data[channels + 6 + 2 * 8] = 6;   data[channels + 7 + 2 * 8] = 81;
        data[channels + 6 + 2 * 10] = 44; data[channels + 7 + 2 * 10] = 128;
        return data;
    }

    private static byte[] Aggregate(ReadOnlyMemory<byte> frame)
    {
        int body = frame.Length - 24;
        int subframeBytes = 14 + body, stride = (subframeBytes + 3) & ~3;
        byte[] aggregate = new byte[26 + stride + subframeBytes];
        frame.Span[..24].CopyTo(aggregate);
        aggregate[0] = 0x88; aggregate[24] = 0x80;
        foreach (int start in new[] { 26, 26 + stride })
        {
            frame.Span.Slice(4, 12).CopyTo(aggregate.AsSpan(start));
            BinaryPrimitives.WriteUInt16BigEndian(aggregate.AsSpan(start + 12), (ushort)body);
            frame.Span[24..].CopyTo(aggregate.AsSpan(start + 14));
        }
        return aggregate;
    }
    private static byte[] Ipv6(byte[] source, byte[] destination)
    {
        byte[] ip = new byte[49]; ip[0] = 0x60; ip[5] = 9; ip[6] = 17; ip[7] = 64;
        source.CopyTo(ip, 8); destination.CopyTo(ip, 24);
        return ip;
    }
    private static void Mac(Span<byte> bytes, ulong mac)
    {
        BinaryPrimitives.WriteUInt32BigEndian(bytes, (uint)(mac >> 16));
        BinaryPrimitives.WriteUInt16BigEndian(bytes[4..], (ushort)mac);
    }
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("AWDL link check failed: " + message);
    }
}
