using System.Buffers.Binary;
using MarcoDrop.Awdl;

/// <summary>Two modeled stations using a fixed-channel capture as input. All TX is checked
/// in memory. A capture does not report either original station's actual tune completions.</summary>
internal sealed class LinkReplay
{
    private sealed class ReplayRadio(HashSet<AwdlChannel> channels, NativeRadioModel? model, IntPtr handle) : IAwdlLinkRadio
    {
        internal long Now, Tunes;
        internal bool NativeTuned { get; private set; }
        internal bool LastNativeTx { get; private set; }
        internal IntPtr Handle { get; } = handle;
        internal AwdlChannel? Applied;
        internal AwdlLinkTransmission? Last;
        public bool Supports(AwdlChannel channel) => channels.Contains(channel);
        public bool TryTune(AwdlChannel requested, long nowUs, out AwdlTuneConfirmation confirmation)
        {
            confirmation = new(requested, nowUs); // Explicit zero-latency model.
            if (Now != nowUs || !Supports(requested)) return false;
            NativeTuned = model?.Tune(Handle, requested) ?? false;
            Tunes++;
            Applied = requested;
            return true;
        }
        public bool TrySend(AwdlLinkTransmission packet)
        {
            if (packet.Channel != Applied || Now >= packet.ValidUntilUs) return false;
            LastNativeTx = model?.Verify(Handle, NativeTuned, packet, Now) ?? false;
            Last = packet;
            return true;
        }
    }

    private sealed class Station(ulong local, ulong peer, AwdlChannel home, HashSet<AwdlChannel> channels, NativeRadioModel? model)
    {
        internal readonly ulong Mac = local;
        internal readonly ReplayRadio Radio = new(channels, model, model?.AddStation(local, peer) ?? IntPtr.Zero);
        internal AwdlLink Link { get; private set; } = null!;
        internal void Start() { Link = new(Mac, peer, home, Radio); Advance(0); }
        internal void Advance(long time)
        {
            while (Link.NextBoundaryAtUs is { } boundary && boundary < time)
            {
                Radio.Now = boundary;
                Link.Advance(boundary);
            }
            Radio.Now = time;
            Link.Advance(time);
        }
    }

    private readonly AwdlChannel captureChannel;
    private readonly int frequencyMhz;
    private readonly Station first, second;
    private readonly NativeRadioModel? nativeModel;
    private long start = -1, last, reordered, withoutFrequency, wrongFrequency;
    private long actions, capturedDatagrams, txDatagrams, deferred, modeledDeliveries;
    private long syntheticTx, nativeCaptureTx, nativeCaptureRx, lastProbe = -65_536;
    private readonly byte[] probeFirst, probeSecond;

    private LinkReplay(ulong a, ulong b, AwdlChannel channel, int frequency, HashSet<AwdlChannel> channels, NativeRadioModel? model)
    {
        captureChannel = channel;
        frequencyMhz = frequency;
        nativeModel = model;
        first = new(a, b, channel, channels, model); second = new(b, a, channel, channels, model);
        first.Start(); second.Start();
        probeFirst = Probe(a, b); probeSecond = Probe(b, a);
    }

    public static int Run(Stream stream, AwdlChannel channel, NativeRadioModel? model)
    {
        int frequency = channel.OperatingClass switch
        {
            >= 81 and <= 84 when channel.Number == 14 => 2484,
            >= 81 and <= 84 when channel.Number <= 13 => 2407 + 5 * channel.Number,
            >= 115 and <= 130 => 5000 + 5 * channel.Number,
            >= 131 and <= 137 => 5950 + 5 * channel.Number,
            _ => throw new InvalidDataException("Select the fixed capture's primary channel and operating class.")
        };
        // Only two validated action senders define the modeled link. Collect explicit
        // announced channels for the simulation's capabilities. No addresses leave the process.
        var peers = new List<ulong>(2);
        var channels = new HashSet<AwdlChannel> {channel};
        RadiotapCapture.Read(stream, (_, record) =>
        {
            var mpdu = Normalized(record, out ushort? observed);
            var h = mpdu.Span;
            if ((observed.HasValue && observed.Value != frequency) || h.Length <= 24 || h[0] != 0xd0 ||
                (h[1] & 0x47) != 0 || (h[22] & 15) != 0 ||
                Mac(h[16..]) != AwdlLink.Bssid || (h[10] & 1) != 0) return;
            int headerSize = (h[1] & 0x80) == 0 ? 24 : 28;
            if (h.Length <= headerSize || !AwdlSchedule.TryReadAction(h[headerSize..], out var schedule)) return;
            ulong source = Mac(h[10..]);
            if (source == 0 || (peers.Count == 2 && !peers.Contains(source))) return;
            if (!peers.Contains(source)) peers.Add(source);
            foreach (var c in schedule.Channels)
                if (c.Number != 0 && c.OperatingClass is > 0 && !c.LegacyFlags.HasValue) channels.Add(c);
        });
        if (peers.Count != 2) throw new InvalidDataException("Link replay needs two distinct AWDL action senders.");
        stream.Position = 0;
        var replay = new LinkReplay(peers[0], peers[1], channel, frequency, channels, model);
        RadiotapCapture.Read(stream, replay.Record);
        Console.WriteLine($"Offline two-station model; capture channel {channel.Number} (class {channel.OperatingClass}). " +
            $"Records without frequency use that input: {replay.withoutFrequency}; other frequencies: {replay.wrongFrequency}; out of order: {replay.reordered}.");
        Console.WriteLine($"Schedules received on modeled channel: {replay.actions}; simulated tune confirmations (including initial): " +
            $"{replay.first.Radio.Tunes + replay.second.Radio.Tunes}; observed IPv6 delivered to modeled receiver: {replay.capturedDatagrams}.");
        Console.WriteLine($"In-memory TX: {replay.txDatagrams} capture datagrams re-encoded; {replay.deferred} outside TX windows; " +
            $"{replay.syntheticTx} synthetic link probes encoded. Every accepted TX was decoded and byte-checked; " +
            $"{replay.modeledDeliveries} were also delivered across matching modeled radios.");
        if (model != null)
        {
            model.Report(replay.nativeCaptureTx, replay.nativeCaptureRx);
            if (model.Deliveries == 0) return 1;
        }
        return replay.actions > 0 && replay.modeledDeliveries > 0 ? 0 : 1;
    }

    private void Record(long captureTime, ReadOnlyMemory<byte> record)
    {
        if (start < 0) start = captureTime;
        long now = captureTime - start;
        if (now < last) { reordered++; return; }
        last = now;
        first.Advance(now); second.Advance(now);
        var mpdu = Normalized(record, out var frequency);
        if (!frequency.HasValue) withoutFrequency++;
        else if (frequency.Value != frequencyMhz) { wrongFrequency++; return; }
        var header = mpdu.Span;
        if (header.Length < 24) return;
        var source = Mac(header[10..]);
        if (source != first.Mac && source != second.Mac) return;
        var sender = source == first.Mac ? first : second;
        var recipient = source == first.Mac ? second : first;
        if (header[0] == 0xd0 && recipient.Link.TryObserveAction(mpdu, captureChannel, now))
        {
            actions++;
            recipient.Advance(now);
        }
        else if (recipient.Link.TryReceive(mpdu, captureChannel, now, out var datagrams))
        {
            capturedDatagrams += datagrams.Count;
            foreach (var ip in datagrams)
            {
                long before = nativeModel?.Deliveries ?? 0;
                if (CheckTx(sender, recipient, ip.Span, now))
                {
                    txDatagrams++;
                    if (sender.Radio.LastNativeTx) nativeCaptureTx++;
                    nativeCaptureRx += (nativeModel?.Deliveries ?? 0) - before;
                }
                else deferred++;
            }
        }
        // Synthetic, link-local no-next-header datagrams give discovery-only traces a TX
        // check. Probe counts are separate from datagrams originating in this capture.
        if (now - lastProbe >= 65_536)
        {
            lastProbe = now;
            if (CheckTx(first, second, probeFirst, now)) syntheticTx++;
            if (CheckTx(second, first, probeSecond, now)) syntheticTx++;
        }
    }

    private bool CheckTx(Station sender, Station recipient, ReadOnlySpan<byte> expected, long now)
    {
        if (!sender.Link.TrySendIpv6(expected, now)) return false;
        var packet = sender.Radio.Last!;
        if (!AwdlData.TryReadMsdu(packet.Frame[24..], out var decoded) || !decoded.Span.SequenceEqual(expected))
            throw new InvalidDataException("A modeled TX changed the IPv6 datagram.");
        if (recipient.Link.ConfirmedChannel == packet.Channel)
        {
            if (!recipient.Link.TryReceive(packet.Frame, packet.Channel, now, out var received) ||
                received.Count != 1 || !received[0].Span.SequenceEqual(expected))
                throw new InvalidDataException("A modeled receiver rejected a matching-channel TX.");
            if (sender.Radio.LastNativeTx && recipient.Radio.NativeTuned)
                nativeModel!.VerifyDelivery(sender.Radio.Handle, recipient.Radio.Handle, packet.Channel, expected, now);
            modeledDeliveries++;
        }
        return true;
    }

    private static ReadOnlyMemory<byte> Normalized(ReadOnlyMemory<byte> record, out ushort? frequency)
    {
        var info = RadiotapCapture.FrameInfo(record.Span);
        frequency = info.FrequencyMhz;
        var frame = record.Slice(info.Offset, info.Length);
        if (!info.Padded || frame.Length < 24) return frame;
        // Only QoS Data's 26- or 30-byte header needs padding removal here.
        if (frame.Span[0] != 0x88) return frame;
        int header = (frame.Span[1] & 0x80) == 0 ? 26 : 30;
        int body = (header + 3) & ~3;
        if (frame.Length <= body) return default;
        var clean = new byte[header + frame.Length - body];
        frame.Span[..header].CopyTo(clean);
        frame.Span[body..].CopyTo(clean.AsSpan(header));
        return clean;
    }

    private static ulong Mac(ReadOnlySpan<byte> src) =>
        ((ulong)BinaryPrimitives.ReadUInt32BigEndian(src) << 16) | BinaryPrimitives.ReadUInt16BigEndian(src[4..]);
    private static byte[] Probe(ulong source, ulong destination)
    {
        var packet = new byte[40];
        packet[0] = 0x60; packet[6] = 59; packet[7] = 1;
        Address(packet.AsSpan(8), source); Address(packet.AsSpan(24), destination);
        return packet;
    }
    private static void Address(Span<byte> ip, ulong mac)
    {
        ip[0] = 0xfe; ip[1] = 0x80;
        BinaryPrimitives.WriteUInt64BigEndian(ip[8..],
            ((mac ^ 0x020000000000UL) & 0xffffff000000UL) << 16 | 0xfffe000000UL | (mac & 0xffffff));
    }
}
