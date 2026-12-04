using System.Buffers.Binary;
using System.Text;

namespace MarcoDrop.Awdl;

/// <summary>A locally generated AWDL management frame, without radiotap or FCS.</summary>
public sealed class AwdlAnnouncement
{
    internal AwdlAnnouncement(byte[] frame, AwdlChannel channel, byte subtype, long deadline)
        => (Frame, Channel, Subtype, ValidUntilUs) = (frame, channel, subtype, deadline);
    public ReadOnlyMemory<byte> Frame { get; }
    public AwdlChannel Channel { get; }
    public byte Subtype { get; }
    public long ValidUntilUs { get; }
}

/// <summary>A serialized announcement producer for a single local social channel and one selected peer.
/// All times use the radio's monotonic microsecond clock. Create a new session if the interface MAC
/// changes. Verify channel permission and the transmission deadline again when committing to the radio.</summary>
public sealed class AwdlAnnouncer
{
    private const long Tu = 1024, Window = 16 * Tu, Slot = 4 * Window, CounterCycle = 65536 * Window;
    private const long PsfPeriod = 110 * Tu, RetryInterval = 2 * Tu, PeerLifetime = 5_000_000;
    private const uint LocalMetric = 60;
    private readonly byte[] hostLabel;
    private readonly long start;
    private AwdlChannel home;
    internal bool ReservesListenSlot { get; private set; }
    private long clock, psfDue, mifDue, retryAt, peerAt, peerLastSeen;
    private AwdlSchedule? peerSchedule;
    private ulong validPeer;
    private uint masterMetric, masterCounter;
    private ushort sequence;

    public AwdlAnnouncer(ulong localMac, AwdlChannel home, string hostName, long startUs)
    {
        if (!IsStation(localMac)) throw new ArgumentOutOfRangeException(nameof(localMac));
        bool social = home.Number switch {
            6 => home.OperatingClass == 81, 44 => home.OperatingClass is 115 or 128,
            149 => home.OperatingClass is 124 or 125 or 128, _ => false
        };
        if (!social || home.LegacyFlags.HasValue) throw new ArgumentException("Expected an explicit AWDL social channel.", nameof(home));
        ArgumentNullException.ThrowIfNull(hostName);
        if (hostName.Length is < 1 or > 63 || hostName[0] == '-' || hostName[^1] == '-' ||
            hostName.Any(c => !(char.IsAsciiLetterOrDigit(c) || c == '-')))
            throw new ArgumentException("Use the interface's DNS host label (one to 63 ASCII letters, digits or hyphens).", nameof(hostName));
        if (startUs < 0) throw new ArgumentOutOfRangeException(nameof(startUs));
        LocalMac = localMac;
        this.home = home;
        hostLabel = Encoding.ASCII.GetBytes(hostName);
        start = clock = mifDue = startUs;
        psfDue = After(startUs, PsfPeriod);
    }

    public ulong LocalMac { get; }
    public long NextDueUs => Math.Max(retryAt, Math.Min(psfDue, mifDue));

    // Only enable at the beginning of discovery, before the first announcement.
    internal void ReserveListenSlot() => ReservesListenSlot = true;

    // Keep the same interface, sequence counter and monotonic clock when discovery
    // becomes a peer link. Its first confirmed common channel gets a fresh MIF.
    internal void SelectPeerChannel(AwdlChannel channel, long nowUs)
    {
        if (!ReservesListenSlot && home == channel) return;
        ReservesListenSlot = false;
        home = channel;
        mifDue = psfDue = nowUs;
        retryAt = 0;
    }

    /// <summary>Initial peer admission for the two-station profile. A MIF must identify a
    /// software version and device class and advertise a supported timing layout. The peer's
    /// rank in the election has no bearing on whether it can exchange data.</summary>
    public static bool IsDiscoveryMif(ReadOnlySpan<byte> mpdu, ulong localMac, ulong selectedPeer)
        => IsDiscoveryMif(mpdu, localMac, selectedPeer, out _);

    internal static bool IsDiscoveryMif(ReadOnlySpan<byte> mpdu, ulong localMac, ulong selectedPeer,
        out AwdlChannel advertised)
    {
        advertised = default;
        if (!TryActionHeader(mpdu, localMac, selectedPeer, out int header)) return false;
        var body = mpdu[header..];
        if (body.Length < 16 || body[6] != 3 || !AwdlSchedule.TryReadAction(body, out var schedule) ||
            !AwdlPeerClock.TryPredict(schedule, 0, out advertised, out _)) return false;
        bool version = false;
        // TryReadAction has already checked all TLV lengths and terminal padding.
        for (var tags = body[16..]; tags.Length >= 3;)
        {
            int length = BinaryPrimitives.ReadUInt16LittleEndian(tags[1..]);
            if (tags[0] == 21)
            {
                if (version || length != 2 || tags[3] == 0 || tags[4] == 0) return false;
                version = true;
            }
            tags = tags[(3+length)..];
        }
        return version;
    }

    private static bool TryActionHeader(ReadOnlySpan<byte> h, ulong localMac, ulong selectedPeer, out int header)
    {
        header = 0;
        if (!IsStation(localMac) || !IsStation(selectedPeer) || selectedPeer == localMac ||
            h.Length is < 40 or > 2328 || h[0] != 0xd0 || (h[1] & 0x47) != 0 || (h[22] & 15) != 0 ||
            (Mac(h[4..]) != 0xffffffffffff && Mac(h[4..]) != localMac) ||
            Mac(h[10..]) != selectedPeer || Mac(h[16..]) != AwdlLink.Bssid) return false;
        header = (h[1] & 0x80) == 0 ? 24 : 28;
        return true;
    }

    /// <summary>Follow a directly heard elected master on shared slots. A versioned MIF from
    /// the selected station establishes eligibility. Subsequent PSFs can refresh its clock.
    /// A caller may also deliver this control frame to its data link after validating the tuned channel.</summary>
    public bool TryFollowPeer(ulong selectedPeer, ReadOnlyMemory<byte> frame, AwdlChannel receivedOn, long receivedAtUs)
    {
        var h = frame.Span;
        if (receivedAtUs < clock || receivedOn != home || !TryActionHeader(h, LocalMac, selectedPeer, out int header)) return false;
        var body = h[header..];
        if (!AwdlSchedule.TryReadAction(body, out var schedule) ||
            !AwdlPeerClock.TryPredict(schedule, 0, out var current, out _) || current != receivedOn ||
            !TryReadMaster(body[16..], selectedPeer, out uint metric, out uint counter)) return false;
        if (validPeer != 0 && validPeer != selectedPeer && receivedAtUs - peerLastSeen < PeerLifetime) return false;
        if (body[6] == 3) validPeer = selectedPeer;
        else if (validPeer != selectedPeer || receivedAtUs - peerLastSeen >= PeerLifetime) return false;
        clock = peerLastSeen = receivedAtUs;
        // For equally ranked direct masters the higher address wins. A relayed master
        // needs the complete tree; this two-station profile only follows a direct one.
        if (metric < LocalMetric || (metric == LocalMetric && counter == 0 && selectedPeer < LocalMac))
        {
            peerSchedule = null;
            return false;
        }
        peerAt = receivedAtUs;
        masterMetric = metric;
        masterCounter = counter;
        peerSchedule = schedule;
        return true;
    }

    private static bool TryReadMaster(ReadOnlySpan<byte> tags, ulong source, out uint metric, out uint counter)
    {
        metric = counter = 0;
        bool version = false, election = false, sync = false;
        while (tags.Length >= 3)
        {
            int length = BinaryPrimitives.ReadUInt16LittleEndian(tags[1..]);
            if (length > tags.Length - 3) return false;
            var value = tags.Slice(3, length);
            switch (tags[0])
            {
                case 4:
                    if (sync || length < 33 || Mac(value[21..]) != source) return false;
                    sync = true; break;
                case 21:
                    if (version || length != 2 || value[0] == 0 || value[1] == 0) return false;
                    version = true; break;
                case 24:
                    if (election || length < 40 || Mac(value) != source || Mac(value[6..]) != source ||
                        BinaryPrimitives.ReadUInt32LittleEndian(value[16..]) != 0) return false;
                    election = true;
                    metric = BinaryPrimitives.ReadUInt32LittleEndian(value[20..]);
                    counter = BinaryPrimitives.ReadUInt32LittleEndian(value[12..]);
                    break;
            }
            tags = tags[(3 + length)..];
        }
        return sync && version && election && !tags.ContainsAnyExcept((byte)0);
    }

    /// <summary>Offer a single due frame on the confirmed channel. Late wakes skip elapsed periods.
    /// A busy radio can decline the frame; retries rebuild its clock fields.</summary>
    public bool TryAnnounce(AwdlChannel? confirmedChannel, long nowUs, Func<AwdlAnnouncement, bool> submit)
    {
        ArgumentNullException.ThrowIfNull(submit);
        if (nowUs < clock || nowUs == long.MaxValue) return false;
        clock = nowUs;
        if (nowUs < NextDueUs) return false;
        if (peerSchedule != null && nowUs - peerAt >= AwdlPeerClock.MaxElapsedMicroseconds) peerSchedule = null;
        long phase = (nowUs - start) % CounterCycle;
        if (peerSchedule != null)
            phase = ((peerSchedule.AwCounter & ~3) * Window + Slot - peerSchedule.TimeToBoundaryMicroseconds + (nowUs - peerAt)) % CounterCycle;
        long left = Slot - phase % Slot;
        int index = (int)(phase / Slot % 16);
        if (confirmedChannel != home || (peerSchedule != null && peerSchedule.Channels[index] != home) ||
            (ReservesListenSlot && index == 15))
        {
            retryAt = After(nowUs, Math.Min(left, RetryInterval));
            return false;
        }
        bool mif = mifDue <= psfDue;
        byte subtype = (byte)(mif ? 3 : 0);
        var frame = Encode(subtype, unchecked((ushort)(phase / Window)), (ushort)((left + Tu - 1) / Tu), nowUs);
        long lifetime = Math.Min(left, RetryInterval);
        if (peerSchedule != null)
            lifetime = Math.Min(lifetime, AwdlPeerClock.MaxElapsedMicroseconds - (nowUs - peerAt));
        if (!submit(new AwdlAnnouncement(frame, home, subtype, After(nowUs, lifetime))))
        {
            retryAt = After(nowUs, RetryInterval);
            return false;
        }
        sequence = (ushort)((sequence + 1) & 4095);
        retryAt = 0;
        if (mif)
            mifDue = After(nowUs, left + Slot / 2);
        else
            psfDue = After(nowUs, PsfPeriod - (nowUs - psfDue) % PsfPeriod);
        return true;
    }

    // Wire field definitions follow Owly docs/SPEC.md §§3.1–3.4 at commit
    // 658980a647696bdc45ac92e106f83fd9234517fe. This fixed profile advertises
    // a desktop class and only its own interface, channel and host label.
    private byte[] Encode(byte subtype, ushort aw, ushort down, long nowUs)
    {
        int nameTag = subtype == 3 ? 3 + 4 + hostLabel.Length : 0;
        byte[] frame = new byte[40 + (3+73) + (3+21) + (3+41) + (3+40) + (3+9) + nameTag + (3+10) + (3+2)];
        frame[0] = 0xd0;
        frame.AsSpan(4, 6).Fill(0xff);
        WriteMac(frame.AsSpan(10), LocalMac);
        WriteMac(frame.AsSpan(16), AwdlLink.Bssid);
        Put16(frame.AsSpan(22), sequence << 4);
        ReadOnlySpan<byte> vendor = [127, 0, 23, 242, 8, 16];
        vendor.CopyTo(frame.AsSpan(24));
        frame[30] = subtype;
        Put32(frame.AsSpan(32), unchecked((uint)nowUs));
        Put32(frame.AsSpan(36), unchecked((uint)nowUs));
        int cursor = 40;
        Span<byte> Tag(byte type, int length)
        {
            frame[cursor] = type;
            Put16(frame.AsSpan(cursor+1), length);
            cursor += 3 + length;
            return frame.AsSpan(cursor-length, length);
        }

        ulong master = peerSchedule == null ? LocalMac : validPeer;
        uint metric = peerSchedule == null ? LocalMetric : masterMetric;
        uint counter = peerSchedule == null ? 0 : masterCounter;
        byte height = (byte)(peerSchedule == null ? 0 : 1);
        var sync = Tag(4, 73);
        sync[0] = sync[3] = home.Number;
        Put16(sync[1..], down);
        Put16(sync[5..], 16); Put16(sync[7..], 110); Put16(sync[9..], 0x1800);
        Put16(sync[11..], 16); Put16(sync[13..], 16);
        Put16(sync[15..], Math.Max(0, down - 48));
        sync.Slice(17,4).Fill(3);
        WriteMac(sync[21..], master);
        sync[27] = 4; Put16(sync[29..], aw); Put16(sync[31..], aw);
        var channels = sync.Slice(33,38);
        channels[0] = 15; channels[1] = channels[3] = 3; Put16(channels[4..], 0xffff);
        for (int slot = 0; slot < 16; slot++)
            if ((!ReservesListenSlot || slot != 15) && (peerSchedule == null || peerSchedule.Channels[slot] == home))
            {
                channels[6 + 2*slot] = home.Number;
                channels[7 + 2*slot] = home.OperatingClass!.Value;
            }
        var election = Tag(5, 21);
        election[3] = height; WriteMac(election[5..], master);
        Put32(election[11..], metric); Put32(election[15..], LocalMetric);
        channels.CopyTo(Tag(18, 41));
        var v2 = Tag(24, 40);
        WriteMac(v2, master); WriteMac(v2[6..], master);
        Put32(v2[12..], counter); Put32(v2[16..], height);
        Put32(v2[20..], metric); Put32(v2[24..], LocalMetric);
        Tag(6, 9);
        if (subtype == 3)
        {
            var arpa = Tag(16, hostLabel.Length + 4);
            arpa[0] = 3; arpa[1] = (byte)hostLabel.Length;
            hostLabel.CopyTo(arpa[2..]); arpa[^2] = 0xc0; arpa[^1] = 0x0c;
        }
        var path = Tag(12, 10);
        Put16(path, 0x0204); // social map and AWDL interface MAC
        Put16(path[2..], home.Number switch { 6 => 1, 44 => 2, _ => 4 });
        WriteMac(path[4..], LocalMac);
        var version = Tag(21, 2); version[0] = 0x34; version[1] = 1;
        return frame;
    }

    private static long After(long now, long delta) => now > long.MaxValue - delta ? long.MaxValue : now + delta;
    private static bool IsStation(ulong mac) => mac is > 0 and <= 0xffffffffffff && (mac & 0x010000000000) == 0;
    private static ulong Mac(ReadOnlySpan<byte> s) =>
        ((ulong)BinaryPrimitives.ReadUInt32BigEndian(s) << 16) | BinaryPrimitives.ReadUInt16BigEndian(s[4..]);
    private static void WriteMac(Span<byte> s, ulong mac)
    {
        BinaryPrimitives.WriteUInt32BigEndian(s, (uint)(mac >> 16));
        BinaryPrimitives.WriteUInt16BigEndian(s[4..], (ushort)mac);
    }
    private static void Put16(Span<byte> s, int n) => BinaryPrimitives.WriteUInt16LittleEndian(s, (ushort)n);
    private static void Put32(Span<byte> s, uint n) => BinaryPrimitives.WriteUInt32LittleEndian(s, n);
}
