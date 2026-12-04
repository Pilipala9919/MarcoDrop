using MarcoDrop.Awdl;

internal static class PeerServiceChecks
{
    private const ulong Local = 0x020000000011, Phone = 0x020000000022, Other = 0x020000000033;
    private static readonly AwdlChannel Home = new(44, 115, null);
    private static readonly AwdlChannel Six = new(6, 81, null), East = new(149, 124, null);
    private const long Slot = 64 * 1024, Scan = 15 * Slot, Cycle = 16 * Slot;

    public static void Run()
    {
        var radio = new Radio();
        Port? current = null;
        using var service = new AwdlPeerService(Local, Home, "MarcoDrop", 0, radio, _ => current = new Port());
        service.Tick(0);
        var mif = FirstMif(Phone);
        var other = FirstMif(Other);
        byte[] psf = mif.ToArray();
        psf[30] = 0;
        Require(!service.Receive(psf, Home, 1) && !service.Receive(mif, new(6,81,null), 2) && radio.Opens == 0);
        radio.Allow = false;
        Require(!service.Receive(mif, Home, 3) && radio.Opens == 1 && radio.Closes == 1 && current == null);
        radio.Allow = true;
        Require(service.Receive(mif, Home, 4) && service.Peer == Phone && current != null);
        Require(!service.Receive(other, Home, 5) && service.Peer == Phone && radio.Opens == 2);
        Require(!service.Receive(mif, Home, 3));
        var first = current!;
        service.Tick(4_000_000);
        Require(service.Peer == null && first.Closed && radio.Closes == 2);
        Require(service.Receive(other, Home, 4_000_001) && service.Peer == Other && current != first);
        service.Dispose();
        Require(current!.Closed && radio.Closes == 3);
        service.Dispose();
        Require(radio.Closes == 3);
        bool threw = false;
        var failing = new Radio { Allow = true };
        using var broken = new AwdlPeerService(Local, Home, "MarcoDrop", 0, failing,
            _ => throw new IOException("test adapter disappeared"));
        broken.Tick(0);
        try { broken.Receive(mif, Home, 4); } catch (IOException) { threw = true; }
        Require(threw && failing.Closes == 1 && broken.Peer == null);
        SocialChannels();
        FailedSwitches();
        WidePeerAndUnexpectedConfirmation();
    }

    private static void SocialChannels()
    {
        var radio = new Radio { Allow = true };
        radio.Channels.UnionWith([Six, East]);
        Port? port = null;
        using var service = new AwdlPeerService(Local, Home, "MarcoDrop", 0, radio, _ => port = new Port());
        service.Tick(0);
        Require(AwdlSchedule.TryReadAction(radio.Announcements.Single().Frame.Span[24..], out var schedule) &&
            schedule.Channels.Take(15).All(channel => channel == Home) &&
            schedule.Channels[15] == new AwdlChannel(0, 0, null));
        service.Tick(Slot + Slot / 2);
        int count = radio.Announcements.Count;
        service.Tick(Scan);
        Require(service.ConfirmedChannel == Six && service.NextWakeUs == Cycle && radio.Announcements.Count == count);
        service.Tick(Cycle - 1);
        Require(radio.Announcements.Count == count && !service.Receive(FirstMif(Phone), Home, Cycle - 1));
        service.Tick(Cycle);
        Require(service.ConfirmedChannel == Home && radio.Announcements.Count > count);
        service.Tick(Cycle + Scan);
        Require(service.ConfirmedChannel == East);
        var wrong = FirstMif(Phone, Six);
        Require(!service.Receive(wrong, East, Cycle + Scan + 1));
        Require(service.Receive(FirstMif(Phone, East), East, Cycle + Scan + 2) && port != null);
        service.Tick(Cycle + Scan + 3);
        Require(service.Peer == Phone && radio.Announcements[^1].Channel == East);
        var paired = radio.Announcements[^1].Frame;
        Require(AwdlSchedule.TryReadAction(paired.Span[24..], out var selected) &&
            selected.Channels.All(channel => channel == East));
        service.Tick(Cycle + Scan + 3 + 3 * Cycle);
        Require(service.Peer == null && port!.Closed && service.ConfirmedChannel == Home);
        Require(radio.Announcements[^1].Channel == Home);
    }

    private static void FailedSwitches()
    {
        var radio = new Radio();
        radio.Channels.Add(East); // channel 6 is unavailable to this radio
        using var service = new AwdlPeerService(Local, Home, "MarcoDrop", 0, radio, _ => new Port());
        service.Tick(0);
        service.Tick(Slot + Slot / 2);
        int count = radio.Announcements.Count;
        radio.FailNext = true;
        service.Tick(Scan);
        Require(service.ConfirmedChannel == null && !service.Receive(FirstMif(Phone, East), East, Scan + 1));
        service.Tick(service.NextWakeUs);
        Require(service.ConfirmedChannel == Home && radio.Announcements.Count == count);
        service.Tick(Cycle);
        Require(radio.Announcements.Count > count);
        radio.Delay = Slot + 100;
        service.Tick(Cycle + Scan);
        Require(service.ConfirmedChannel == null && service.NextWakeUs == 2 * Cycle + 100);
        Require(!service.Receive(FirstMif(Phone, East), East, 2 * Cycle + 99));
        radio.Delay = 0;
        service.Tick(service.NextWakeUs);
        Require(service.ConfirmedChannel == Home && !radio.Tunes.Contains(Six));
        service.Tick(2 * Cycle + Scan);
        Require(service.ConfirmedChannel == East);
        radio.Channels.Remove(East);
        Require(!service.Receive(FirstMif(Phone, East), East, 2 * Cycle + Scan + 10));
        service.Tick(2 * Cycle + Scan + 11);
        Require(service.ConfirmedChannel == Home && radio.Announcements[^1].Channel == Home);
    }

    private static void WidePeerAndUnexpectedConfirmation()
    {
        var wide = new AwdlChannel(149, 128, null);
        var radio = new Radio { Allow = true };
        radio.Channels.Add(East);
        using var service = new AwdlPeerService(Local, Home, "MarcoDrop", 0, radio, _ => new Port());
        service.Tick(0);
        service.Tick(Slot + Slot / 2);
        radio.NextApplied = Home; // successful hardware operation, different actual channel
        service.Tick(Scan);
        Require(service.ConfirmedChannel == null && !service.Receive(FirstMif(Phone, East), East, Scan + 1));
        service.Tick(service.NextWakeUs);
        service.Tick(Cycle);
        service.Tick(Cycle + Scan);
        Require(service.ConfirmedChannel == East);
        var mif = FirstMif(Phone, wide);
        Require(!service.Receive(mif, East, Cycle + Scan + 1) && radio.Opens == 0);
        radio.Channels.Add(wide);
        Require(service.Receive(mif, East, Cycle + Scan + 2) && service.ConfirmedChannel == East);
        service.Tick(Cycle + Scan + 3);
        Require(service.ConfirmedChannel == wide && radio.Announcements[^1].Channel == wide);
    }

    private static ReadOnlyMemory<byte> FirstMif(ulong mac, AwdlChannel? on = null)
    {
        var channel = on ?? Home;
        var sender = new AwdlAnnouncer(mac, channel, "Phone", 0);
        ReadOnlyMemory<byte> result = default;
        for (long t = 0; t <= 1_000_000 && result.IsEmpty; t += 1024)
            sender.TryAnnounce(channel, t, packet =>
            {
                if (packet.Subtype == 3) result = packet.Frame;
                return true;
            });
        Require(!result.IsEmpty);
        return result;
    }

    private sealed class Radio : IAwdlPeerRadio
    {
        internal bool Allow;
        internal int Opens, Closes;
        internal bool FailNext;
        internal long Delay;
        internal AwdlChannel? NextApplied;
        internal readonly HashSet<AwdlChannel> Channels = [Home];
        internal readonly List<AwdlChannel> Tunes = [];
        internal readonly List<AwdlAnnouncement> Announcements = [];
        private AwdlChannel? confirmed;
        public bool Supports(AwdlChannel c) => Channels.Contains(c);
        public bool TryTune(AwdlChannel c, long now, out AwdlTuneConfirmation confirmation)
        {
            Tunes.Add(c);
            confirmation = new(NextApplied ?? c, now + Delay);
            NextApplied = null;
            if (FailNext || !Supports(c)) { FailNext = false; confirmed = null; return false; }
            confirmed = confirmation.Channel; return true;
        }
        public bool TrySend(AwdlLinkTransmission _) => false;
        public bool TryAnnounce(AwdlAnnouncement announcement)
        {
            Require(confirmed == announcement.Channel && Supports(announcement.Channel));
            Announcements.Add(announcement); return true;
        }
        public bool TryOpenPeer(ulong _) { Opens++; return Allow; }
        public void ClosePeer() => Closes++;
    }

    private sealed class Port : IAwdlIpv6Port
    {
        internal bool Closed;
        public bool TryForwardToRadio(AwdlLink link, long nowUs) => false;
        public int DeliverFromRadio(AwdlLink link, ReadOnlyMemory<byte> frame, AwdlChannel channel, long now) => 0;
        public void Dispose() => Closed = true;
    }

    private static void Require(bool condition)
    { if (!condition) throw new InvalidDataException("AWDL peer admission, rollback or teardown failed."); }
}
