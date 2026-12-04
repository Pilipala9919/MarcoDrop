namespace MarcoDrop.Awdl;

/// <summary>One exclusively owned radio generation. ClosePeer releases a partial allocation too.
/// The management queue must be available before any peer has been selected.</summary>
public interface IAwdlPeerRadio : IAwdlLinkRadio
{
    bool TryAnnounce(AwdlAnnouncement announcement);
    bool TryOpenPeer(ulong peerMac);
    void ClosePeer();
}

/// <summary>Single-owner event loop for one radio generation. The owner serializes Tick, Receive
/// and Dispose. Timestamps are monotonic microseconds from the radio owner's clock.</summary>
public sealed class AwdlPeerService : IDisposable
{
    private readonly ulong localMac;
    private readonly string hostName;
    private readonly AwdlChannel home;
    private readonly IAwdlPeerRadio radio;
    private readonly Func<ulong, IAwdlIpv6Port> openPort;
    private AwdlAnnouncer announcer;
    private AwdlLink? link;
    private IAwdlIpv6Port? port;
    private AwdlChannel? discoveryChannel;
    private long clock, lastSeen, discoveryEpoch, discoveryWake, skippedCycle = -1;
    private int homeMifs;
    private const long SlotUs = 64 * 1024, CycleUs = 16 * SlotUs;
    private static readonly AwdlChannel[][] SocialPrimaries = [
        [new(6, 81, null)], [new(44, 115, null), new(44, 128, null)],
        [new(149, 124, null), new(149, 125, null), new(149, 128, null)]
    ];
    private AwdlChannel[] listenChannels = [];
    private bool disposed;

    public AwdlPeerService(ulong localMac, AwdlChannel home, string hostName, long startUs,
        IAwdlPeerRadio radio, Func<ulong, IAwdlIpv6Port> openPort)
    {
        ArgumentNullException.ThrowIfNull(radio);
        ArgumentNullException.ThrowIfNull(openPort);
        if (!radio.Supports(home)) throw new ArgumentException("Discovery channel unavailable.", nameof(home));
        this.localMac = localMac;
        this.hostName = hostName;
        this.home = home;
        this.radio = radio;
        this.openPort = openPort;
        clock = startUs;
        announcer = new(localMac, home, hostName, startUs);
        StartDiscovery(startUs);
    }

    public ulong? Peer { get; private set; }
    public AwdlChannel? ConfirmedChannel => link == null ? discoveryChannel : link.ConfirmedChannel;

    public long NextWakeUs
    {
        get
        {
            long next = announcer.NextDueUs;
            if (link == null) return discoveryChannel == home && !InListenSlot(clock)
                ? Math.Min(next, discoveryWake) : discoveryWake;
            if (link?.NextBoundaryAtUs is long boundary) next = Math.Min(next, boundary);
            // Service Windows egress even during a quiet peer slot.
            if (port != null && clock <= long.MaxValue - 4096) next = Math.Min(next, clock + 4096);
            return next;
        }
    }

    // A peer may miss several announcements during a channel change. Stop using its previous
    // station and scoped interface after three entire 16-slot sequences without accepted traffic.
    private const long PeerLifetimeUs = 3 * CycleUs;

    private void StartDiscovery(long nowUs)
    {
        discoveryEpoch = discoveryWake = nowUs;
        skippedCycle = -1;
        homeMifs = 0;
        listenChannels = SocialPrimaries.Where(group => group[0].Number != home.Number)
            .Select(group => group.FirstOrDefault(radio.Supports)).Where(channel => channel.Number != 0).ToArray();
        if (listenChannels.Length > 0) announcer.ReserveListenSlot();
    }

    private bool InListenSlot(long timeUs) => listenChannels.Length != 0 &&
        (timeUs - discoveryEpoch) % CycleUs >= 15 * SlotUs;

    private AwdlChannel DiscoveryTarget(long timeUs)
    {
        long cycle = (timeUs - discoveryEpoch) / CycleUs;
        if (InListenSlot(timeUs) && homeMifs >= 2 && cycle != skippedCycle)
            for (int offset = 0; offset < listenChannels.Length; ++offset)
            {
                var channel = listenChannels[(int)((cycle + offset) % listenChannels.Length)];
                if (radio.Supports(channel)) return channel;
            }
        return home;
    }

    private void TickDiscovery(long nowUs)
    {
        var target = DiscoveryTarget(nowUs);
        if (discoveryChannel != target || !radio.Supports(target))
        {
            // A failed or misreported switch invalidates the previous confirmation too.
            discoveryChannel = null;
            if (!radio.Supports(target) || !radio.TryTune(target, nowUs, out var applied) ||
                applied.CompletedAtUs < nowUs)
            {
                if (target != home) skippedCycle = (nowUs - discoveryEpoch) / CycleUs;
                discoveryWake = After(nowUs, 2 * 1024);
                return;
            }
            clock = applied.CompletedAtUs;
            if (applied.Channel != target || !radio.Supports(target))
            {
                if (target != home) skippedCycle = (nowUs - discoveryEpoch) / CycleUs;
                discoveryWake = After(clock, 2 * 1024);
                return;
            }
            if (DiscoveryTarget(clock) != target)
            {
                discoveryWake = clock; // confirmation landed in a different slot
                return;
            }
            discoveryChannel = target;
        }
        long phase = (clock - discoveryEpoch) % CycleUs;
        discoveryWake = listenChannels.Length == 0 ? long.MaxValue :
            After(clock, (phase < 15 * SlotUs ? 15 * SlotUs : CycleUs) - phase);
        // The off-home slot is advertised as unavailable even if a switch fails.
        if (InListenSlot(clock)) return;
        announcer.TryAnnounce(discoveryChannel, clock, frame =>
        {
            if (!radio.TryAnnounce(frame)) return false;
            if (frame.Subtype == 3 && homeMifs < 2) ++homeMifs;
            return true;
        });
    }

    private static long After(long now, long delta) => now > long.MaxValue - delta ? long.MaxValue : now + delta;

    public void Tick(long nowUs)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (nowUs < clock) return;
        clock = nowUs;
        if (link != null && nowUs - lastSeen >= PeerLifetimeUs) Reset(nowUs);
        if (link == null)
        {
            TickDiscovery(nowUs);
            return;
        }
        var state = link.Advance(nowUs);
        clock = Math.Max(clock, link.RadioTimeUs);
        if (state is AwdlLinkState.Unconfirmed or AwdlLinkState.OutOfOrder) return;
        announcer.TryAnnounce(ConfirmedChannel, clock, radio.TryAnnounce);
        // Bound work per tick, so a busy Windows interface cannot starve action frames.
        for (int i = 0; link != null && i < 32 && port!.TryForwardToRadio(link, clock); ++i) { }
    }

    public bool Receive(ReadOnlyMemory<byte> frame, AwdlChannel channel, long nowUs)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (nowUs < clock || channel != ConfirmedChannel || frame.Length <= 24) return false;
        clock = nowUs;
        if (link != null && nowUs - lastSeen >= PeerLifetimeUs)
        {
            Reset(nowUs);
            // Retuning home must be confirmed before admitting the next peer.
            return false;
        }
        if (frame.Span[0] != 0xd0)
        {
            if (link == null || port!.DeliverFromRadio(link, frame, channel, nowUs) == 0) return false;
            lastSeen = nowUs;
            return true;
        }
        ulong sender = 0;
        foreach (byte octet in frame.Span[10..16]) sender = (sender << 8) | octet;
        if (sender == 0 || sender == localMac || (sender & 0x010000000000UL) != 0) return false;
        if (link != null)
        {
            if (sender != Peer || !link.TryObserveAction(frame, channel, nowUs)) return false;
        }
        else
        {
            if (channel != DiscoveryTarget(nowUs) || !radio.Supports(channel) ||
                !AwdlAnnouncer.IsDiscoveryMif(frame.Span, localMac, sender, out var advertised)) return false;
            var peerHome = channel;
            if (channel != home)
            {
                // A management frame heard at 20 MHz may advertise 80 MHz on that primary.
                if (advertised.Number != channel.Number ||
                    !SocialPrimaries.Any(group => group.Contains(advertised)) || !radio.Supports(advertised)) return false;
                peerHome = advertised;
            }
            var candidate = new AwdlLink(localMac, sender, channel, radio);
            candidate.StartOnConfirmedDiscoveryChannel(channel, nowUs);
            if (!candidate.TryObserveAction(frame, channel, nowUs)) return false;
            try
            {
                if (!radio.TryOpenPeer(sender)) { radio.ClosePeer(); return false; }
                port = openPort(sender) ?? throw new InvalidOperationException("No IPv6 port for the selected peer.");
                link = candidate;
                Peer = sender;
                announcer.SelectPeerChannel(peerHome, nowUs);
            }
            catch { radio.ClosePeer(); throw; }
        }
        lastSeen = nowUs;
        announcer.TryFollowPeer(sender, frame, channel, nowUs);
        return true;
    }

    private void Reset(long nowUs)
    {
        try { port?.Dispose(); }
        finally
        {
            try { if (link != null) radio.ClosePeer(); }
            finally
            {
                link = null; port = null; Peer = null; discoveryChannel = null;
                announcer = new(localMac, home, hostName, nowUs);
                if (!disposed) StartDiscovery(nowUs);
            }
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        Reset(clock);
    }
}
