using MarcoDrop.Awdl;
using MarcoDrop.Discovery;

internal static class ReceiverLoopChecks
{
    private const ulong Local = 0x020000000003, Peer = 0x020000000004;
    private static readonly AwdlChannel Home = new(6, 81, null);
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    public static async Task Run()
    {
        var sender = new AwdlAnnouncer(Peer, Home, "Phone", 0);
        Ax101AwdlReception mif = default;
        for (long us = 0; us <= 1_000_000 && mif.Frame.IsEmpty; us += 1024)
            sender.TryAnnounce(Home, us, a =>
            {
                if (a.Subtype == 3) mif = new(a.Frame, Home, us);
                return true;
            });
        Check(!mif.Frame.IsEmpty, "expected a peer MIF");
        await TestTeardown(mif, cancel: true);
        await TestTeardown(mif, cancel: false);

        var idle = new ReceiverRadio(mif);
        using var stopped = new CancellationTokenSource();
        stopped.Cancel();
        int portOpens = 0;
        await ExpectCancellation(Ax101ReceiverLink.RunAsync(idle, "MarcoDrop",
            _ => { portOpens++; throw new InvalidOperationException("unexpected port open"); }, stopped.Token), stopped.Token);
        if (OperatingSystem.IsWindows())
            await ExpectCancellation(Ax101ReceiverLink.RunAsync(idle, "MarcoDrop", stopped.Token), stopped.Token);
        Check(idle.Accesses == 0 && portOpens == 0, "a pre-canceled receiver touched the radio or adapter");
    }

    private static async Task TestTeardown(Ax101AwdlReception mif, bool cancel)
    {
        using var stop = new CancellationTokenSource();
        var host = new Host();
        var radio = new ReceiverRadio(mif);
        int portOpens = 0;
        var run = Ax101ReceiverLink.RunAsync(radio, "MarcoDrop", peer =>
        {
            Check(peer == Peer, "unexpected Windows port peer");
            portOpens++;
            return new Ax101Ipv6Bridge(host, new Ax101Traffic(Local, peer));
        }, stop.Token);
        try
        {
            await radio.WaitEntered.Task.WaitAsync(Timeout);
            Check(radio.PeerOpens == 1 && radio.PeerCloses == 0 && portOpens == 1 && host.Closed == 0,
                "receiver must have one open station and adapter while suspended");
            if (cancel)
            {
                stop.Cancel();
                await ExpectCancellation(run, stop.Token);
            }
            else
            {
                var disconnect = new IOException("Fixture radio disconnected.");
                radio.Wake.SetException(disconnect);
                try { await run.WaitAsync(Timeout); throw new InvalidDataException("missing disconnect"); }
                catch (IOException error) when (ReferenceEquals(error, disconnect)) { }
            }
            Check(radio.PeerOpens == 1 && radio.PeerCloses == 1 && portOpens == 1 && host.Closed == 1 && radio.Waits == 1,
                "terminated receiver must close both resources exactly once without reopening");
        }
        finally { stop.Cancel(); }
    }

    private static async Task ExpectCancellation(Task run, CancellationToken expected)
    {
        try { await run.WaitAsync(Timeout); throw new InvalidDataException("missing receiver cancellation"); }
        catch (OperationCanceledException error) when (error.CancellationToken == expected) { }
    }

    private static void Check(bool value, string message)
    { if (!value) throw new InvalidDataException(message); }

    private sealed class ReceiverRadio(Ax101AwdlReception mif) : IAx101ReceiverRadio
    {
        internal readonly TaskCompletionSource WaitEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Wake = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Accesses, PeerOpens, PeerCloses, Waits;
        private bool read;
        public ulong LocalMac { get { Accesses++; return Local; } }
        public AwdlChannel DiscoveryChannel { get { Accesses++; return Home; } }
        public long NowUs { get { Accesses++; return mif.ReceivedAtUs; } }
        public bool Supports(AwdlChannel c) { Accesses++; return c == Home; }
        public bool TryTune(AwdlChannel c, long us, out AwdlTuneConfirmation confirmation)
        { Accesses++; confirmation = new(c, us); return c == Home; }
        public bool TryAnnounce(AwdlAnnouncement announcement) { Accesses++; return true; }
        public bool TrySend(AwdlLinkTransmission transmission) { Accesses++; return false; }
        public bool TryOpenPeer(ulong peer) { Accesses++; PeerOpens++; return peer == Peer; }
        public void ClosePeer() { Accesses++; PeerCloses++; }
        public bool TryRead(out Ax101AwdlReception reception)
        {
            Accesses++;
            reception = mif;
            if (read) return false;
            read = true;
            return true;
        }
        public ValueTask WaitAsync(TimeSpan maximumWait, CancellationToken token)
        {
            Accesses++; Waits++;
            Check(maximumWait > TimeSpan.Zero && maximumWait <= TimeSpan.FromMilliseconds(100), "invalid wake interval");
            WaitEntered.SetResult();
            return new(Wake.Task.WaitAsync(token));
        }
    }
}
