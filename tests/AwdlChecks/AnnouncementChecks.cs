using System.Buffers.Binary;
using System.Text;
using MarcoDrop.Awdl;

internal static class AnnouncementChecks
{
    private const ulong Local = 0x020000000001, Peer = 0x020000000002;
    private static readonly AwdlChannel Home = new(44, 128, null);

    public static void Run()
    {
        var announcer = new AwdlAnnouncer(Peer, Home, "MarcoDrop", 0);
        AwdlAnnouncement? packet = null;
        bool Accept(AwdlAnnouncement value) { packet = value; return true; }
        Check(!announcer.TryAnnounce(null, 0, Accept) && packet == null, "unconfirmed radio");
        var mif = Take(announcer, announcer.NextDueUs);
        byte[] bytes = mif.Frame.ToArray();
        Check(mif.Subtype == 3 && mif.Channel == Home && mif.ValidUntilUs > 2048, "initial MIF");
        Check(AwdlAnnouncer.IsDiscoveryMif(bytes, Local, Peer), "initial peer eligibility");
        Check(bytes.AsSpan(4, 18).SequenceEqual(Convert.FromHexString("FFFFFFFFFFFF020000000002002500FF9473")), "fixed broadcast and session address");
        Check(AwdlSchedule.TryReadAction(bytes.AsSpan(24), out var schedule) &&
            schedule.Channels.Count == 16 && schedule.Channels.All(c => c == Home), "advertised fixed home");
        var tags = ReadTags(bytes);
        Check(tags.Keys.SequenceEqual(new byte[] {4, 5, 18, 24, 6, 16, 12, 21}), "MIF control profile");
        Check(Encoding.ASCII.GetString(tags[16], 2, 9) == "MarcoDrop" && tags[16][^2] == 0xc0 &&
            tags[16][^1] == 12 && tags[21].SequenceEqual(new byte[] {0x34, 1}), "desktop version and .local host");
        Check(tags[12].SequenceEqual(Convert.FromHexString("04020200020000000002")), "scope of radio and local path");
        var secondMif = Take(announcer, announcer.NextDueUs);
        Check(secondMif.Subtype == 3, "next-slot midpoint");
        var psf = Take(announcer, announcer.NextDueUs);
        var psfFields = ReadTags(psf.Frame.ToArray());
        Check(psf.Subtype == 0 && !psfFields.ContainsKey(16) && psfFields.ContainsKey(24), "periodic PSF");
        Check(!AwdlAnnouncer.IsDiscoveryMif(psf.Frame.Span, Local, Peer), "PSF cannot open the data station");
        Check(!announcer.TryAnnounce(Home, 100, Accept), "backwards clock");

        var follower = new AwdlAnnouncer(Local, Home, "MarcoDrop-2", 0);
        Check(!follower.TryFollowPeer(Peer, psf.Frame, Home, 100), "PSF cannot establish a peer");
        Check(!follower.TryFollowPeer(Local, mif.Frame, Home, 101), "own address");
        Check(!follower.TryFollowPeer(Peer, mif.Frame, new(6,81,null), 102), "different receive channel");
        var malformed = bytes.ToArray();
        malformed[^2] = 0;
        Check(!AwdlAnnouncer.IsDiscoveryMif(malformed, Local, Peer) &&
            !AwdlAnnouncer.IsDiscoveryMif(bytes[..^5], Local, Peer), "zero/missing version is not a discovery MIF");
        Check(!follower.TryFollowPeer(Peer, malformed, Home, 103), "MIF requires a public version");
        Check(follower.TryFollowPeer(Peer, mif.Frame, Home, 12345), "direct peer wins a tie by MAC");
        Check(follower.TryFollowPeer(Peer, psf.Frame, Home, 13000), "PSF refreshes validated peer");
        var followed = Take(follower, 14000);
        var elected = ReadTags(followed.Frame.ToArray())[24];
        Check(elected[5] == 2 && elected[11] == 2 && elected[16] == 1, "one-hop election");
        Check(!announcer.TryFollowPeer(Local, followed.Frame, Home, 150000), "direct master ignores a follower");
        var fallback = Take(follower, 13000 + AwdlPeerClock.MaxElapsedMicroseconds);
        var own = ReadTags(fallback.Frame.ToArray())[24];
        Check(own[5] == 1 && own[16] == 0, "expired schedule resets master");

        var busy = new AwdlAnnouncer(Local, Home, "x", 0);
        AwdlAnnouncement? attempted = null;
        Check(!busy.TryAnnounce(Home, 0, value => { attempted = value; return false; }), "queue busy");
        Check(busy.NextDueUs > 0 && !busy.TryAnnounce(Home, 1, Accept), "bounded retry");
        var retried = Take(busy, busy.NextDueUs);
        Check(retried.Frame.Span[22] == attempted!.Frame.Span[22] &&
              !retried.Frame.Span[32..36].SequenceEqual(attempted.Frame.Span[32..36]), "fresh timestamp, same sequence on retry");
        var delayed = Take(busy, (1L << 32) + 8192);
        Check(BinaryPrimitives.ReadUInt32LittleEndian(delayed.Frame.Span[32..]) == 8192, "timestamp wrap");
        // A long gap past both timers can produce one occurrence of each, never a burst of missed periods.
        Take(busy, (1L << 32) + 8192);
        Check(busy.NextDueUs > (1L << 32) + 8192, "missed periods skipped");
        var nearLimit = new AwdlAnnouncer(Local, Home, "x", long.MaxValue - 10);
        Check(Take(nearLimit, long.MaxValue - 10).ValidUntilUs == long.MaxValue && nearLimit.NextDueUs == long.MaxValue, "saturated deadline");
    }

    private static Dictionary<byte, byte[]> ReadTags(byte[] frame)
    {
        Dictionary<byte, byte[]> fields = [];
        for (int at = 40; at < frame.Length;)
        {
            int len = BinaryPrimitives.ReadUInt16LittleEndian(frame.AsSpan(at+1));
            fields.Add(frame[at], frame.AsSpan(at+3, len).ToArray());
            at += 3 + len;
        }
        return fields;
    }

    private static AwdlAnnouncement Take(AwdlAnnouncer sender, long at)
    {
        AwdlAnnouncement? sent = null;
        Check(sender.TryAnnounce(Home, at, value => { sent = value; return true; }), "expected due frame");
        return sent!;
    }

    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidDataException("AWDL announcements: " + message);
    }
}
