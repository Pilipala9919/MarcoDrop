using System.Buffers.Binary;
using MarcoDrop.Awdl;

AwdlChannel? listen = null;
AwdlChannel? modeledCapture = null;
bool withNative = args.Length == 6 && args[1] == "--link" && args[4] == "--native-model";
if ((args.Length == 4 || withNative) && args[1] is "--listen" or "--link" &&
    byte.TryParse(args[2], out byte number) && number > 0 &&
    byte.TryParse(args[3], out byte operatingClass) && operatingClass > 0)
{
    if (args[1] == "--link") modeledCapture = new AwdlChannel(number, operatingClass, null);
    else listen = new AwdlChannel(number, operatingClass, null);
}
else if (args.Length != 1)
{
    Console.Error.WriteLine("Usage: AwdlReplay <classic-radiotap.pcap> [--listen|--link <primary-channel> <operating-class> [--native-model <replay-dll>]]");
    return 2;
}

try
{
    using var capture = File.OpenRead(args[0]);
    if (modeledCapture is { } captureChannel)
    {
        using var native = withNative ? new NativeRadioModel(args[5]) : null;
        return LinkReplay.Run(capture, captureChannel, native);
    }
    var stats = new ReplayStats(listen);
    RadiotapCapture.Read(capture, stats.Observe);
    Console.WriteLine($"Capture records: {stats.Records}; AWDL schedules: {stats.Schedules}/{stats.Actions}; " +
                      $"IPv6 datagrams: {stats.Datagrams}; undecoded AWDL payloads: {stats.Undecoded}.");
    foreach (var (duration, count) in stats.SlotDurations)
        Console.WriteLine($"Advertised slot: {duration} us ({count} announcements).");
    if (stats.Predictions > 0)
        Console.WriteLine($"Channel agreed with next same-peer announcement: {stats.MatchingChannels}/{stats.Predictions}.");
    if (listen is { } target)
    {
        Console.WriteLine($"Predicted listening windows on channel {target.Number} (class {target.OperatingClass}): " +
                          $"{stats.Windows}/{stats.Schedules} announcements.");
        if (stats.Windows > 0)
            Console.WriteLine($"Longest predicted wait among matches: {stats.LongestWaitUs} us.");
    }
    return (stats.Schedules != 0 || stats.Datagrams != 0) && stats.Undecoded == 0 ? 0 : 1;
}
catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or
    DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
{
    Console.Error.WriteLine(e.Message);
    return 2;
}

internal sealed class ReplayStats(AwdlChannel? listen)
{
    public long Records { get; private set; }
    public long Actions { get; private set; }
    public long Schedules { get; private set; }
    public long Datagrams { get; private set; }
    public long Undecoded { get; private set; }
    public SortedDictionary<long, long> SlotDurations { get; } = new();
    public long Predictions { get; private set; }
    public long MatchingChannels { get; private set; }
    public long Windows { get; private set; }
    public long LongestWaitUs { get; private set; }
    private readonly Dictionary<ulong, (long TimeUs, AwdlSchedule Schedule)> previous = new();

    public void Observe(long timeUs, ReadOnlyMemory<byte> record)
    {
        Records++;
        var (offset, length, padded) = RadiotapCapture.MacFrame(record.Span);
        if (length < 24) return;
        var mac = record.Slice(offset, length);
        var header = mac.Span;
        ushort control = BinaryPrimitives.ReadUInt16LittleEndian(header);
        // Direct, unencrypted, unfragmented frames. DS traffic, control frames and
        // user identities have no role in replaying the peer's AWDL announcements.
        if ((control & 0x4703) != 0 || (header[22] & 15) != 0) return;
        int subtype = header[0] & 0xfc;
        int headerLength = 24;
        if (subtype == 0x88) headerLength += 2;
        if ((control & 0x8000) != 0 && subtype is 0xd0 or 0x88) headerLength += 4;
        if (padded) headerLength = (headerLength + 3) & ~3;
        if (length <= headerLength) return;
        var body = mac[headerLength..];
        if (subtype == 0xd0 && body.Span.StartsWith((ReadOnlySpan<byte>)[0x7f, 0, 0x17, 0xf2, 8]))
        {
            Actions++;
            if (AwdlSchedule.TryReadAction(body.Span, out var schedule))
            {
                Schedules++;
                long slot = schedule.SlotDurationMicroseconds;
                SlotDurations[slot] = SlotDurations.GetValueOrDefault(slot) + 1;
                if (listen is { } channel && AwdlPeerClock.TryFindListenWindow(schedule, 0, channel, out long wait, out _))
                {
                    Windows++;
                    LongestWaitUs = Math.Max(LongestWaitUs, wait);
                }
                // The source header is used only to pair consecutive announcements in memory.
                // Schedules sometimes change between them; a mismatch is a measurement.
                ulong peer = BinaryPrimitives.ReadUInt32BigEndian(header[10..]) * 65536UL +
                             BinaryPrimitives.ReadUInt16BigEndian(header[14..]);
                if (previous.TryGetValue(peer, out var last) &&
                    AwdlPeerClock.TryPredict(last.Schedule, timeUs - last.TimeUs, out var predicted, out _) &&
                    AwdlPeerClock.TryPredict(schedule, 0, out var observed, out _))
                {
                    Predictions++;
                    if (predicted == observed) MatchingChannels++;
                }
                if (previous.Count < 256 || previous.ContainsKey(peer))
                    previous[peer] = (timeUs, schedule);
            }
            else Undecoded++;
        }
        else if (subtype is 0x08 or 0x88)
        {
            bool aggregate = subtype == 0x88 && (header[24] & 0x80) != 0;
            // Filter by LLC signature (first subframe for an aggregate). This works
            // when an anonymizer rewrites the BSSID.
            int llc = aggregate ? 14 : 0;
            if (body.Length < llc + 8 ||
                !body.Span[llc..].StartsWith((ReadOnlySpan<byte>)[0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0]))
                return;
            if (aggregate && AwdlData.TryReadAmsdu(body, out var packets)) Datagrams += packets.Count;
            else if (!aggregate && AwdlData.TryReadMsdu(body, out _)) Datagrams++;
            else Undecoded++;
        }
    }
}
