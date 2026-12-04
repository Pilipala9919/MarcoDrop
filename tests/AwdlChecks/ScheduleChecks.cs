using System.Buffers.Binary;
using MarcoDrop.Awdl;

internal static class ScheduleChecks
{
    // Rebuild only clock and channel fields. Expected values are observations from frames 1–3
    // of t4t5/owly, commit 658980a647696bdc45ac92e106f83fd9234517fe,
    // tests/captures/discovery-ios26.x-mt7925e-ch44-1.pcap. No packet bytes are embedded.
    public static void Run()
    {
        byte[] firstChannels = [44, 44, 44, 0, 0, 0, 0, 0, 0, 44, 44, 0, 0, 0, 0, 0];
        var inline = Sequence(3, firstChannels, padding: 2);
        var external = Sequence(3, firstChannels, padding: 3);
        var first = CheckSchedule(Action(0, Tag(4, Sync(18, 2510, inline))), 18, 2510, firstChannels);
        Require(first.Channels.Count(x => x.Number == 44) == 5, "PSF channel 44 duty cycle should be 5 of 16 slots");

        // A forward-compatible TLV reader must honor the whole little-endian length of
        // the unknown TLV, even when its payload resembles another channel tag.
        var opaque = new byte[260];
        opaque[1] = 18;
        CheckSchedule(Action(3, Tag(4, Sync(32, 2514, [])), Tag(211, opaque), Tag(18, external)),
            32, 2514, firstChannels);

        // Frame 3 contains two encodings of the same occupied slots. Its legacy center
        // channel is 46 while its separate operating-class sequence advertises 44.
        byte[] legacyChannels = [46, 46, 46, 0, 0, 0, 0, 0, 6, 46, 46, 0, 0, 0, 0, 0];
        byte[] primaryChannels = [44, 44, 44, 0, 0, 0, 0, 0, 6, 44, 44, 0, 0, 0, 0, 0];
        CheckSchedule(Action(0, Tag(4, Sync(6, 2515, Sequence(1, legacyChannels, 2))),
            Tag(18, Sequence(3, primaryChannels, 3))), 6, 2515, primaryChannels);

        var dense = Enumerable.Repeat((byte)44, 16).ToArray();
        CheckSchedule(Action(0, Tag(4, Sync(64, 0, Sequence(0, dense, 0)))), 64, 0, dense);

        var full = Action(0, Tag(4, Sync(18, 2510, inline)), Tag(211, [1, 2]));
        Reject(full[..^1], "truncated unknown TLV");
        Reject(Action(0, Tag(4, Sync(18, 2510, []))), "sync without either channel sequence");
        Reject(Action(0, Tag(18, external)), "sequence without sync");
        Reject(Action(0, Tag(4, Sync(18, 2510, [])), Tag(18, external[..^4])), "incomplete channel entries");
        Reject(Action(0, Tag(4, new byte[28]), Tag(18, external)), "truncated sync fields");

        CheckClock();
        CheckListenWindows();
    }

    private static void CheckClock()
    {
        // Clock case from Owly's public sync.rs tests: AW 401 belongs to slot 100 (index 4).
        byte[] channels = [6, 0, 0, 0, 44, 149, 0, 0, 0, 0, 0, 0, 0, 0, 0, 44];
        var typical = ForClock(20, 401, channels);
        Prediction(typical, 0, 44, 20_480);
        Prediction(typical, 20_479, 44, 1);
        Prediction(typical, 20_480, 149, 65_536);
        Prediction(typical, 20_481, 149, 65_535);
        Prediction(typical, 20_480 + 65_536, 0, 65_536);
        Prediction(typical, 1_048_576, 44, 20_480);
        Require(!AwdlPeerClock.TryPredict(typical, -1, out _, out _), "negative elapsed time");
        Require(!AwdlPeerClock.TryPredict(typical, 1_048_577, out _, out _), "stale schedule");
        Require(!AwdlPeerClock.TryPredict(typical, long.MaxValue, out _, out _), "elapsed time overflow");

        // The final group of four 16-bit AW values uses slot 15; the next group starts at 0.
        var wrapping = ForClock(1, 65_535, channels);
        Prediction(wrapping, 1_023, 44, 1);
        Prediction(wrapping, 1_024, 6, 65_536);
        Prediction(ForClock(64, 0, channels), 0, 6, 65_536);

        foreach (var unsupported in new[]
        {
            ForClock(0, 0, channels), ForClock(20, 401, channels[..8]),
            ForClock(20, 401, channels, period: 8), ForClock(20, 401, channels, presence: 2),
            ForClock(20, 401, channels, step: 1)
        })
            Require(!AwdlPeerClock.TryPredict(unsupported, 0, out _, out _), "unsupported clock shape");
    }

    private static void CheckListenWindows()
    {
        var simple44 = new AwdlChannel(44, null, null);
        var simple6 = new AwdlChannel(6, null, null);
        var class44 = new AwdlChannel(44, 128, null);
        byte[] slots = [44, 0, 0, 6, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        var simple = ForClock(64, 0, slots);
        Window(simple, 1, simple44, 0, 65_535);
        Window(simple, 65_535, simple44, 0, 1);
        Window(simple, 1, simple6, 196_607, 65_536);
        Window(simple, 196_608, simple6, 0, 65_536);
        NoWindow(simple, 65_536, simple44); // Next match begins exactly at the horizon.
        NoWindow(simple, 0, new AwdlChannel(149, null, null));
        NoWindow(simple, 0, default);
        NoWindow(simple, long.MinValue, simple44);
        NoWindow(simple, AwdlPeerClock.MaxElapsedMicroseconds, simple44);
        NoWindow(simple, long.MaxValue, simple44);

        // The sequence starts partway through slot 4. Its final occurrence within the
        // horizon is therefore shorter than a slot, both when sought and when already active.
        byte[] partialSlots = [0, 0, 0, 0, 44, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        var partial = ForClock(20, 401, partialSlots);
        Window(partial, 1_048_576 - 45_056 - 1, simple44, 1, 45_056);
        Window(partial, 1_048_575, simple44, 0, 1);
        Window(ForClock(1, 65_535, slots), 0, simple44, 1_024, 65_536);

        var explicitClass = ForClock(64, 0, slots, encoding: 3);
        Window(explicitClass, 0, class44, 0, 65_536);
        NoWindow(explicitClass, 0, new AwdlChannel(44, 81, null));
        NoWindow(explicitClass, 0, new AwdlChannel(44, 0, null));
        NoWindow(explicitClass, 0, simple44);
        NoWindow(simple, 0, class44);
        var legacy = ForClock(64, 0, slots, encoding: 1);
        NoWindow(legacy, 0, simple44);
        NoWindow(legacy, 0, legacy.Channels[0]);
        NoWindow(ForClock(64, 0, slots[..8]), 0, simple44);
    }

    private static void Window(AwdlSchedule schedule, long elapsed, AwdlChannel listen, long wait, long duration)
    {
        Require(AwdlPeerClock.TryFindListenWindow(schedule, elapsed, listen, out var actualWait, out var actualDuration),
            $"missing listen window after {elapsed} microseconds");
        Require(actualWait == wait && actualDuration == duration && duration > 0,
            $"listen window after {elapsed} microseconds");
    }

    private static void NoWindow(AwdlSchedule schedule, long elapsed, AwdlChannel listen)
    {
        Require(!AwdlPeerClock.TryFindListenWindow(schedule, elapsed, listen, out var wait, out var duration) &&
            wait == 0 && duration == 0, $"unexpected listen window after {elapsed} microseconds");
    }

    private static AwdlSchedule ForClock(ushort down, ushort counter, byte[] channels,
        ushort period = 16, byte presence = 4, byte step = 3, byte encoding = 0)
    {
        var sequence = Sequence(encoding, channels, 0);
        sequence[3] = step;
        var sync = Sync(down, counter, sequence);
        BinaryPrimitives.WriteUInt16LittleEndian(sync.AsSpan(5), period);
        sync[27] = presence;
        if (!AwdlSchedule.TryReadAction(Action(0, Tag(4, sync)), out var schedule) || schedule is null)
            throw new InvalidOperationException("Could not build clock check schedule");
        return schedule;
    }

    private static void Prediction(AwdlSchedule schedule, long elapsed, byte channelNumber, long remaining)
    {
        Require(AwdlPeerClock.TryPredict(schedule, elapsed, out var channel, out var toNext), "clock prediction");
        Require(channel.Number == channelNumber && toNext == remaining, $"prediction after {elapsed} microseconds");
    }

    private static AwdlSchedule CheckSchedule(byte[] body, ushort down, ushort counter, byte[] expectedChannels)
    {
        if (!AwdlSchedule.TryReadAction(body, out var schedule) || schedule is null)
            throw new InvalidOperationException($"Could not decode schedule for counter {counter}");
        Require(schedule.PeriodTu == 16 && schedule.PresenceMode == 4, "AW period or presence mode");
        Require(schedule.DownCounterTu == down && schedule.AwCounter == counter, "EAW countdown or AW counter");
        Require(schedule.SlotDurationMicroseconds == 65_536, "slot duration");
        Require(schedule.TimeToBoundaryMicroseconds == down * 1024L, "time to next EAW boundary");
        Require(schedule.Channels.Count == expectedChannels.Length, "number of channel slots");
        for (var i = 0; i < expectedChannels.Length; i++)
            Require(schedule.Channels[i].Number == expectedChannels[i], $"channel in slot {i} for AW counter {counter}");
        return schedule;
    }

    private static void Require(bool success, string description)
    {
        if (!success) throw new InvalidOperationException($"AWDL schedule check failed: {description}");
    }

    private static void Reject(byte[] body, string description) =>
        Require(!AwdlSchedule.TryReadAction(body, out _), description);

    private static byte[] Action(byte subtype, params byte[][] tags)
    {
        byte[] header = [0x7f, 0x00, 0x17, 0xf2, 8, 0x10, subtype, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        return [.. header, .. tags.SelectMany(tag => tag)];
    }

    private static byte[] Tag(byte type, byte[] value)
    {
        var result = new byte[3 + value.Length];
        result[0] = type;
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(1), checked((ushort)value.Length));
        value.CopyTo(result, 3);
        return result;
    }

    private static byte[] Sync(ushort down, ushort counter, byte[] inlineSequence)
    {
        var value = new byte[33 + inlineSequence.Length];
        value[0] = value[3] = 44;
        BinaryPrimitives.WriteUInt16LittleEndian(value.AsSpan(1), down);
        BinaryPrimitives.WriteUInt16LittleEndian(value.AsSpan(5), 16);
        value[27] = 4;
        BinaryPrimitives.WriteUInt16LittleEndian(value.AsSpan(29), counter);
        inlineSequence.CopyTo(value, 33);
        return value;
    }

    private static byte[] Sequence(byte encoding, byte[] channels, int padding)
    {
        var bytes = new List<byte> { checked((byte)(channels.Length - 1)), encoding, 0, 3, 0xff, 0xff };
        foreach (var channel in channels)
        {
            if (encoding == 1) bytes.Add(channel switch { 46 => 0x1d, 6 => 0x2b, _ => 0 });
            bytes.Add(channel);
            if (encoding == 3) bytes.Add(channel switch { 44 => 128, 6 => 81, _ => 0 });
        }
        bytes.AddRange(new byte[padding]);
        return bytes.ToArray();
    }
}
