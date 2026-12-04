using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;

namespace MarcoDrop.Awdl;

public readonly record struct AwdlChannel(byte Number, byte? OperatingClass, byte? LegacyFlags);

/// <summary>Timing and channel information from a single peer announcement.</summary>
public sealed class AwdlSchedule
{
    private const int SyncPrefixLength = 33;
    private const long MicrosecondsPerTu = 1024;

    private AwdlSchedule(ReadOnlySpan<byte> sync, byte windowsPerSlotMinusOne, AwdlChannel[] channels)
    {
        NextChannel = sync[0];
        DownCounterTu = U16(sync[1..]);
        PeriodTu = U16(sync[5..]);
        PresenceMode = sync[27];
        AwCounter = U16(sync[29..]);
        SlotDurationMicroseconds = (windowsPerSlotMinusOne + 1L) * PeriodTu * MicrosecondsPerTu;
        Channels = Array.AsReadOnly(channels);
    }

    public byte NextChannel { get; }
    public ushort PeriodTu { get; }
    public byte PresenceMode { get; }
    public ushort DownCounterTu { get; }
    public ushort AwCounter { get; }
    public long TimeToBoundaryMicroseconds => DownCounterTu * MicrosecondsPerTu;
    public long SlotDurationMicroseconds { get; }
    public IReadOnlyList<AwdlChannel> Channels { get; }

    /// <summary>Starts at the vendor action category, after the 802.11 header and before any FCS.</summary>
    public static bool TryReadAction(ReadOnlySpan<byte> body, [NotNullWhen(true)] out AwdlSchedule? schedule)
    {
        schedule = null;
        if (body.Length is < 16 or > 65535 ||
            !body.StartsWith((ReadOnlySpan<byte>)[0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10]) ||
            body[6] is not (0 or 3))
            return false;

        ReadOnlySpan<byte> sync = default;
        ReadOnlySpan<byte> separateSequence = default;
        var tags = body[16..];
        while (!tags.IsEmpty)
        {
            if (tags.Length < 3)
            {
                if (tags.ContainsAnyExcept((byte)0)) return false;
                break;
            }
            int length = U16(tags[1..]);
            if (length > tags.Length - 3) return false;
            var value = tags.Slice(3, length);
            switch (tags[0])
            {
                case 4:
                    if (!sync.IsEmpty || value.Length < SyncPrefixLength) return false;
                    sync = value;
                    break;
                case 18:
                    if (!separateSequence.IsEmpty || value.IsEmpty) return false;
                    separateSequence = value;
                    break;
            }
            tags = tags[(3 + length)..];
        }

        if (sync.IsEmpty || U16(sync[5..]) == 0 || sync[27] == 0 ||
            U16(sync[1..]) > U16(sync[5..]) * sync[27])
            return false;

        var embedded = sync[SyncPrefixLength..];
        var primary = separateSequence.IsEmpty ? embedded : separateSequence;
        if (!TryReadChannels(primary, out var channels)) return false;
        if (!separateSequence.IsEmpty && !embedded.IsEmpty)
        {
            // Older embedded encodings can describe a center channel while the standalone
            // operating-class list gives the primary channel. Use the standalone announcement.
            if (!TryReadChannels(embedded, out _)) return false;
        }

        schedule = new AwdlSchedule(sync, primary[3], channels);
        return true;
    }

    private static bool TryReadChannels(ReadOnlySpan<byte> value, out AwdlChannel[] channels)
    {
        channels = [];
        if (value.Length < 6 || value[1] is not (0 or 1 or 3) ||
            value[2] != 0 || U16(value[4..]) != ushort.MaxValue)
            return false;
        int count = 1 + value[0];
        int width = value[1] == 0 ? 1 : 2;
        int end = 6 + count * width;
        if (end > value.Length || value.Length - end > 3 || value[end..].ContainsAnyExcept((byte)0))
            return false;
        channels = new AwdlChannel[count];
        for (int i = 0, p = 6; i < count; i++, p += width)
            channels[i] = value[1] switch
            {
                1 => new AwdlChannel(value[p + 1], null, value[p]),
                3 => new AwdlChannel(value[p], value[p + 1], null),
                _ => new AwdlChannel(value[p], null, null)
            };
        return true;
    }

    private static ushort U16(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt16LittleEndian(bytes);
}
