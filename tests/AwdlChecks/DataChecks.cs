using System.Buffers.Binary;
using MarcoDrop.Awdl;

internal static class DataChecks
{
    internal static void Run()
    {
        // Empty IPv6 payload with No Next Header, then an ordinary nonempty datagram.
        byte[] empty = Datagram(0);
        byte[] regular = Datagram(37);
        CheckMsdu(ShortFrame(empty), empty);
        CheckMsdu(ShortFrame(regular), regular);
        byte[] extension = Datagram(8);
        extension[6] = 0;  // Hop-by-Hop Options
        extension[40] = 59;
        extension[41] = 0;
        extension.AsSpan(42).Clear(); // Six Pad1 options
        CheckMsdu(ShortFrame(extension), extension);

        // Variable-length opening and closing type-3 tags, a valueless tag, and
        // a tag containing the byte 03 within its value.
        byte[] tagged = TaggedFrame(regular, "0301992500260203ff030255aa");
        CheckMsdu(tagged, regular);
        CheckMsdu(TaggedFrame(empty, "03000300"), empty);
        BadMsdu(TaggedFrame(empty, "0300"));        // Missing closing tag
        BadMsdu(TaggedFrame(empty, "03ff0300"));    // Option beyond input
        BadMsdu(ShortFrame(empty)[..^1]);           // Fewer than 40 IPv6 header bytes
        BadMsdu(ShortFrame(regular)[..^1]);         // Missing last IPv6 payload byte
        BadMsdu([.. ShortFrame(regular), 0]);       // Extra byte outside the declared IPv6 packet
        byte[] shortFrame = ShortFrame(regular);
        foreach (int index in new[] { 0, 1, 2, 3, 5, 6, 7, 8, 9, 12, 13, 14, 15, 16, 20, 21 })
        {
            byte[] changed = (byte[])shortFrame.Clone();
            changed[index] ^= 0x80;
            BadMsdu(changed);
        }
        for (int i = 0; i < 56; i++)
            BadMsdu(ShortFrame(empty)[..i]);

        byte[] largest = Datagram(2248); // 2,304-byte MSDU including LLC/AWDL
        CheckMsdu(ShortFrame(largest), largest);
        BadMsdu(ShortFrame(Datagram(2249)));

        // Covers all four padding widths after nonfinal subframes; nonzero
        // padding is deliberately distinct from the next destination address.
        byte[][] sequence = [Datagram(0), Datagram(1), Datagram(2), Datagram(3), regular];
        byte[][] frames = sequence.Select(ShortFrame).ToArray();
        frames[^1] = tagged;
        byte[] aggregate = Aggregate(frames);
        CheckAggregate(aggregate, sequence);
        CheckAggregate(Aggregate([tagged]), [regular]);
        BadAggregate([]);
        BadAggregate(aggregate[..13]);
        BadAggregate(aggregate[..^1]);              // Earlier good subframes cannot escape
        BadAggregate([.. Aggregate([frames[0]]), 0xee, 0xee]); // Padding after final subframe
        BadAggregate([.. Aggregate([frames[0]]), .. Aggregate([frames[1]])]); // Missing inter-frame pad

        byte[] badSecond = Aggregate([frames[1], frames[2]]);
        int secondStart = badSecond.Length - 14 - frames[2].Length;
        badSecond[secondStart + 12] = 0xff;         // MSDU length exceeds remaining aggregate
        BadAggregate(badSecond);
        badSecond[secondStart + 12] = 0;
        badSecond[secondStart + 14] = 0;            // Unknown LLC after a valid earlier subframe
        BadAggregate(badSecond);
        byte[] limitTail = Datagram(2104);          // 4 * 2,320 + 2,174 = 11,454
        byte[][] atLimit = [largest, largest, largest, largest, limitTail];
        CheckAggregate(Aggregate(atLimit.Select(ShortFrame).ToArray()), atLimit);
        atLimit[^1] = Datagram(2105);
        BadAggregate(Aggregate(atLimit.Select(ShortFrame).ToArray()));
    }

    private static byte[] Datagram(int payloadLength)
    {
        var packet = new byte[40 + payloadLength];
        packet[0] = 0x6a; // Nonzero Traffic Class
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), (ushort)payloadLength);
        packet[6] = payloadLength == 0 ? (byte)59 : (byte)253;
        packet[7] = 64;
        Convert.FromHexString("20010db8000000000000000000000001").CopyTo(packet, 8);
        Convert.FromHexString("20010db8000000000000000000000002").CopyTo(packet, 24);
        for (int i = 40; i < packet.Length; i++)
            packet[i] = (byte)i;
        return packet;
    }

    private static byte[] ShortFrame(byte[] packet) =>
        [.. Convert.FromHexString("aaaa030017f208000304349a000086dd"), .. packet];

    private static byte[] TaggedFrame(byte[] packet, string tags) =>
        [.. Convert.FromHexString("aaaa030017f208000304349a" + tags + "86dd"), .. packet];

    private static byte[] Aggregate(byte[][] frames)
    {
        var bytes = new List<byte>();
        for (int i = 0; i < frames.Length; i++)
        {
            if (i > 0)
                while (bytes.Count % 4 != 0)
                    bytes.Add(0xee);
            bytes.AddRange(Convert.FromHexString("020000000001020000000002"));
            bytes.Add((byte)(frames[i].Length >> 8));
            bytes.Add((byte)frames[i].Length);
            bytes.AddRange(frames[i]);
        }
        return bytes.ToArray();
    }

    private static void CheckMsdu(byte[] frame, byte[] expected)
    {
        if (!AwdlData.TryReadMsdu(frame, out var ip) || !ip.Span.SequenceEqual(expected))
            throw new InvalidOperationException("The IPv6 datagram did not round-trip through its MSDU.");
    }

    private static void BadMsdu(byte[] frame)
    {
        if (AwdlData.TryReadMsdu(frame, out var ip) || !ip.IsEmpty)
            throw new InvalidOperationException("An invalid MSDU returned a datagram.");
    }

    private static void CheckAggregate(byte[] frame, byte[][] expected)
    {
        if (!AwdlData.TryReadAmsdu(frame, out var packets) || packets.Count != expected.Length)
            throw new InvalidOperationException("The aggregate returned an incorrect datagram count.");
        for (int i = 0; i < packets.Count; i++)
            if (!packets[i].Span.SequenceEqual(expected[i]))
                throw new InvalidOperationException($"Aggregate datagram {i} differed.");
    }

    private static void BadAggregate(byte[] frame)
    {
        if (AwdlData.TryReadAmsdu(frame, out var packets) || packets.Count != 0)
            throw new InvalidOperationException("An invalid aggregate returned one or more datagrams.");
    }
}
