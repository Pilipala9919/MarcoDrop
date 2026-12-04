using System.Buffers.Binary;

internal static class RadiotapCapture
{
    // A single buffer is reused; the consumer must finish examining it before returning.
    public static void Read(Stream source, Action<long, ReadOnlyMemory<byte>> observe)
    {
        Span<byte> header = stackalloc byte[24];
        source.ReadExactly(header);
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (magic is not (0xa1b2c3d4 or 0xa1b23c4d or 0xd4c3b2a1 or 0x4d3cb2a1))
            throw new InvalidDataException("Expected classic PCAP.");
        bool little = magic is 0xa1b2c3d4 or 0xa1b23c4d;
        bool nanos = magic is 0xa1b23c4d or 0x4d3cb2a1;
        uint UInt32(ReadOnlySpan<byte> data) => little ? BinaryPrimitives.ReadUInt32LittleEndian(data)
                                                      : BinaryPrimitives.ReadUInt32BigEndian(data);
        ushort UInt16(ReadOnlySpan<byte> data) => little ? BinaryPrimitives.ReadUInt16LittleEndian(data)
                                                        : BinaryPrimitives.ReadUInt16BigEndian(data);
        if (UInt16(header[4..]) != 2 || UInt16(header[6..]) != 4 || UInt32(header[20..]) != 127)
            throw new InvalidDataException("Expected PCAP v2.4 with radiotap link type 127.");
        uint snapLength = UInt32(header[16..]);
        byte[] packet = new byte[Math.Min(snapLength, 262144u)];
        Span<byte> record = stackalloc byte[16];
        while (source.Read(record[..1]) == 1)
        {
            source.ReadExactly(record[1..]);
            uint captured = UInt32(record[8..]);
            if (captured > packet.Length || captured != UInt32(record[12..]))
                throw new InvalidDataException("Packet exceeds the replay limit or was truncated in capture.");
            source.ReadExactly(packet.AsSpan(0, (int)captured));
            uint fractional = UInt32(record[4..]);
            if (fractional >= (nanos ? 1_000_000_000u : 1_000_000u))
                throw new InvalidDataException("Invalid PCAP timestamp.");
            long timestampUs = UInt32(record) * 1_000_000L + (nanos ? fractional / 1000 : fractional);
            observe(timestampUs, packet.AsMemory(0, (int)captured));
        }
    }

    public static (int Offset, int Length, bool Padded) MacFrame(ReadOnlySpan<byte> data)
    {
        var r = FrameInfo(data);
        return (r.Offset, r.Length, r.Padded);
    }

    public static (int Offset, int Length, bool Padded, ushort? FrequencyMhz) FrameInfo(ReadOnlySpan<byte> data)
    {
        if (data.Length < 8 || data[0] != 0) throw new InvalidDataException("Invalid radiotap header.");
        int end = BinaryPrimitives.ReadUInt16LittleEndian(data[2..]);
        if (end < 8 || end > data.Length) throw new InvalidDataException("Invalid radiotap length.");
        uint firstWord = BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);
        uint word = firstWord;
        int p = 8;
        while ((word & 0x80000000) != 0)
        {
            if (p > end - 4) throw new InvalidDataException("Truncated radiotap presence bitmap.");
            word = BinaryPrimitives.ReadUInt32LittleEndian(data[p..]);
            p += 4;
        }

        byte flags = 0;
        if ((firstWord & 1) != 0) p = ((p + 7) & ~7) + 8; // TSFT aligns to 8.
        if ((firstWord & 2) != 0)
        {
            if (p >= end) throw new InvalidDataException("Missing radiotap flags.");
            flags = data[p++];
        }
        if ((firstWord & 4) != 0) p++; // Legacy rate.
        ushort? frequency = null;
        if ((firstWord & 8) != 0)
        {
            p = (p + 1) & ~1;
            if (end - p < 4) throw new InvalidDataException("Truncated radiotap channel.");
            frequency = BinaryPrimitives.ReadUInt16LittleEndian(data[p..]);
        }
        if (p > end) throw new InvalidDataException("Truncated radiotap field.");
        int length = data.Length - end - ((flags & 0x10) == 0 ? 0 : 4);
        if (length < 0) throw new InvalidDataException("Truncated frame check sequence.");
        return (end, (flags & 0x40) != 0 ? 0 : length, (flags & 0x20) != 0, frequency);
    }
}
