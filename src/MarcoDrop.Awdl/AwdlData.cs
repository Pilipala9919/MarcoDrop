using System.Buffers.Binary;

namespace MarcoDrop.Awdl;

/// <summary>Reads AWDL IPv6 data from complete MSDUs without an outer 802.11 header or FCS.</summary>
public static class AwdlData
{
    // Bound work and returned slices even when called with an arbitrary offline capture.
    // 2,304 bytes is the non-mesh Wi-Fi MSDU limit; 11,454 is the VHT MPDU ceiling.
    private const int MaximumMsduLength = 2304;
    private const int MaximumAggregateLength = 11454;
    private const int AggregateHeaderLength = 14;
    private const int Ipv6HeaderLength = 40;

    // OWL short data header: Apple LLC/SNAP, data marker, two sequence bytes,
    // two reserved bytes, then a network-order EtherType.
    // https://github.com/seemoo-lab/owl/blob/da255a70f221784c836d943dd3f243bc798f223b/src/tx.c#L31-L45
    private static ReadOnlySpan<byte> DataPrefix => [0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00, 0x03, 0x04];

    /// <summary>On success, ipv6 borrows the complete datagram from the caller's buffer.</summary>
    public static bool TryReadMsdu(ReadOnlyMemory<byte> payload, out ReadOnlyMemory<byte> ipv6)
    {
        ipv6 = default;
        var bytes = payload.Span;
        if (bytes.Length < 16 + Ipv6HeaderLength || bytes.Length > MaximumMsduLength ||
            !bytes.StartsWith(DataPrefix))
            return false;

        const int optionsOffset = 12; // LLC, data marker and sequence precede the options.
        int etherTypeOffset = optionsOffset + 2;
        if (bytes[optionsOffset] == 3)
        {
            // The long form starts and ends with a type-3 short TLV. Skip each bounded
            // value without interpreting optional metadata.
            // https://github.com/wireshark/wireshark/blob/v4.4.0/epan/dissectors/packet-awdl.c#L1369-L1404
            int offset = optionsOffset;
            while (true)
            {
                if (bytes.Length - offset < 2)
                    return false;
                byte type = bytes[offset];
                int end = offset + 2 + bytes[offset + 1];
                if (end > bytes.Length)
                    return false;
                if (type == 3 && offset != optionsOffset)
                {
                    etherTypeOffset = end;
                    break;
                }
                offset = end;
            }
        }
        else if (bytes[optionsOffset] != 0 || bytes[optionsOffset + 1] != 0)
        {
            return false;
        }

        if (bytes.Length - etherTypeOffset < 2 + Ipv6HeaderLength ||
            BinaryPrimitives.ReadUInt16BigEndian(bytes[etherTypeOffset..]) != 0x86dd)
            return false;

        int ipOffset = etherTypeOffset + 2;
        var packet = bytes[ipOffset..];
        int bodyLength = BinaryPrimitives.ReadUInt16BigEndian(packet[4..]);
        if ((packet[0] >> 4) != 6 || packet.Length != Ipv6HeaderLength + bodyLength)
            return false;

        ipv6 = payload[ipOffset..];
        return true;
    }

    /// <summary>On success, returns borrowed datagrams in order. Any bad subframe yields an empty result.</summary>
    public static bool TryReadAmsdu(ReadOnlyMemory<byte> payload, out IReadOnlyList<ReadOnlyMemory<byte>> ipv6Packets)
    {
        ipv6Packets = Array.Empty<ReadOnlyMemory<byte>>();
        if (payload.IsEmpty || payload.Length > MaximumAggregateLength)
            return false;

        var packets = new List<ReadOnlyMemory<byte>>();
        while (payload.Length >= AggregateHeaderLength)
        {
            // Destination and source MAC occupy 12 bytes, followed by the MSDU length.
            int length = BinaryPrimitives.ReadUInt16BigEndian(payload.Span[12..]);
            int subframeLength = AggregateHeaderLength + length;
            if (subframeLength > payload.Length ||
                !TryReadMsdu(payload.Slice(AggregateHeaderLength, length), out var packet))
                return false;

            packets.Add(packet);
            if (subframeLength == payload.Length)
            {
                ipv6Packets = packets;
                return true;
            }

            // Each nonfinal subframe is rounded up to four octets. Padding contents
            // have no protocol meaning; a final subframe ends immediately after its MSDU.
            int next = (subframeLength + 3) & ~3;
            if (next >= payload.Length)
                return false;
            payload = payload[next..];
        }
        return false;
    }
}
