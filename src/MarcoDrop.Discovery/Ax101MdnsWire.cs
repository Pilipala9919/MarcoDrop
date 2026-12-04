using System.Buffers.Binary;
using System.Net;
using System.Text;
using static MarcoDrop.Discovery.AirDropPeerBrowser;

namespace MarcoDrop.Discovery;

internal static class Ax101MdnsWire
{
    private static ushort U16(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt16BigEndian(data[offset..]);

    internal static byte[] Query(byte[] local, string owner, ushort type)
    {
        using var dns = new MemoryStream();
        dns.Write(new byte[] { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
        foreach (var label in owner.Split('.'))
        {
            var bytes = Encoding.UTF8.GetBytes(label);
            if (bytes.Length is 0 or > 63) throw new ArgumentException("Invalid DNS label.", nameof(owner));
            dns.WriteByte((byte)bytes.Length);
            dns.Write(bytes);
        }
        dns.Write(new byte[] { 0, (byte)(type >> 8), (byte)type, 0, 1 }); // QM, IN
        var packet = new byte[48 + dns.Length];
        packet[0] = 0x60;
        packet[6] = 17;
        packet[7] = 255;
        local.CopyTo(packet, 8);
        packet[24] = 0xff;
        packet[25] = 0x02;
        packet[39] = 0xfb;
        var span = packet.AsSpan();
        ushort length = (ushort)(packet.Length - 40);
        BinaryPrimitives.WriteUInt16BigEndian(span[4..], length);
        BinaryPrimitives.WriteUInt16BigEndian(span[40..], 5353);
        BinaryPrimitives.WriteUInt16BigEndian(span[42..], 5353);
        BinaryPrimitives.WriteUInt16BigEndian(span[44..], length);
        dns.ToArray().CopyTo(packet, 48);
        ushort sum = Ax101Traffic.ComputeTransportChecksum(packet);
        BinaryPrimitives.WriteUInt16BigEndian(span[46..], sum == 0 ? ushort.MaxValue : sum);
        return packet;
    }

    // Decode the whole datagram before publishing any data. A malformed suffix
    // must not make the first records look like a valid service response.
    internal static bool TryReadAnswers(ReadOnlySpan<byte> dns, List<Answer> answers)
    {
        if (dns.Length < 12 || U16(dns, 0) != 0 || (U16(dns, 2) & 0xf80f) != 0x8000) return false;
        int questions = U16(dns, 4), an = U16(dns, 6), ns = U16(dns, 8), ar = U16(dns, 10);
        if (questions > 32 || an + ns + ar > 128) return false;
        int offset = 12;
        for (int i = 0; i < questions; i++)
        {
            if (!TryDecodeDnsName(dns, offset, out _, out offset) || offset + 4 > dns.Length) return false;
            offset += 4;
        }
        var decoded = new List<Answer>();
        for (int i = 0; i < an + ns + ar; i++)
        {
            if (!TryDecodeDnsName(dns, offset, out string owner, out offset) || offset + 10 > dns.Length) return false;
            ushort type = U16(dns, offset), rrClass = U16(dns, offset + 2);
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(dns[(offset + 4)..]);
            int length = U16(dns, offset + 8);
            offset += 10;
            int end = offset + length;
            if (end > dns.Length) return false;
            if ((i < an || i >= an + ns) && (rrClass & 0x7fff) == 1)
            {
                bool flush = (rrClass & 0x8000) != 0;
                switch (type)
                {
                    case Ptr:
                    case Srv:
                        int nameAt = type == Srv ? offset + 6 : offset;
                        if (nameAt >= end || !TryDecodeDnsName(dns, nameAt, out var name, out int consumed) || consumed != end)
                            return false;
                        decoded.Add(new(owner, type, name, type == Srv ? U16(dns, offset + 4) : 0, ttl, flush));
                        break;
                    case Txt:
                        for (int field = offset; field < end;)
                        {
                            int size = dns[field++];
                            if (field + size > end) return false;
                            string text = Encoding.UTF8.GetString(dns.Slice(field, size));
                            if (text.StartsWith("flags=", StringComparison.OrdinalIgnoreCase))
                                decoded.Add(new(owner, type, text[6..], 0, ttl, flush));
                            field += size;
                        }
                        break;
                    case Aaaa:
                        if (length != 16) return false;
                        decoded.Add(new(owner, type, new IPAddress(dns.Slice(offset, 16)).ToString(), 0, ttl, flush));
                        break;
                }
            }
            offset = end;
        }
        if (offset != dns.Length) return false;
        answers.AddRange(decoded);
        return true;
    }
}
