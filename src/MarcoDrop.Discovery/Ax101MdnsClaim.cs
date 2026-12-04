using System.Buffers.Binary;
using System.Net;
using static MarcoDrop.Discovery.AirDropPeerBrowser;

namespace MarcoDrop.Discovery;

// A DNS-SD ownership probe includes the proposed unique record in the authority section.
// An ANY question by itself tells us nothing about who owns that instance.
internal static class Ax101MdnsClaim
{
    internal const int DirectDiscoverPort = 8770;
    private static readonly byte[] Multicast = IPAddress.Parse("ff02::fb").GetAddressBytes();
    private static ushort Word(ReadOnlySpan<byte> data, int offset) => BinaryPrimitives.ReadUInt16BigEndian(data[offset..]);

    internal static bool ClaimsRemoteService(ReadOnlySpan<byte> packet, string? localId)
    {
        if (localId is not { Length: 12 } || !localId.All(char.IsAsciiHexDigit) ||
            packet.Length is < 60 or > 2288 || packet[0] >> 4 != 6 || packet[6] != 17 || packet[7] != 255 ||
            !packet[24..40].SequenceEqual(Multicast) || Word(packet, 4) != packet.Length - 40 ||
            Word(packet, 44) != packet.Length - 40 || Word(packet, 40) != 5353 || Word(packet, 42) != 5353 ||
            Word(packet, 46) == 0 || !Ax101Traffic.VerifyTransportChecksum(packet)) return false;
        var dns = packet[48..];
        int qd = Word(dns, 4), an = Word(dns, 6), ns = Word(dns, 8), ar = Word(dns, 10);
        if (Word(dns, 0) != 0 || Word(dns, 2) != 0 || qd is < 1 or > 32 || ns == 0 || an + ns + ar > 128) return false;

        var questioned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int at = 12;
        for (int i = 0; i < qd; i++)
        {
            if (!TryDecodeDnsName(dns, at, out string name, out at) || at + 4 > dns.Length) return false;
            if (Word(dns, at) == 255 && (Word(dns, at + 2) & 0x7fff) == 1 &&
                name.Length == 13 + Service.Length && name.EndsWith("." + Service, StringComparison.OrdinalIgnoreCase) &&
                name[..12].All(char.IsAsciiHexDigit) && !name[..12].Equals(localId, StringComparison.OrdinalIgnoreCase))
                questioned.Add(name);
            at += 4;
        }
        if (questioned.Count == 0) return false;
        var claimedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var foreignAddresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < an + ns + ar; i++)
        {
            if (!TryDecodeDnsName(dns, at, out string owner, out at) || at + 10 > dns.Length) return false;
            int type = Word(dns, at), rrClass = Word(dns, at + 2) & 0x7fff;
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(dns[(at + 4)..]);
            int size = Word(dns, at + 8);
            at += 10;
            int end = at + size;
            if (end > dns.Length) return false;
            switch (type)
            {
                case Srv:
                    if (size < 7 || !TryDecodeDnsName(dns, at + 6, out string host, out int srvEnd) || srvEnd != end) return false;
                    if (i >= an && i < an + ns && rrClass == 1 && ttl > 0 && questioned.Contains(owner) &&
                        Word(dns, at + 4) != 0 && ValidRemoteHost(host, localId))
                        claimedHosts.Add(host);
                    break;
                case Aaaa:
                    if (size != 16) return false;
                    if (rrClass == 1 && !dns[at..end].SequenceEqual(packet[8..24])) foreignAddresses.Add(owner);
                    break;
                case Txt:
                    if (size == 0) return false;
                    for (int field = at; field < end;)
                    {
                        int count = dns[field++];
                        field += count;
                        if (field > end) return false;
                    }
                    break;
                case Ptr:
                case 2: // NS
                case 5: // CNAME
                    if (!TryDecodeDnsName(dns, at, out _, out int nameEnd) || nameEnd != end) return false;
                    break;
                case 1: // A
                    if (size != 4) return false;
                    break;
                // Other record types are opaque and cannot contribute evidence.
            }
            at = end;
        }
        claimedHosts.ExceptWith(foreignAddresses);
        return at == dns.Length && claimedHosts.Count != 0;
    }

    private static bool ValidRemoteHost(string host, string localId) =>
        host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) && host.Length > 6 &&
        !host[..^6].Contains('.') && !host.Equals("marcodrop.local", StringComparison.OrdinalIgnoreCase) &&
        !host[..^6].Equals(localId, StringComparison.OrdinalIgnoreCase);
}
