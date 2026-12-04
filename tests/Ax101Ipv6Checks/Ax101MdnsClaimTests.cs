using System.Buffers.Binary;
using System.Net;
using System.Text;
using MarcoDrop.Awdl;
using MarcoDrop.Discovery;

internal static class Ax101MdnsClaimTests
{
    private const string Self = "1a0b00000022";
    private const string Remote = "1a0b00000023._airdrop._tcp.local";
    private static readonly byte[] Station = AwdlLink.LinkLocal(0x02dc00000201);

    internal static void Run()
    {
        const int scope = 4;
        var traffic = new Ax101Traffic(0x9265842cda17, Ax101Traffic.MultiPeerSentinelMac);
        var search = new Ax101MdnsBrowser.Search(scope, Self);
        var good = Probe();
        Require(traffic.Allows(good, true), "valid probe reaches the packet observer");
        search.Observe(traffic, good, 100);
        var candidate = search.Resolve(100).Single();
        Require(candidate.Endpoint.Address.Equals(new IPAddress(Station, scope)) && candidate.Endpoint.Port == 8770,
            "authority probe only nominates the actual IPv6 source on its interface, at the direct port");
        Require(search.Resolve(100 + Ax101MdnsBrowser.Search.ClaimLifetimeMs).Count == 0, "probe evidence expires");

        // An unrelated question can have the exact same printable ANY name, as in the .79 log.
        var bare = Ax101MdnsWire.Query(Station, Remote, 255);
        Reject(bare, "ANY alone");
        Reject(Probe(question: Self + "._airdrop._tcp.local"), "our own AirDrop instance");
        Reject(Probe(host: "marcodrop.local"), "authority points to local host");
        Reject(Probe(host: Self + ".local"), "authority points to our instance host");
        Reject(Probe(question: "_airdrop._tcp.local", questionType: 12), "ordinary PTR browse");
        Reject(Probe(question: "abcd._http._tcp.local"), "other service");
        Reject(Probe(authorityOwner: "1a0b00000024._airdrop._tcp.local"), "authority belongs to another instance");
        Reject(Probe(ns: false), "known-answer section is not an authority claim");
        Reject(Probe(claimPort: 0), "unusable SRV record");
        Reject(Probe(extraAddress: traffic.LocalAddress), "authority host has contradictory AAAA");
        Reject(Probe(badSuffix: true), "truncated trailing RR after an otherwise valid claim");
        var corrupt = good.ToArray(); corrupt[^1] ^= 1; Reject(corrupt, "bad UDP checksum");
        var shortHop = good.ToArray(); shortHop[7] = 64; Reject(shortHop, "hop limit");
        var wrongPort = good.ToArray(); BinaryPrimitives.WriteUInt16BigEndian(wrongPort.AsSpan(40), 40000);
        Checksum(wrongPort); Reject(wrongPort, "legacy ephemeral source");
        var wrongDest = good.ToArray(); traffic.LocalAddress.CopyTo(wrongDest, 24); Checksum(wrongDest); Reject(wrongDest, "unicast query");
        var foreign = good.ToArray(); traffic.LocalAddress.CopyTo(foreign, 8); Checksum(foreign); Reject(foreign, "nonremote source");
        var noIdentity = new Ax101MdnsBrowser.Search(scope);
        noIdentity.Observe(traffic, good, 100);
        Require(noIdentity.Resolve(101).Count == 0, "without a known local service ID a probe cannot nominate a peer");
        Console.WriteLine("Scoped mDNS service probe checks passed: authority, interface, checksum, self exclusion and expiry.");

        void Reject(byte[] packet, string label)
        {
            var isolated = new Ax101MdnsBrowser.Search(scope, Self);
            isolated.Observe(traffic, packet, 100);
            Require(isolated.Resolve(101).Count == 0, label);
        }
    }

    private static byte[] Probe(string question = Remote, ushort questionType = 255, string? authorityOwner = null,
        string host = "iphone-phone.local", ushort claimPort = 8770, bool ns = true, byte[]? extraAddress = null, bool badSuffix = false)
    {
        // Build the query and its compressed SRV proposal. The .79 report logged names and length, not RDATA.
        var original = Ax101MdnsWire.Query(Station, question, questionType);
        var wire = new List<byte>(original);
        if (authorityOwner is null) wire.AddRange([0xc0, 12]); else Name(authorityOwner);
        Word(33); Word(1); wire.AddRange([0, 0, 0, 120]);
        int lengthAt = wire.Count; Word(0);
        Word(0); Word(0); Word(claimPort); Name(host);
        wire[lengthAt + 1] = checked((byte)(wire.Count - lengthAt - 2));
        if (extraAddress != null)
        {
            Name(host); Word(28); Word(1); wire.AddRange([0, 0, 0, 120]); Word(16); wire.AddRange(extraAddress);
        }
        if (badSuffix) wire.Add(0xc0);
        byte[] packet = wire.ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(ns ? 56 : 54), 1);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(58), (ushort)(extraAddress != null || badSuffix ? 1 : 0));
        ushort length = checked((ushort)(packet.Length - 40));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44), length);
        Checksum(packet);
        return packet;

        void Word(ushort n) => wire.AddRange([(byte)(n >> 8), (byte)n]);
        void Name(string value)
        {
            foreach (var label in value.Split('.')) { wire.Add((byte)label.Length); wire.AddRange(Encoding.ASCII.GetBytes(label)); }
            wire.Add(0);
        }
    }

    private static void Checksum(byte[] bytes)
    {
        bytes[46] = bytes[47] = 0;
        ushort sum = Ax101Traffic.ComputeTransportChecksum(bytes);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(46), sum == 0 ? ushort.MaxValue : sum);
    }

    private static void Require(bool ok, string label)
    {
        if (!ok) throw new InvalidDataException("mDNS ownership probe check failed: " + label);
    }
}
