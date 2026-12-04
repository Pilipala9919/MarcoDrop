using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using MarcoDrop.Discovery;
using static MarcoDrop.Discovery.AirDropPeerBrowser;

internal static class AirDropBrowseChecks
{
    internal static void Run()
    {
        Ax101MdnsBrowseChecks.Run();
        const string instance = "a91." + Service;
        const string target = "phone.local";
        const int port = 49973;
        var peer = IPAddress.Parse("fe80::123%9");
        var set = new Records();
        void Add(string owner, ushort type, string value, int p = 0, uint ttl = 10) =>
            set.Apply(new Answer(owner, type, value, p, ttl), 0);
        void Check(bool condition, string reason)
        {
            if (!condition) throw new InvalidOperationException("AirDrop mDNS: " + reason);
        }
        Add(target, Aaaa, "fe80::124");
        Add(instance, Srv, target, port);
        Add(Service, Ptr, instance);
        Check(set.Resolve(peer, 0).Count == 0, "other phone returned");
        Add(target, Aaaa, "fe80::123");
        var found = set.Resolve(peer, 0).Single();
        Check(found.Endpoint.Equals(new IPEndPoint(peer, port)) && found.SupportsDvZip is null, "port and scope");
        Add(instance, Txt, "bad");
        Add(instance, Txt, "8", ttl: 2);
        Check(set.Resolve(peer, 1).Single().SupportsDvZip == false, "gzip only");
        Add(instance, Txt, "8", ttl: 0);
        Add(instance, Txt, "10", ttl: 2);
        Check(set.Resolve(peer, 1).Single().SupportsDvZip == true, "DVZip support");
        Check(set.Resolve(peer, 2000).Single().SupportsDvZip is null, "TXT expiry");
        Add(instance, Srv, "second.local", port);
        Check(set.Resolve(peer, 1).Count == 0, "ambiguous SRV");
        Add(instance, Srv, "second.local", port, ttl: 0);
        Add(instance, Txt, "10", ttl: 0);
        Add(instance, Txt, "0");
        Check(set.Resolve(peer, 1).Count == 0, "incompatible flags");
        Add(instance, Txt, "0", ttl: 0);
        Add(Service, Ptr, instance, ttl: 0);
        Check(set.Resolve(peer, 1).Count == 0, "goodbye");
        Add(Service.ToUpperInvariant() + ".", Ptr, instance.ToUpperInvariant() + ".");
        Check(set.Resolve(peer, 9999).Count == 1 && set.Resolve(peer, 10000).Count == 0, "name case and TTL");
        // A multi-peer binding has no single peer IP. Only the live interface's
        // AWDL stations may be offered to the subsequent TLS Discover probe.
        const ulong localMac = 0x020000000003, firstMac = 0x0a3456789abc, secondMac = 0x0a3456789abd;
        var multiple = new Ax101Traffic(localMac, Ax101Traffic.MultiPeerSentinelMac);
        var single = new Ax101Traffic(localMac, firstMac);
        IPAddress Station(ulong mac) => new(MarcoDrop.Awdl.AwdlLink.LinkLocal(mac));
        foreach (ulong mac in new[] { localMac, firstMac, secondMac, Ax101Traffic.MultiPeerSentinelMac })
            Add(target, Aaaa, Station(mac).ToString());
        var actual = set.Resolve(9, ip => multiple.AcceptsReceiver(ip.GetAddressBytes()), 1).Select(p => p.Endpoint.Address);
        var expected = new[] { firstMac, secondMac }.Select(mac => new IPAddress(Station(mac).GetAddressBytes(), 9));
        Check(actual.ToHashSet().SetEquals(expected), "multi-peer search must reject self, sentinel and non-AWDL addresses");
        Check(set.Resolve(9, ip => single.AcceptsReceiver(ip.GetAddressBytes()), 1).Single().Endpoint.Address.Equals(expected.First()),
            "single-peer binding must continue to isolate its selected station");
        if (OperatingSystem.IsWindows()) CheckWindowsRecords(peer, port);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void CheckWindowsRecords(IPAddress peer, int port)
    {
        static byte[] Name(string value) => value.Split('.').SelectMany(s =>
            new byte[] { (byte)s.Length }.Concat(Encoding.ASCII.GetBytes(s))).Append((byte)0).ToArray();
        var wire = new List<byte> { 0, 0, 0x84, 0, 0, 0, 4, 0, 0, 0, 0, 0 };
        void Answer(string owner, ushort type, byte[] data)
        {
            wire.AddRange(Name(owner));
            wire.AddRange([(byte)(type >> 8), (byte)type, 0, 1, 0, 0, 0, 10, (byte)(data.Length >> 8), (byte)data.Length]);
            wire.AddRange(data);
        }
        string instance = "abc." + Service;
        Answer(Service, Ptr, Name(instance));
        Answer(instance, Srv, [0, 0, 0, 0, (byte)(port >> 8), (byte)port, .. Name("phone.local")]);
        Answer(instance, Txt, [8, .. "flags=10"u8]);
        Answer("phone.local", Aaaa, peer.GetAddressBytes());
        var status = DnsExtractRecordsFromMessage_W(wire.ToArray(), (ushort)wire.Count, out var native);
        if (status != 0) throw new InvalidDataException($"Windows DNS test response: {status}");
        try
        {
            var records = new Records();
            ScopedMdnsQuery.VisitRecords(native, a => records.Apply(a, 0));
            var resolved = records.Resolve(peer, 1).Single();
            if (!resolved.Endpoint.Equals(new IPEndPoint(peer, port)) || resolved.SupportsDvZip != true)
                throw new InvalidDataException("Windows DNS_RECORD marshalling mismatch");
        }
        finally { DnsFree(native, 1); }

        // Direct mDNS authoritative response (PTR + SRV + TXT flags=142 + AAAA in Answer, uncompressed NSEC in Additional)
        // matches RFC 6762 / RFC 4034 §4.1.1 / Apple mDNSResponder wire format.
        byte[] directWire = AirDropAdvertisement.BuildServiceResponse(
            "1a0b0000001e", "MarcoDrop.local", IPAddress.Parse("fe80::1c0:ff:fe00:3456"), 8773, "142", alive: true);
        // Strip uncompressed NSEC record (owner 17B + fixed 10B + nextName 17B + bitmap 8B = 52B) and convert header/class for DnsExtractRecordsFromMessage_W
        const int nsecBytes = 17 + 10 + 17 + 8;
        byte[] dnsCompat = [.. directWire[..(directWire.Length - nsecBytes)]];
        dnsCompat[6] = 4; // AnswerCount (host little-endian) = 4
        dnsCompat[7] = 0;
        dnsCompat[10] = 0; // AdditionalCount = 0
        dnsCompat[11] = 0;
        for (int b = 12; b + 3 < dnsCompat.Length; b++)
        {
            if (dnsCompat[b] == 0 && (dnsCompat[b + 1] is 12 or 16 or 28 or 33) && dnsCompat[b + 2] == 0x80 && dnsCompat[b + 3] == 0x01)
                dnsCompat[b + 2] = 0x00;
        }
        int directStatus = DnsExtractRecordsFromMessage_W(dnsCompat, checked((ushort)dnsCompat.Length), out var directNative);
        if (directStatus != 0) throw new InvalidDataException($"Direct mDNS response rejected by Windows DNS parser: {directStatus}");
        try
        {
            var directRecords = new Records();
            ScopedMdnsQuery.VisitRecords(directNative, a => directRecords.Apply(a, 0));
            var directResolved = directRecords.Resolve(IPAddress.Parse("fe80::1c0:ff:fe00:3456%9"), 1).Single();
            if (directResolved.Endpoint.Port != 8773 || directResolved.SupportsDvZip != true)
                throw new InvalidDataException("Direct mDNS response resolution mismatch.");
        }
        finally { DnsFree(directNative, 1); }

        byte[] flags137Wire = AirDropAdvertisement.BuildServiceResponse(
            "1a0b0000001e", "MarcoDrop.local", IPAddress.Parse("fe80::1c0:ff:fe00:3456"), 8770, "137", alive: true);
        byte[] flags137Compat = [.. flags137Wire[..(flags137Wire.Length - nsecBytes)]];
        flags137Compat[6] = 4;
        flags137Compat[7] = 0;
        flags137Compat[10] = 0;
        flags137Compat[11] = 0;
        for (int b = 12; b + 3 < flags137Compat.Length; b++)
        {
            if (flags137Compat[b] == 0 && (flags137Compat[b + 1] is 12 or 16 or 28 or 33) && flags137Compat[b + 2] == 0x80 && flags137Compat[b + 3] == 0x01)
                flags137Compat[b + 2] = 0x00;
        }
        if (DnsExtractRecordsFromMessage_W(flags137Compat, checked((ushort)flags137Compat.Length), out var flags137Native) != 0)
            throw new InvalidDataException("flags=137 mDNS response rejected by Windows DNS parser.");
        try
        {
            var r137 = new Records();
            ScopedMdnsQuery.VisitRecords(flags137Native, a => r137.Apply(a, 0));
            var res137 = r137.Resolve(IPAddress.Parse("fe80::1c0:ff:fe00:3456%9"), 1).Single();
            if (res137.Endpoint.Port != 8770 || res137.SupportsDvZip != false)
                throw new InvalidDataException("flags=137 mDNS response resolution mismatch.");
        }
        finally { DnsFree(flags137Native, 1); }

        byte[] ptrReplyWire = AirDropAdvertisement.BuildPtrQueryResponse(
            "1a0b0000001e", "MarcoDrop.local", IPAddress.Parse("fe80::1c0:ff:fe00:3456"), 8770, "137");
        if (ptrReplyWire[6] != 0 || ptrReplyWire[7] != 1 || ptrReplyWire[10] != 0 || ptrReplyWire[11] != 4)
            throw new InvalidDataException("PTR query response must place PTR in ANCOUNT=1 and SRV/TXT/AAAA/NSEC in ARCOUNT=4.");

        byte[] instHostWire = AirDropAdvertisement.BuildServiceResponse(
            "1a0b0000001f", "1a0b0000001f.local", IPAddress.Parse("fe80::1c0:ff:fe00:3456"), 8773, "1019", alive: true);
        const int instNsecBytes = 20 + 10 + 20 + 8;
        byte[] instCompat = [.. instHostWire[..(instHostWire.Length - instNsecBytes)]];
        instCompat[6] = 4;
        instCompat[7] = 0;
        instCompat[10] = 0;
        instCompat[11] = 0;
        for (int b = 12; b + 3 < instCompat.Length; b++)
        {
            if (instCompat[b] == 0 && (instCompat[b + 1] is 12 or 16 or 28 or 33) && instCompat[b + 2] == 0x80 && instCompat[b + 3] == 0x01)
                instCompat[b + 2] = 0x00;
        }
        if (DnsExtractRecordsFromMessage_W(instCompat, checked((ushort)instCompat.Length), out var instNative) != 0)
            throw new InvalidDataException("Instance-host mDNS response rejected by Windows DNS parser.");
        try
        {
            var rInst = new Records();
            ScopedMdnsQuery.VisitRecords(instNative, a => rInst.Apply(a, 0));
            var resInst = rInst.Resolve(IPAddress.Parse("fe80::1c0:ff:fe00:3456%9"), 1).Single();
            if (resInst.Endpoint.Port != 8773 || resInst.SupportsDvZip != true)
                throw new InvalidDataException("Instance-host mDNS response resolution mismatch.");
        }
        finally { DnsFree(instNative, 1); }

        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "_airdrop._tcp.local", "1a0b0000001e._airdrop._tcp.local", "marcodrop.local" };
        byte[] ptrQuery = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, .. Name("_airdrop._tcp.local"), 0, 12, 0, 1];
        if (!AirDropAdvertisement.TryMatchQuery(ptrQuery, targets, out var matchedQ) || !matchedQ.Contains("_airdrop._tcp.local"))
            throw new InvalidDataException("Direct mDNS query matcher missed _airdrop._tcp.local PTR.");
        if (AirDropAdvertisement.TryMatchQuery(directWire, targets, out _))
            throw new InvalidDataException("Direct mDNS query matcher accepted a response packet.");
        byte[] companionQuery = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, .. Name("_companion-link._tcp.local"), 0, 12, 0, 1];
        if (AirDropAdvertisement.TryInspectQuery(companionQuery, targets, out _, out var compSummary) ||
            !compSummary.Contains("_companion-link._tcp.local/PTR"))
            throw new InvalidDataException("Direct mDNS query inspector failed to summarize unmatched query.");
        byte[] multiTruncatedQuery = [0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, .. Name("_airdrop._tcp.local"), 0, 12, 0, 1, 0xc0, 0x7f];
        if (!AirDropAdvertisement.TryInspectQuery(multiTruncatedQuery, targets, out var partialMatch, out _, out bool qmUnicast) ||
            !partialMatch.Contains("_airdrop._tcp.local") || qmUnicast)
            throw new InvalidDataException("Direct mDNS query inspector dropped valid first question before malformed second question.");
        byte[] quQuery = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, .. Name("_airdrop._tcp.local"), 0, 12, 0x80, 1];
        if (!AirDropAdvertisement.TryInspectQuery(quQuery, targets, out var quMatch, out _, out bool quWantsUnicast) ||
            !quMatch.Contains("_airdrop._tcp.local") || !quWantsUnicast)
            throw new InvalidDataException("Direct mDNS query inspector failed to detect QU unicast-response bit.");
        byte[] httpsQuery = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, .. Name("marcodrop.local"), 0, 65, 0, 1];
        if (!AirDropAdvertisement.TryInspectQuery(httpsQuery, targets, out var httpsMatch, out var httpsSummary, out _, out bool negHttps) ||
            httpsMatch != "marcodrop.local" || httpsSummary != "marcodrop.local/HTTPS" || !negHttps)
            throw new InvalidDataException("Direct mDNS query inspector failed to flag HTTPS (65) host query as negative.");
        byte[] ipv4Query = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, .. Name("marcodrop.local"), 0, 1, 0, 1];
        if (!AirDropAdvertisement.TryInspectQuery(ipv4Query, targets, out _, out var ipv4Summary, out _, out bool negIpv4) ||
            ipv4Summary != "marcodrop.local/A" || !negIpv4)
            throw new InvalidDataException("Direct mDNS query inspector failed to flag IPv4 A (1) host query as negative.");
        byte[] compactHost = AirDropAdvertisement.BuildHostResponse(
            "MarcoDrop.local", IPAddress.Parse("fe80::1c0:ff:fe00:3456"), alive: true, queryId: 0x1234, negativePrimary: true);
        if (compactHost[0] != 0x12 || compactHost[1] != 0x34 ||
            compactHost[6] != 0 || compactHost[7] != 1 || compactHost[10] != 0 || compactHost[11] != 1 ||
            compactHost[29] != 0 || compactHost[30] != 47 || compactHost[39] != 9)
            throw new InvalidDataException("Negative host mDNS response must place uncompressed NSEC (47) in ANCOUNT=1 and AAAA in ARCOUNT=1.");

        try
        {
            using var local = ScopedMdnsQuery.Start(NetworkInterface.IPv6LoopbackInterfaceIndex,
                "marcodrop-check.local", Aaaa, _ => { }, _ => { });
        }
        catch (System.ComponentModel.Win32Exception e) when (e.NativeErrorCode == 10051)
        {
            // Windows commonly reports WSAENETUNREACH for multicast on ::1.
            // The test must never fall back to sending queries on a physical LAN.
        }
    }

    [DllImport("dnsapi", ExactSpelling = true)]
    private static extern int DnsExtractRecordsFromMessage_W(byte[] message, ushort length, out nint records);
    [DllImport("dnsapi", ExactSpelling = true)]
    private static extern void DnsFree(nint data, int freeType);
}
