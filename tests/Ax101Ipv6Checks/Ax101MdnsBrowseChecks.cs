using System.Buffers.Binary;
using System.Net;
using System.Text;
using MarcoDrop.Awdl;
using MarcoDrop.Discovery;
using static MarcoDrop.Discovery.AirDropPeerBrowser;

internal static class Ax101MdnsBrowseChecks
{
    private const string Instance = "abc123._airdrop._tcp.local", Host = "phone.local";
    private const int Port = 49184;

    internal static void Run()
    {
        const ulong local = 0x020000000003, remote = 0x0a3456789abc, other = 0x0a3456789abd;
        var traffic = new Ax101Traffic(local, Ax101Traffic.MultiPeerSentinelMac);
        var phone = AwdlLink.LinkLocal(remote);
        var otherIp = AwdlLink.LinkLocal(other);
        var endpoint = new IPEndPoint(new IPAddress(phone, 9), Port);
        var service = new Answer(Service, Ptr, Instance, 0, 120);
        var server = new Answer(Instance, Srv, Host, Port, 120, true);
        var flags = new Answer(Instance, Txt, "10", 0, 120, true);
        var addr = new Answer(Host, Aaaa, new IPAddress(phone).ToString(), 0, 120, true);
        var mixed = Datagram(phone, Response(service, server, flags, addr));
        var search = new Ax101MdnsBrowser.Search(9);
        Check(search.TryWrite(traffic, 0, packet => traffic.Allows(packet, false) && packet[7] == 255 &&
            packet.AsSpan(8, 16).SequenceEqual(traffic.LocalAddress) &&
            packet.AsSpan(24, 16).SequenceEqual(IPAddress.Parse("ff02::fb").GetAddressBytes()) &&
            Ax101Traffic.VerifyTransportChecksum(packet) && Question(packet) == (Service, Ptr)), "first scoped PTR");
        Check(!search.TryWrite(traffic, 50, _ => true) &&
            search.TryWrite(traffic, 1000, p => Question(p) == (Service, Ptr)), "limited retries");
        // The service is mixed into one compressed Answer/Additional response more than five seconds after search.
        Observe(search, mixed, 6200);
        Check(search.Resolve(6200).Single() is { SupportsDvZip: true } peer && peer.Endpoint.Equals(endpoint),
            "late compressed response, scoped address, advertised SRV port and TXT");
        Check(search.Resolve(126200).Count == 0, "record TTL expires");
        var self = Datagram(traffic.LocalAddress, Response(service, server, flags, addr));
        Check(!traffic.Allows(self, true), "own announcement must not become a candidate");
        var offLink = mixed.ToArray();
        offLink[39] ^= 1;
        Check(!traffic.Allows(offLink, true), "other multicast group");

        search = new(9);
        Observe(search, Datagram(phone, Response(server, flags)), 0);
        Observe(search, Datagram(otherIp, Response(service, addr)), 10);
        Observe(search, Datagram(otherIp, Response(addr with { Value = new IPAddress(otherIp).ToString() })), 20);
        Check(search.Resolve(20).Count == 0, "never join PTR/SRV/AAAA across different stations");
        Observe(search, Datagram(phone, Response(service)), 6100);
        List<(string Owner, ushort Type)> sent = [];
        bool Record(byte[] p)
        {
            Check(traffic.Allows(p, false) && Ax101Traffic.VerifyTransportChecksum(p), "every follow-up traverses same admission gate");
            sent.Add(Question(p)); return true;
        }
        Check(search.TryWrite(traffic, 6100, Record), "PTR before follow-ups");
        for (int i = 1; i < 7; i++) search.TryWrite(traffic, 6100 + 30 * i, Record);
        Check(sent.Contains((Host, Aaaa)) && sent.Contains((Instance, Srv)) && sent.Contains((Instance, Txt)) &&
            !traffic.Allows(Ax101MdnsWire.Query(traffic.LocalAddress, Host, Aaaa), false),
            "only missing records queried; AAAA exception withdrawn immediately");
        Observe(search, Datagram(phone, Response(addr)), 6400);
        Check(search.Resolve(6400).Single().Endpoint.Equals(endpoint), "records may arrive across datagrams in any order");
        Observe(search, Datagram(phone, Response(server with { Port = Port + 1 })), 7000);
        Check(search.Resolve(7000).Count == 0 && search.Resolve(8001).Single().Endpoint.Port == Port + 1, "cache flush replaces old SRV after grace");
        Observe(search, Datagram(phone, Response(service with { Ttl = 0 })), 8002);
        Check(search.Resolve(8002).Count == 0, "goodbye removes candidate");
        search = new(9);
        var invalidChecksum = mixed.ToArray();
        invalidChecksum[46] ^= 4;
        Observe(search, invalidChecksum, 0);
        Observe(search, Datagram(phone, Response(service, server, flags, addr)[..^1]), 0);
        var cycle = Response(service, server, flags, addr);
        cycle[12] = 0xc0; cycle[13] = 12;
        Observe(search, Datagram(phone, cycle), 0);
        var question = mixed.ToArray();
        question[50] = 0;
        Observe(search, question, 0);
        Check(search.Resolve(1).Count == 0 && search.Summary(1).Contains("无效应答=3") &&
            search.Summary(1).Contains("对端查询=1"), "malformed packets and query/probe cannot authorize a receiver");
        Check(!search.TryWrite(traffic, 1, _ => false) && !search.TryWrite(traffic, 2, _ => true) &&
            search.TryWrite(traffic, 151, p => Question(p) == (Service, Ptr)), "backpressure retries one pending question");
        Check(search.Resolve(29_000).Count == 0, "snapshots do not close a pending search");
        Observe(search, mixed, 29_950);
        Check(search.Resolve(29_999).Single().Endpoint.Equals(endpoint), "a response in the final 50ms is immediately visible to the last snapshot");
        CheckPump(traffic, remote, mixed).GetAwaiter().GetResult();

        void Observe(Ax101MdnsBrowser.Search state, byte[] p, long now)
        {
            Check(traffic.Allows(p, true), "input passes original scope and port gate");
            state.Observe(traffic, p, now);
        }
    }

    private static void Check(bool value, string reason)
    {
        if (!value) throw new InvalidDataException("Direct mDNS browse: " + reason);
    }

    private static (string, ushort) Question(ReadOnlySpan<byte> packet)
    {
        var dns = packet[48..];
        Check(TryDecodeDnsName(dns, 12, out var name, out var end) && end + 4 == dns.Length &&
            BinaryPrimitives.ReadUInt16BigEndian(dns[4..]) == 1 && BinaryPrimitives.ReadUInt16BigEndian(dns[(end + 2)..]) == 1,
            "one standard multicast question");
        return (name, BinaryPrimitives.ReadUInt16BigEndian(dns[end..]));
    }

    private static byte[] Response(params Answer[] answers)
    {
        var b = new List<byte> { 0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, (byte)(answers.Length - 1) };
        var suffixes = new Dictionary<string, int>();
        void Word(int n) { b.Add((byte)(n >> 8)); b.Add((byte)n); }
        void Name(string name)
        {
            var labels = name.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                var suffix = string.Join(".", labels[i..]);
                if (suffixes.TryGetValue(suffix, out int prior)) { Word(0xc000 | prior); return; }
                suffixes[suffix] = b.Count;
                var bytes = Encoding.UTF8.GetBytes(labels[i]);
                b.Add((byte)bytes.Length); b.AddRange(bytes);
            }
            b.Add(0);
        }
        foreach (var rr in answers)
        {
            Name(rr.Owner); Word(rr.Type); Word(rr.Flush ? 0x8001 : 1);
            Word((int)(rr.Ttl >> 16)); Word((int)rr.Ttl);
            int lengthAt = b.Count; Word(0);
            switch (rr.Type)
            {
                case Ptr: Name(rr.Value); break;
                case Srv: Word(0); Word(0); Word(rr.Port); Name(rr.Value); break;
                case Txt:
                    var txt = Encoding.UTF8.GetBytes("flags=" + rr.Value);
                    b.Add((byte)txt.Length); b.AddRange(txt); break;
                case Aaaa: b.AddRange(IPAddress.Parse(rr.Value).GetAddressBytes()); break;
            }
            int length = b.Count - lengthAt - 2;
            b[lengthAt] = (byte)(length >> 8); b[lengthAt + 1] = (byte)length;
        }
        return b.ToArray();
    }

    private static byte[] Datagram(byte[] source, byte[] dns)
    {
        var packet = new byte[48 + dns.Length];
        packet[0] = 0x60; packet[6] = 17; packet[7] = 255;
        source.CopyTo(packet, 8); IPAddress.Parse("ff02::fb").GetAddressBytes().CopyTo(packet, 24);
        var p = packet.AsSpan();
        BinaryPrimitives.WriteUInt16BigEndian(p[4..], (ushort)(packet.Length - 40));
        BinaryPrimitives.WriteUInt16BigEndian(p[40..], 5353);
        BinaryPrimitives.WriteUInt16BigEndian(p[42..], 5353);
        BinaryPrimitives.WriteUInt16BigEndian(p[44..], (ushort)(packet.Length - 40));
        dns.CopyTo(packet, 48);
        ushort checksum = Ax101Traffic.ComputeTransportChecksum(packet);
        BinaryPrimitives.WriteUInt16BigEndian(p[46..], checksum == 0 ? ushort.MaxValue : checksum);
        return packet;
    }

    private sealed class Radio(ulong remote, byte[] response) : IAx101IpDevice
    {
        private bool pending;
        public Ax101Binding ReadBinding() => new(123, 0x020000000003, remote);
        public int ReadPacket(ulong token, byte[] destination)
        {
            if (!pending) return 0;
            pending = false; response.CopyTo(destination, 0); return response.Length;
        }
        public bool WritePacket(ulong token, ReadOnlySpan<byte> packet)
        {
            Check(token == 123 && Question(packet) == (Service, Ptr), "bound pump dispatched a multicast PTR");
            pending = true; return true;
        }
    }

    private sealed class FakeHost : IAx101HostPort
    {
        internal readonly TaskCompletionSource Received = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int ReadFromWindows(byte[] storage, int offset) => 0;
        public bool WriteToWindows(ReadOnlyMemory<byte> packet) { Received.TrySetResult(); return true; }
        public void Dispose() { }
    }

    private static async Task CheckPump(Ax101Traffic fixture, ulong remote, byte[] response)
    {
        var radio = new Radio(remote, response);
        var host = new FakeHost();
        var ready = new TaskCompletionSource<Ax101Traffic>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pump = new Ax101IpPump(radio, _ => new(host, 9), s => { if (s.Traffic != null) ready.TrySetResult(s.Traffic); });
        using var pumpStop = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var running = pump.RunAsync(pumpStop.Token);
        try
        {
            var bound = await ready.Task.WaitAsync(pumpStop.Token);
            Check(!ReferenceEquals(bound, fixture), "pump owns a new binding-local browser");
            string? summary = null;
            using var browse = bound.MdnsBrowser.Start(9, msg => summary = msg);
            await host.Received.Task.WaitAsync(pumpStop.Token);
            Check(browse.Snapshot().Single().Endpoint.Port == Port, "fresh response immediately visible through session snapshot");
            browse.Dispose();
            try { browse.Snapshot(); throw new InvalidDataException("Disposed browse returned an endpoint"); }
            catch (ObjectDisposedException) { }
            Check(summary?.Contains("当前 DNS 候选=1") == true &&
                !bound.MdnsBrowser.TryWriteQuery(Environment.TickCount64 + 20000, _ => true), "pump forwards and disposal clears the active query");
        }
        finally
        {
            pumpStop.Cancel();
            try { await running; } catch (OperationCanceledException) when (pumpStop.IsCancellationRequested) { }
        }
    }
}
