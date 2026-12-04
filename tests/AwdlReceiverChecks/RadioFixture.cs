using System.Buffers.Binary;
using System.Net;
using System.Text;
using MarcoDrop.Awdl;
using MarcoDrop.Discovery;

internal sealed class RadioFixture : IDisposable
{
    private static readonly AwdlChannel Home = new(44, 128, null);
    private const ulong SenderMac = 0x020000000001, ReceiverMac = 0x020000000002;
    private readonly Queue<(Station From, ReadOnlyMemory<byte> Frame, bool Data)> frames = new();
    private readonly NativeRadioModel? model;
    private readonly string? portLibrary;
    internal int PortPackets { get; private set; }
    internal bool PeerHandshakeConfirmed { get; private set; }
    private readonly TcpFixtureProcess tcp = new();
    private readonly Station sender, receiver;
    private readonly object owner = new();
    private long now;
    private int generation;
    private bool connected;
    private IPEndPoint? discovered;
    internal int DnsPackets { get; private set; }
    internal int Announcements { get; private set; }
    internal int Sent { get; private set; }
    internal int Returned { get; private set; }
    internal int Syn { get; private set; }
    internal int SynAck { get; private set; }
    internal int Fin { get; private set; }
    internal int Closed { get; private set; }

    internal RadioFixture(NativeRadioModel? model, string? portLibrary)
    {
        this.model = model;
        this.portLibrary = portLibrary;
        sender = new(this, SenderMac, "Peer", 1);
        receiver = new(this, ReceiverMac, "MarcoDrop", 2);
        for (int i = 0; i < 30 && (sender.Service.Peer == null || receiver.Service.Peer == null); i++) Step();
        if (sender.Service.Peer != ReceiverMac || receiver.Service.Peer != SenderMac)
            throw new InvalidDataException("Generated MIFs did not establish both stations.");
    }

    internal IPEndPoint Browse()
    {
        lock (owner)
        {
            var peer = sender.Service.Peer ?? throw new InvalidOperationException("No AWDL peer.");
            int port = ListeningPort();
            var sample = FixtureMdns.Answer(peer, port);
            if (FixtureMdns.Resolve(sample, 2, peer) != null ||
                FixtureMdns.Resolve(sample, 1, SenderMac) != null ||
                FixtureMdns.Resolve(FixtureMdns.Answer(peer, port, "_printer._tcp.local"), 1, peer) != null)
                throw new InvalidDataException("Browser accepted a service on the wrong interface, peer or service type.");
            sender.Host.DnsOutput.Enqueue(FixtureMdns.Query(sender.Mac));
            Until(() => discovered != null);
            if (DnsPackets != 2 || tcp.Call("state", 1) != "Closed")
                throw new InvalidDataException("Expected one multicast query and one reply before the first TCP SYN.");
            return discovered!;
        }
    }

    private int ListeningPort() => ushort.Parse(tcp.Call("listen-port", 2), System.Globalization.CultureInfo.InvariantCulture);

    internal int Connect(IPEndPoint endpoint)
    {
        lock (owner)
        {
            if (!endpoint.Equals(discovered)) throw new IOException("Endpoint is outside the browsed AWDL service.");
            if (connected) Close(generation);
            if (++generation > 1) tcp.Call("reset",1);
            tcp.Call("connect", 1, new IPAddress(endpoint.Address.GetAddressBytes()) + "," + endpoint.Port);
            Until(() => tcp.Call("state",1) == "Established" && tcp.Call("state",2) == "Established");
            connected = true;
            return generation;
        }
    }

    // Each TLS fragment is sent through an established smoltcp stream. Polling the
    // two memories moves actual IPv6/TCP segments and ACKs through both AWDL radios.
    internal byte[] Cross(int session, bool outbound, ReadOnlyMemory<byte> tls)
    {
        lock (owner)
        {
            if (!connected || session != generation) throw new IOException("TCP fixture session closed.");
            int from = outbound ? 1 : 2, to = outbound ? 2 : 1;
            tcp.Call("send",from,Convert.ToHexString(tls.Span));
            using var delivered = new MemoryStream();
            Until(() => {
                var chunk = tcp.Read("recv",to);
                if (chunk != null) delivered.Write(chunk);
                return delivered.Length >= tls.Length;
            });
            byte[] bytes = delivered.ToArray();
            if (!bytes.AsSpan().SequenceEqual(tls.Span)) throw new InvalidDataException("Modeled TCP stream changed bytes.");
            return bytes;
        }
    }

    internal void Close(int session)
    {
        lock (owner)
        {
            if (!connected || session != generation) return;
            tcp.Call("close",1);
            Until(() => tcp.Call("state",2) == "CloseWait");
            tcp.Call("close",2);
            Until(() => tcp.Call("state",1) is "TimeWait" or "Closed" && tcp.Call("state",2) == "Closed");
            connected = false;
            Closed++;
        }
    }

    internal void Finish() => Close(generation);
    private void Until(Func<bool> done)
    {
        for (int i = 0; i < 240; i++) { if (done()) return; Step(); }
        throw new InvalidDataException($"Modeled TCP stalled ({tcp.Call("state",1)}, {tcp.Call("state",2)}).");
    }
    private void Step()
    {
        now += 7168;
        tcp.Poll(now);
        sender.Service.Tick(now);
        receiver.Service.Tick(now);
        while (frames.TryDequeue(out var item))
        {
            var other = item.From == sender ? receiver : sender;
            if (!other.Service.Receive(item.Frame, Home, now))
                throw new InvalidDataException("Opposite peer service rejected a current-channel frame.");
            if (!item.Data) { Announcements++; continue; }
            byte[] delivered = other.Host.LastDelivered ?? throw new InvalidDataException("Windows bridge dropped the expected datagram.");
            if (!delivered.AsSpan().SequenceEqual(item.From.Host.InFlight))
                throw new InvalidDataException("The receiving IPv6 port changed an IP packet.");
            other.Host.LastDelivered = null;
            item.From.Host.InFlight = null;
            if (delivered[6] == 17)
            {
                DnsPackets++;
                if (item.From == sender && FixtureMdns.IsQuery(delivered, receiver.Service.Peer!.Value))
                    receiver.Host.DnsOutput.Enqueue(FixtureMdns.Answer(receiver.Mac, ListeningPort()));
                if (item.From == receiver)
                    discovered ??= FixtureMdns.Resolve(delivered, other.Host.Scope, sender.Service.Peer!.Value);
                continue;
            }
            model?.VerifyDelivery(item.From.Handle, other.Handle, Home, delivered, now);
            if (delivered.Length < 60 || delivered[6] != 6) throw new InvalidDataException("Expected a TCP segment.");
            int flags = delivered[53];
            if ((flags & 0x12) == 2) Syn++;
            if ((flags & 0x12) == 0x12) SynAck++;
            if ((flags & 1) != 0) Fin++;
            if (item.From == sender) Sent++; else Returned++;
        }
    }

    // The receiving endpoint uses the production Windows bridge and its TCP/8773 filter.
    // The virtual host supplies/consumes L3 packets on the same contract as the Wintun ring.
    private sealed class MemoryHost(RadioFixture fixture, int id) : IAx101HostPort
    {
        internal readonly Queue<byte[]> DnsOutput = [];
        internal int Scope => id;
        internal byte[]? InFlight, LastDelivered;
        internal byte[]? TakePacket()
        {
            if (InFlight != null) return null;
            return InFlight = DnsOutput.TryDequeue(out var dns) ? dns : fixture.tcp.Read("packet",id);
        }
        public int ReadFromWindows(byte[] storage, int offset)
        {
            byte[]? packet = TakePacket();
            if (packet == null) return 0;
            packet.CopyTo(storage, offset);
            return packet.Length;
        }
        public bool WriteToWindows(ReadOnlyMemory<byte> packet)
        {
            if (LastDelivered != null) return false;
            LastDelivered = packet.ToArray();
            if (packet.Span[6] == 6) fixture.tcp.Call("input",id,Convert.ToHexString(packet.Span));
            return true;
        }
        public void Dispose() { InFlight = LastDelivered = null; }
    }

    // Use the same device-control encoder as the live desktop. The lower port
    // uses the compiled driver's packet filter and queues in both directions.
    private sealed class DevicePortHost : IAx101HostPort
    {
        private readonly NativePeerPort port;
        private readonly Ax101IpDevice device;
        private readonly ulong token;
        private readonly MemoryHost host;
        private readonly RadioFixture radio;
        private readonly byte[] buffer = new byte[Ax101IpDevice.Mtu];

        internal DevicePortHost(RadioFixture radio, MemoryHost host, ulong local, ulong peer)
        {
            this.radio = radio;
            this.host = host;
            static byte[] Mac(ulong address) => Enumerable.Range(0,6)
                .Select(i => (byte)(address >> (8 * (5-i)))).ToArray();
            port = new NativePeerPort(radio.portLibrary!, Mac(local), Mac(peer));
            if (!port.Stage(0) || !port.Stage(2)) throw new InvalidDataException("Could not activate discovery.");
            device = new Ax101IpDevice(port.Call);
            var binding = device.ReadBinding();
            if (binding?.Local != local || binding.Peer != peer || binding.Stage != Ax101LinkStage.Bootstrap)
                throw new InvalidDataException("The radio port returned a different binding.");
            token = binding.Token;
        }

        public int ReadFromWindows(byte[] storage, int offset)
        {
            byte[]? packet = host.TakePacket();
            if (packet is null) return 0;
            if (!device.WritePacket(token,packet) || port.Radio(false,buffer,buffer.Length) != packet.Length ||
                !buffer.AsSpan(0,packet.Length).SequenceEqual(packet))
                throw new InvalidDataException("The Windows-to-radio datagram changed in the device port.");
            ++radio.PortPackets;
            buffer.AsSpan(0,packet.Length).CopyTo(storage.AsSpan(offset));
            return packet.Length;
        }

        public bool WriteToWindows(ReadOnlyMemory<byte> packet)
        {
            var copy = packet.ToArray();
            if (port.Radio(true,copy,copy.Length) != copy.Length || device.ReadPacket(token,buffer) != copy.Length ||
                !buffer.AsSpan(0,copy.Length).SequenceEqual(packet.Span))
                throw new InvalidDataException("The radio-to-Windows datagram changed in the device port.");
            if (!radio.PeerHandshakeConfirmed && copy[6] == 6 &&
                device.ReadBinding() is { Stage: Ax101LinkStage.Proven } full && full.Token == token)
                radio.PeerHandshakeConfirmed = true;
            ++radio.PortPackets;
            return host.WriteToWindows(buffer.AsMemory(0,copy.Length));
        }

        public void Dispose() { port.Dispose(); host.Dispose(); }
    }

    private sealed class ClientPort(MemoryHost host) : IAwdlIpv6Port
    {
        private byte[]? pending;
        public bool TryForwardToRadio(AwdlLink link, long nowUs)
        {
            pending ??= host.TakePacket();
            if (pending == null || !link.TrySendIpv6(pending, nowUs)) return false;
            pending = null; return true;
        }
        public int DeliverFromRadio(AwdlLink link, ReadOnlyMemory<byte> frame, AwdlChannel channel, long nowUs) =>
            link.TryReceive(frame,channel,nowUs,out var packets) && packets.Count == 1 && host.WriteToWindows(packets[0]) ? 1 : 0;
        public void Dispose() { pending = null; host.Dispose(); }
    }

    private sealed class Station : IAwdlPeerRadio
    {
        private readonly RadioFixture fixture;
        internal readonly AwdlPeerService Service;
        internal readonly MemoryHost Host;
        internal readonly ulong Mac;
        internal IntPtr Handle;
        internal Station(RadioFixture fixture, ulong mac, string name, int id)
        {
            this.fixture = fixture;
            Mac = mac;
            Host = new(fixture,id);
            Service = new(mac,Home,name,0,this,peer => id == 2
                ? new Ax101Ipv6Bridge(fixture.portLibrary is null ? Host : new DevicePortHost(fixture,Host,mac,peer),
                    new Ax101Traffic(mac,peer)) : new ClientPort(Host));
        }
        public bool Supports(AwdlChannel channel) => channel == Home || channel == new AwdlChannel(6, 81, null);
        public bool TryTune(AwdlChannel channel, long nowUs, out AwdlTuneConfirmation confirmation)
        {
            confirmation = new(channel, nowUs);
            return channel == Home && (Handle == IntPtr.Zero || fixture.model!.Tune(Handle, channel));
        }
        public bool TryAnnounce(AwdlAnnouncement frame)
        {
            if (frame.Channel != Home || frame.ValidUntilUs <= fixture.now) return false;
            fixture.model?.VerifyDiscovery(Mac, Mac == SenderMac ? ReceiverMac : SenderMac, frame, fixture.now);
            fixture.frames.Enqueue((this, frame.Frame, false));
            return true;
        }
        public bool TryOpenPeer(ulong peerMac)
        {
            if (peerMac != (Mac == SenderMac ? ReceiverMac : SenderMac) || Handle != IntPtr.Zero) return false;
            if (fixture.model == null) return true;
            Handle = fixture.model.AddStation(Mac, peerMac);
            return fixture.model.Tune(Handle, Home);
        }
        public void ClosePeer() => Handle = IntPtr.Zero;
        public bool TrySend(AwdlLinkTransmission packet)
        {
            if (packet.ValidUntilUs <= fixture.now || packet.Channel != Home) return false;
            if (fixture.model != null)
            {
                if ((packet.Frame.Span[4] & 1) != 0)
                    fixture.model.VerifyMulticast(Mac, Mac == SenderMac ? ReceiverMac : SenderMac, packet, fixture.now);
                else if (!fixture.model.Verify(Handle, true, packet, fixture.now)) return false;
            }
            fixture.frames.Enqueue((this, packet.Frame, true));
            return true;
        }
    }
    public void Dispose() { sender.Service.Dispose(); receiver.Service.Dispose(); tcp.Dispose(); }
}

// Test-only DNS-SD responder/browser on the two isolated IP media. Windows normally
// generates these records via DnsServiceRegister. This fixture sends uncompressed
// names and accepts that exact profile; it is never installed as a system resolver.
internal static class FixtureMdns
{
    private const string Service = "_airdrop._tcp.local", Host = "MarcoDrop.local";
    private const int BrowseScope = 1;
    private static readonly byte[] Group = IPAddress.Parse("ff02::fb").GetAddressBytes();

    private static void U16(Stream s, int n)
    {
        Span<byte> bytes = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, checked((ushort)n));
        s.Write(bytes);
    }
    private static void Name(Stream s, string name)
    {
        foreach (var label in name.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            s.WriteByte(checked((byte)bytes.Length));
            s.Write(bytes);
        }
        s.WriteByte(0);
    }
    private static void Record(Stream s, string owner, int type, Action<Stream> payload)
    {
        Name(s, owner); U16(s, type); U16(s, type == 12 ? 1 : 0x8001);
        s.Write([0,0,0,120]);
        using var data = new MemoryStream();
        payload(data);
        U16(s, checked((int)data.Length)); data.WriteTo(s);
    }
    internal static byte[] Query(ulong sender)
    {
        using var s = new MemoryStream();
        s.Write([0,0,0,0,0,1,0,0,0,0,0,0]);
        Name(s, Service); U16(s, 12); U16(s, 1);
        return Datagram(sender, s.ToArray());
    }
    internal static bool IsQuery(ReadOnlySpan<byte> bytes, ulong selectedPeer) =>
        bytes.SequenceEqual(Query(selectedPeer));

    internal static byte[] Answer(ulong sender, int port, string service = Service)
    {
        string instance = "0123456789ab." + service;
        using var s = new MemoryStream();
        s.Write([0,0,0x84,0,0,0,0,1,0,0,0,3]);
        Record(s, service, 12, p => Name(p, instance));
        Record(s, instance, 33, p => { U16(p, 0); U16(p, 0); U16(p, port); Name(p, Host); });
        Record(s, instance, 16, p => { p.WriteByte(9); p.Write("flags=142"u8); });
        Record(s, Host, 28, p => p.Write(AwdlLink.LinkLocal(sender)));
        return Datagram(sender, s.ToArray());
    }

    private static byte[] Datagram(ulong sender, byte[] dns)
    {
        byte[] packet = new byte[48 + dns.Length];
        packet[0] = 0x60; packet[6] = 17; packet[7] = 255;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), checked((ushort)(dns.Length + 8)));
        AwdlLink.LinkLocal(sender).CopyTo(packet, 8); Group.CopyTo(packet, 24);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(40), 5353);
        packet.AsSpan(40, 2).CopyTo(packet.AsSpan(42)); packet.AsSpan(4, 2).CopyTo(packet.AsSpan(44));
        dns.CopyTo(packet, 48);
        ushort checksum = Checksum(packet);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(46), checksum == 0 ? ushort.MaxValue : checksum);
        return packet;
    }
    private static ushort Checksum(ReadOnlySpan<byte> p)
    {
        uint sum = (uint)(p.Length - 40 + p[6]);
        for (int i = 8; i < p.Length; i += 2)
            sum += (uint)((p[i] << 8) | (i + 1 < p.Length ? p[i+1] : 0));
        while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
        return unchecked((ushort)~sum);
    }

    private static string? ReadName(ReadOnlySpan<byte> dns, ref int at, int end)
    {
        var name = new StringBuilder();
        while (at < end)
        {
            int len = dns[at++];
            if (len == 0) return name.ToString();
            if (len > 63 || len > end - at || name.Length + len >= 255) return null;
            if (name.Length != 0) name.Append('.');
            name.Append(Encoding.ASCII.GetString(dns.Slice(at, len)));
            at += len;
        }
        return null;
    }
    internal static IPEndPoint? Resolve(ReadOnlySpan<byte> packet, int receivingScope, ulong selectedPeer)
    {
        var peer = AwdlLink.LinkLocal(selectedPeer);
        if (receivingScope != BrowseScope || packet.Length is < 60 or > 1280 || packet[0] != 0x60 ||
            packet[6] != 17 || packet[7] != 255 || !packet[8..24].SequenceEqual(peer) ||
            !packet[24..40].SequenceEqual(Group) || !packet[40..44].SequenceEqual(new byte[]{0x14,0xe9,0x14,0xe9}) ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[4..]) != packet.Length - 40 ||
            !packet[4..6].SequenceEqual(packet[44..46]) ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[46..]) == 0 || Checksum(packet) != 0) return null;

        var dns = packet[48..];
        // One browse answer and the three additional records requested by this fixture.
        if (!dns[..12].SequenceEqual(new byte[]{0,0,0x84,0,0,0,0,1,0,0,0,3})) return null;
        string? instance = null, srvOwner = null, txtOwner = null, host = null, addressOwner = null;
        IPAddress? address = null;
        int at = 12, port = 0;
        for (int i = 0; i < 4; i++)
        {
            string? owner = ReadName(dns, ref at, dns.Length);
            if (string.IsNullOrEmpty(owner) || dns.Length - at < 10) return null;
            int type = BinaryPrimitives.ReadUInt16BigEndian(dns[at..]);
            if ((BinaryPrimitives.ReadUInt16BigEndian(dns[(at+2)..]) & 0x7fff) != 1 ||
                BinaryPrimitives.ReadUInt32BigEndian(dns[(at+4)..]) == 0) return null;
            int size = BinaryPrimitives.ReadUInt16BigEndian(dns[(at+8)..]);
            at += 10;
            if (size > dns.Length - at) return null;
            int end = at + size;
            switch (type)
            {
                case 12 when owner == Service && instance == null:
                    instance = ReadName(dns, ref at, end);
                    if (instance == null || !instance.EndsWith("." + Service, StringComparison.Ordinal)) return null;
                    break;
                case 33 when size >= 7 && srvOwner == null:
                    if (BinaryPrimitives.ReadUInt32BigEndian(dns[at..]) != 0) return null;
                    srvOwner = owner; port = BinaryPrimitives.ReadUInt16BigEndian(dns[(at+4)..]); at += 6;
                    host = ReadName(dns, ref at, end);
                    break;
                case 16 when txtOwner == null && size == 10 && dns[at] == 9 && dns[(at+1)..end].SequenceEqual("flags=142"u8):
                    txtOwner = owner; at = end; break;
                case 28 when addressOwner == null && size == 16 && dns[at..end].SequenceEqual(peer):
                    addressOwner = owner; address = new IPAddress(dns[at..end], receivingScope); at = end; break;
                default: return null;
            }
            if (at != end) return null;
        }
        return at == dns.Length && address != null && port > 0 && instance != null && srvOwner == instance &&
            txtOwner == instance && host == addressOwner ? new IPEndPoint(address, port) : null;
    }
}
