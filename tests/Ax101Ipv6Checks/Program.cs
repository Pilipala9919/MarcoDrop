using System.Buffers.Binary;
using System.Net;
using MarcoDrop.Awdl;
using MarcoDrop.Discovery;

AirDropBrowseChecks.Run();
Ax101MdnsClaimTests.Run();
const ulong local = 0x020000000003, peer = 0x020000000004;
var home = new AwdlChannel(6, 81, null);
var localIp = AwdlLink.LinkLocal(local);
var peerIp = AwdlLink.LinkLocal(peer);
var traffic = new Ax101Traffic(local, peer);
string id = AwdlInterfaces.Ax101Id.ToString();
Check(AwdlInterfaces.IsAx101(id, "MarcoDrop-AX101") && !AwdlInterfaces.IsAx101(id, "awdl0") &&
    !AwdlInterfaces.IsAx101(Guid.Empty.ToString(), "MarcoDrop-AX101"), "dedicated adapter identity");
Check(Ax101Traffic.IsAwdlAddress(localIp) && !Ax101Traffic.IsAwdlAddress(IPAddress.Parse("fe80::1").GetAddressBytes()),
    "manual EUI-64 address selection");

var outbound = Tcp(localIp, peerIp, 8773, 45678);
var inbound = Tcp(peerIp, localIp, 45678, 8773);
Check(traffic.Allows(outbound, false) && traffic.Allows(inbound, true), "scoped receiver TCP");
Check(!traffic.Allows(inbound, false) && !traffic.Allows(Tcp(peerIp, localIp, 45678, 445), true) &&
    !traffic.Allows(Tcp(AwdlLink.LinkLocal(0x020000000005), localIp, 45678, 8773), true), "unrelated TCP and source");
var dns = Packet(peerIp, IPAddress.Parse("ff02::fb").GetAddressBytes(), 17, 20);
UdpHeader(dns, 5353, 5353);
Check(traffic.Allows(dns, true), "mDNS multicast discovery");
dns[39] ^= 1;
Check(!traffic.Allows(dns, true), "unrelated multicast");
localIp.CopyTo(dns, 24);
UdpHeader(dns, 5353, 1234);
Check(!traffic.Allows(dns, true), "unrelated Windows UDP listener");
dns[50] = 0x80;
Check(!traffic.Allows(dns,true), "unsolicited legacy mDNS response");
var question = Packet(localIp,IPAddress.Parse("ff02::fb").GetAddressBytes(),17,20);
UdpHeader(question,1234,5353);
question[53]=1;
Check(traffic.Allows(question,false), "local legacy browse question");
Check(traffic.Allows(dns,true), "legacy unicast mDNS response for Windows browser");
dns[49]=1;
Check(!traffic.Allows(dns,true), "unrelated legacy DNS transaction");
dns[49]=0;
dns[50] = 0;
UdpHeader(dns, 45678, 5353);
Check(traffic.Allows(dns, true), "legacy unicast mDNS browse to receiver");
var answer = Packet(localIp, peerIp, 17, 20);
UdpHeader(answer, 5353, 45678);
Check(traffic.Allows(answer, false), "legacy unicast mDNS reply to browsing peer");

byte[] directAnnounceBody = AirDropAdvertisement.BuildServiceResponse(
    "1a0b0000001e", "MarcoDrop.local", new IPAddress(localIp), 8773, "1019", alive: true);
var directAnnouncePkt = Packet(localIp, IPAddress.Parse("ff02::fb").GetAddressBytes(), 17, 8 + directAnnounceBody.Length);
directAnnounceBody.CopyTo(directAnnouncePkt, 48);
UdpHeader(directAnnouncePkt, 5353, 5353);
Check(traffic.Allows(directAnnouncePkt, false), "outbound direct _airdrop mDNS announcement allowed");

byte[] foreignLanAirDrop = AirDropAdvertisement.BuildServiceResponse(
    "1a0b00000021", "1a0b00000021.local", IPAddress.Parse("fe80::1c0:ff:fe00:3456"), 8773, "1019", alive: true);
var foreignReflectPkt = Packet(localIp, IPAddress.Parse("ff02::fb").GetAddressBytes(), 17, 8 + foreignLanAirDrop.Length);
foreignLanAirDrop.CopyTo(foreignReflectPkt, 48);
UdpHeader(foreignReflectPkt, 5353, 5353);
Check(!traffic.Allows(foreignReflectPkt, false), "outbound Dnscache LAN _airdrop reflection without local AAAA blocked");

byte[] hostOnlyBody = AirDropAdvertisement.BuildHostResponse("1a0b0000001e.local", new IPAddress(localIp), alive: true);
var hostMcastPkt = Packet(localIp, IPAddress.Parse("ff02::fb").GetAddressBytes(), 17, 8 + hostOnlyBody.Length);
hostOnlyBody.CopyTo(hostMcastPkt, 48);
UdpHeader(hostMcastPkt, 5353, 5353);
var hostUcastPkt = Packet(localIp, peerIp, 17, 8 + hostOnlyBody.Length);
hostOnlyBody.CopyTo(hostUcastPkt, 48);
UdpHeader(hostUcastPkt, 5353, 5353);
Check(traffic.Allows(hostMcastPkt, false) && traffic.Allows(hostUcastPkt, false),
    "outbound direct AirDrop host AAAA+NSEC multicast and unicast replies allowed");

byte[] winMachineBody = AirDropAdvertisement.BuildHostResponse("desktop-win11.local", new IPAddress(localIp), alive: true);
var winMachinePkt = Packet(localIp, IPAddress.Parse("ff02::fb").GetAddressBytes(), 17, 8 + winMachineBody.Length);
winMachineBody.CopyTo(winMachinePkt, 48);
UdpHeader(winMachinePkt, 5353, 5353);
Check(!traffic.Allows(winMachinePkt, false), "outbound Windows machine hostname mDNS AAAA blocked");

byte[] mdnsGroup = IPAddress.Parse("ff02::fb").GetAddressBytes();
byte[] chromeSpam = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, .. "_googlecast"u8, 4, .. "_tcp"u8, 5, .. "local"u8, 0, 0, 12, 0, 1];
var spamQueryPkt = Packet(localIp, mdnsGroup, 17, 8 + chromeSpam.Length);
chromeSpam.CopyTo(spamQueryPkt, 48);
UdpHeader(spamQueryPkt, 5353, 5353);
Check(!traffic.Allows(spamQueryPkt, false), "outbound Windows Dnscache port-5353 non-AirDrop spam blocked");
spamQueryPkt[50] = 0x84; // Non-AirDrop host AAAA-only response
Check(!traffic.Allows(spamQueryPkt, false), "outbound port-5353 non-AirDrop response blocked");
var ns = Packet(peerIp, IPAddress.Parse("ff02::1:ff00:3").GetAddressBytes(), 58, 24);
ns[7] = 255; ns[40] = 135;
localIp.CopyTo(ns, 48);
Check(traffic.Allows(ns, true), "solicited-node multicast to this peer");
ns[7] = 1;
Check(!traffic.Allows(ns, true), "forwarded neighbor solicitation");
ns[7] = 255; ns[40] = 134;
Check(!traffic.Allows(ns, true), "router advertisement");

var multiTraffic = new Ax101Traffic(local, Ax101Traffic.MultiPeerSentinelMac);
var peer2Ip = AwdlLink.LinkLocal(0x02dc00000103UL);
byte[] hostQuestion = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, .. "phone"u8, 5, .. "local"u8, 0, 0, 28, 0, 1];
var hostQuery = Packet(localIp, mdnsGroup, 17, 8 + hostQuestion.Length);
hostQuestion.CopyTo(hostQuery, 48);
UdpHeader(hostQuery, 5353, 5353);
Check(!multiTraffic.Allows(hostQuery, false), "unrelated hostname query before browse");
multiTraffic.WatchReceiverHost("Phone.local", true);
Check(multiTraffic.Allows(hostQuery, false), "AAAA query for the SRV target on the active interface");
hostQuery[^3] = 1;
Check(!multiTraffic.Allows(hostQuery, false), "unrequested A query for the same SRV target");
hostQuery[^3] = 28;
multiTraffic.WatchReceiverHost("Phone.local", false);
Check(!multiTraffic.Allows(hostQuery, false), "expired browse hostname blocked");
multiTraffic.Outbound = new(42, 49155, 39241, peer2Ip);
Check(multiTraffic.Allows(Tcp(localIp, peer2Ip, 49155, 39241), false) &&
    multiTraffic.Allows(Tcp(peer2Ip, localIp, 39241, 49155), true) &&
    !multiTraffic.Allows(Tcp(localIp, peerIp, 49155, 39241), false) &&
    !multiTraffic.Allows(Tcp(peerIp, localIp, 39241, 49155), true) &&
    !multiTraffic.Allows(Tcp(peer2Ip, localIp, 39241, 49156), true), "only selected peer and port tuple permitted");
multiTraffic.Outbound = default;
Check(!multiTraffic.Allows(Tcp(peer2Ip, localIp, 39241, 49155), true), "closed outbound selection");
Check(multiTraffic.IsMultiPeer &&
    multiTraffic.Allows(Tcp(peerIp, localIp, 51234, 8773), true) &&
    multiTraffic.Allows(Tcp(peer2Ip, localIp, 51235, 8770), true) &&
    multiTraffic.Allows(Tcp(localIp, peer2Ip, 8773, 51235), false) &&
    !multiTraffic.Allows(Tcp(localIp, localIp, 8773, 8773), false) &&
    !multiTraffic.Allows(Tcp(AwdlLink.LinkLocal(Ax101Traffic.MultiPeerSentinelMac), localIp, 51234, 8773), true),
    "multi-peer bridge accepts any valid remote EUI-64 and blocks self/sentinel");
{
    var multicast = IPAddress.Parse("ff02::1:ff00:0").GetAddressBytes();
    peer2Ip.AsSpan(13, 3).CopyTo(multicast.AsSpan(13));
    var mcastNs = Packet(localIp, multicast, 58, 24);
    mcastNs[7] = 255; mcastNs[40] = 135;
    peer2Ip.CopyTo(mcastNs, 48);
    Check(multiTraffic.TryBuildLocalNeighborAdvertisement(mcastNs, out var localNa) &&
        localNa.Length == 64 && localNa[40] == 136 && localNa[44] == 0x60 &&
        localNa.AsSpan(8, 16).SequenceEqual(peer2Ip) &&
        localNa.AsSpan(24, 16).SequenceEqual(localIp) &&
        Ax101Traffic.VerifyTransportChecksum(localNa),
        "local EUI-64 NA synthesis for outbound Wintun multicast NS");
    var upgradedNs = new byte[72];
    mcastNs.CopyTo(upgradedNs, 0);
    int upgradedLength = multiTraffic.UpgradeOutboundNeighborSolicitation(upgradedNs, mcastNs.Length);
    Check(upgradedLength == 72 && upgradedNs[64] == 1 && upgradedNs[65] == 1 &&
        upgradedNs[71] == 3 && Ax101Traffic.VerifyTransportChecksum(upgradedNs) &&
        multiTraffic.Allows(upgradedNs, false),
        "64B Wintun multicast NS upgraded to 72B RFC 4861 SLLA NS");
}

var host = new Host();
using var bridge = new Ax101Ipv6Bridge(host, traffic);
var radio = new Radio(home);
var peerRadio = new Radio(home);
var link = new AwdlLink(local, peer, home, radio);
var remote = new AwdlLink(peer, local, home, peerRadio);
link.Advance(0); remote.Advance(0);
var remoteAnnouncements = new AwdlAnnouncer(peer, home, "Peer", 0);
var localAnnouncements = new AwdlAnnouncer(local, home, "MarcoDrop", 0);
Check(remoteAnnouncements.TryAnnounce(home, 0, a => link.TryObserveAction(a.Frame, home, 0)) &&
    localAnnouncements.TryAnnounce(home, 0, a => remote.TryObserveAction(a.Frame, home, 0)), "selected-peer announcements");
host.Output.Enqueue(outbound);
Check(!bridge.TryForwardToRadio(link, 1) && bridge.TryForwardToRadio(link, 8000) &&
    !bridge.TryForwardToRadio(link, 8001), "queued once through slot guard");
Check(remote.TryReceive(radio.Last, home, 8001, out var received) && received.Count == 1 &&
    received[0].Span.SequenceEqual(outbound), "Windows packet encoded for peer");
Check(remote.TrySendIpv6(inbound, 10000) && bridge.DeliverFromRadio(link, peerRadio.Last, home, 10000) == 1 &&
    host.Input.Single().SequenceEqual(inbound), "received packet decoded into Windows");
Check(remote.TrySendIpv6(Tcp(peerIp, localIp, 45678, 22), 11000) &&
    bridge.DeliverFromRadio(link, peerRadio.Last, home, 11000) == 0 && host.Input.Count == 1,
    "unrelated application does not reach Windows");
host.Output.Enqueue(outbound);
Check(!bridge.TryForwardToRadio(link, 65000), "near-boundary retention");
Check(!bridge.TryForwardToRadio(link, 65000 + AwdlPeerClock.MaxElapsedMicroseconds) && host.Output.Count == 0,
    "stale packet expires with peer schedule");
bridge.Dispose();
bridge.Dispose();
Check(host.Closed == 1, "single-owner close");
try { bridge.TryForwardToRadio(link, 1200000); throw new Exception("stale bridge remained open"); }
catch (ObjectDisposedException) { }
await ReceiverLoopChecks.Run();
DiscoveryControlChecks.Run();
await Ax101IpPortChecks.Run();
if (args is ["--native-port", var path]) await Ax101IpPortChecks.Native(path);
else if (args.Length != 0) throw new ArgumentException("Expected --native-port <replay DLL>.");
Console.WriteLine("Scoped Windows IPv6 bridge checks passed: EUI-64 endpoints, receiver TCP, mDNS, neighbor discovery, slot retry, native link delivery, receiver cancellation and disconnect teardown. Simulated adapter only.");

static byte[] Packet(byte[] source, byte[] target, byte next, int length)
{
    byte[] bytes = new byte[40 + length];
    bytes[0] = 0x60; bytes[6] = next; bytes[7] = 64;
    BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(4), (ushort)length);
    source.CopyTo(bytes, 8); target.CopyTo(bytes, 24);
    return bytes;
}

static byte[] Tcp(byte[] source, byte[] target, ushort from, ushort to)
{
    var b = Packet(source, target, 6, 20);
    BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(40), from);
    BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(42), to);
    b[52] = 0x50;
    return b;
}

static void UdpHeader(byte[] b, ushort from, ushort to)
{
    BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(40), from);
    BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(42), to);
    BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(44), (ushort)(b.Length - 40));
}

static void Check(bool passed, string description)
{
    if (!passed) throw new InvalidDataException(description);
}

internal sealed class Host : IAx101HostPort
{
    public readonly Queue<byte[]> Output = [];
    public readonly List<byte[]> Input = [];
    public int Closed;
    public int ReadFromWindows(byte[] storage, int offset)
    {
        if (!Output.TryDequeue(out var current)) return 0;
        current.CopyTo(storage, offset);
        return current.Length;
    }
    public bool WriteToWindows(ReadOnlyMemory<byte> packet) { Input.Add(packet.ToArray()); return true; }
    public void Dispose() => Closed++;
}

internal sealed class Radio(AwdlChannel home) : IAwdlLinkRadio
{
    internal ReadOnlyMemory<byte> Last;
    public bool Supports(AwdlChannel c) => c == home;
    public bool TryTune(AwdlChannel requested, long nowUs, out AwdlTuneConfirmation confirmation)
    { confirmation = new(requested, nowUs); return Supports(requested); }
    public bool TrySend(AwdlLinkTransmission p) { Last = p.Frame; return true; }
}
