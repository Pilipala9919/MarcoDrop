using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using MarcoDrop.Protocol;

if (args.Length != 0 && args is not ["--native-model", _] and not ["--native-model", _, "--native-port"])
{
    Console.Error.WriteLine("Usage: AwdlReceiverChecks [--native-model <offline-library> [--native-port]]");
    return 2;
}
using var model = args.Length >= 2 ? new NativeRadioModel(args[1]) : null;
using var radio = new RadioFixture(model, args.Length == 3 ? args[1] : null);
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
string inbox = Directory.CreateTempSubdirectory("marcodrop-awdl-inbox-").FullName;
try
{
    const string name = "MarcoDrop-check.png";
    const string expected = "6FFAF86BBFDFAF664AE786DAF79B546122E6F0BED876368E8915805C51D637BF";
    byte[] png = TestImage.Png();
    int offers = 0;
    await using var server = new ReceiverServer(new ReceiverOptions("MarcoDrop", inbox) { BindAddress = IPAddress.IPv6Loopback },
        (offer, _) => Task.FromResult(++offers == 2 && offer.SenderName == "AWDL fixture" && offer.FileNames.SequenceEqual([name])));
    await server.StartAsync(deadline.Token);
    var endpoint = radio.Browse();
    var serviceAddress = new IPAddress(endpoint.Address.GetAddressBytes());

    using var handler = new SocketsHttpHandler {
        AllowAutoRedirect = false, UseProxy = false, MaxConnectionsPerServer = 1,
        SslOptions = new() { RemoteCertificateValidationCallback = (_, cert, _, _) =>
            cert?.GetCertHashString(HashAlgorithmName.SHA256) == server.Fingerprint }
    };
    handler.ConnectCallback = async (context, token) =>
    {
        if (!IPAddress.TryParse(context.DnsEndPoint.Host, out var ip) || !ip.Equals(serviceAddress) ||
            context.DnsEndPoint.Port != endpoint.Port) throw new InvalidDataException("Unexpected browsed service endpoint.");
        var client = new TcpClient(AddressFamily.InterNetworkV6);
        try
        {
            await client.ConnectAsync(IPAddress.IPv6Loopback, server.Port, token);
            return new ModeledTlsTransport(client, radio, radio.Connect(endpoint));
        }
        catch { client.Dispose(); throw; }
    };
    using var http = new HttpClient(handler) { BaseAddress = new Uri($"https://[{serviceAddress}]:{endpoint.Port}/") };
    async Task<byte[]> Request(string route, byte[] bytes, string type, HttpStatusCode expectedStatus)
    {
        using var content = new ByteArrayContent(bytes);
        content.Headers.ContentType = new MediaTypeHeaderValue(type);
        using var response = await http.PostAsync(route, content, deadline.Token);
        if (response.StatusCode != expectedStatus) throw new InvalidDataException($"Unexpected {route} status {response.StatusCode}.");
        return await response.Content.ReadAsByteArrayAsync(deadline.Token);
    }
    byte[] offer = Encoding.UTF8.GetBytes($"""
        <plist version="1.0"><dict><key>SenderComputerName</key><string>AWDL fixture</string>
        <key>Files</key><array><dict><key>FileName</key><string>{name}</string>
        <key>FileSize</key><integer>{png.Length}</integer></dict></array></dict></plist>
        """);
    await Request("Ask", offer, "application/octet-stream", HttpStatusCode.Forbidden);
    if (Directory.EnumerateFileSystemEntries(inbox).Any()) throw new InvalidDataException("Declined offer wrote to the inbox.");
    byte[] discovery = await Request("Discover", [], "application/octet-stream", HttpStatusCode.OK);
    if (!discovery.AsSpan().StartsWith("bplist00"u8)) throw new InvalidDataException("Missing discovery reply.");
    await Request("Ask", offer, "application/octet-stream", HttpStatusCode.OK);
    await Request("Upload", StoredArchive(name, png), "application/x-dvzip", HttpStatusCode.OK);
    var files = Directory.GetFiles(inbox);
    if (offers != 2 || files.Length != 1 || Path.GetFileName(files[0]) != name ||
        Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(files[0], deadline.Token))) != expected ||
        server.Evidence.Snapshot() != new ReceiverEvidenceSnapshot(0,0,0,0))
        throw new InvalidDataException("Inbox, consent, digest or remote-evidence verification failed.");
    radio.Finish();
    if (radio.Closed < 1 || radio.Syn < radio.Closed || radio.SynAck < radio.Closed || radio.Fin < 2 * radio.Closed ||
        (model != null && model.Deliveries != radio.Sent + radio.Returned))
        throw new InvalidDataException("TLS stream did not traverse the selected model in both directions.");
    if (args.Length == 3 && (!radio.PeerHandshakeConfirmed || radio.PortPackets != radio.Sent + radio.Returned + radio.DnsPackets))
        throw new InvalidDataException("The radio port did not confirm the remote TCP handshake and carry each IPv6 packet.");
    Console.WriteLine($"Two AWDL services selected each other through {radio.Announcements} generated announcements. " +
        $"Fixture mDNS multicast query and reply crossed the production L3 bridge ({radio.DnsPackets} packets); browsed {endpoint}. " +
        $"Real smoltcp IPv6/TCP segments through AWDL and the receiver's production L3 filter: {radio.Sent} forward, {radio.Returned} reverse. " +
        $"SYN={radio.Syn}, SYN-ACK={radio.SynAck}, FIN={radio.Fin}, closed connections={radio.Closed}. " +
        $"Windows [::1] receiver declined the first offer, accepted the second, saved {png.Length} PNG bytes, SHA-256 {expected}. " +
        $"Remote file count: 0. TCP handshake promoted the device port: {radio.PeerHandshakeConfirmed}. IPv6 datagrams crossing the real C device-port code: {radio.PortPackets}. Native model data deliveries: {model?.Deliveries.ToString() ?? "disabled"}.");
}
finally { Directory.Delete(inbox, recursive: true); }
return 0;

// Split the newc archive across stored DVZip blocks, including one partial block.
static byte[] StoredArchive(string name, byte[] png)
{
    using var cpio = new MemoryStream();
    void Member(string path, byte[] data, int index, int mode)
    {
        int[] fields = [index,mode,0,0,1,0,data.Length,0,0,0,0,path.Length+1,0];
        cpio.Write(Encoding.ASCII.GetBytes("070701" + string.Concat(fields.Select(n => n.ToString("x8"))) + path + "\0"));
        while ((cpio.Position & 3) != 0) cpio.WriteByte(0);
        cpio.Write(data);
        while ((cpio.Position & 3) != 0) cpio.WriteByte(0);
    }
    Member("./"+name, png, 1, 0x81a4); Member("TRAILER!!!", [], 2, 0);
    using var dvzip = new MemoryStream();
    ReadOnlySpan<byte> archive = cpio.GetBuffer().AsSpan(0, checked((int)cpio.Length));
    Span<byte> header = stackalloc byte[4];
    while (!archive.IsEmpty)
    {
        int count = Math.Min(65536, archive.Length);
        BinaryPrimitives.WriteUInt32BigEndian(header, 0x80000000 | (uint)count);
        dvzip.Write(header);
        dvzip.Write(archive[..count]);
        archive = archive[count..];
    }
    return dvzip.ToArray();
}
