using System.Net;
using System.Net.NetworkInformation;
using MarcoDrop.Protocol;

// Synthetic endpoints only. None of these addresses are queried or assigned to an adapter.
var bound = IPAddress.Parse("fe80::1%9");
var peer = IPAddress.Parse("fe80::2%9");
var localAlias = IPAddress.Parse("fe80::3%9");
var localV4 = IPAddress.Parse("192.0.2.1");
IPAddress[] addresses = [bound, localAlias, localV4];

void Origin(PeerOrigin expected, IPAddress? source, IPAddress? destination, IPAddress binding,
    Func<IEnumerable<IPAddress>>? inventory = null)
{
    var result = PeerAddress.Classify(binding, destination, source, inventory ?? (() => addresses));
    if (result != expected) throw new Exception($"Expected {expected}, observed {result}");
}

Origin(PeerOrigin.Local, bound, bound, bound);
Origin(PeerOrigin.Local, localAlias, bound, bound);
Origin(PeerOrigin.Local, IPAddress.Parse("fe80::3%4"), bound, bound);
Origin(PeerOrigin.Local, IPAddress.Loopback.MapToIPv6(), bound, bound);
Origin(PeerOrigin.Local, localV4.MapToIPv6(), bound, bound);
Origin(PeerOrigin.Local, IPAddress.IPv6Loopback, bound, bound);
Origin(PeerOrigin.RemoteOnBoundLink, peer, bound, bound);
Origin(PeerOrigin.Unknown, peer, null, bound);
Origin(PeerOrigin.Unknown, null, bound, bound);
Origin(PeerOrigin.Unknown, peer, localAlias, bound);
Origin(PeerOrigin.Unknown, peer, bound, IPAddress.IPv6Any);
Origin(PeerOrigin.Unknown, IPAddress.IPv6Any, bound, bound);
Origin(PeerOrigin.Unknown, IPAddress.Parse("2001:db8::1"), bound, bound);
Origin(PeerOrigin.Unknown, IPAddress.Parse("fe80::2"), bound, bound);
Origin(PeerOrigin.Unknown, IPAddress.Parse("fe80::2%4"), bound, bound);
Origin(PeerOrigin.Unknown, peer, IPAddress.Parse("fe80::1%4"), bound);
Origin(PeerOrigin.Unknown, peer, bound, bound, () => [localAlias]);
Origin(PeerOrigin.Unknown, peer, bound, bound, InterruptedInventory);

IEnumerable<IPAddress> InterruptedInventory()
{
    yield return bound;
    throw new NetworkInformationException();
}

var evidence = new ReceiverEvidence();
foreach (var ignored in new[] { PeerOrigin.Local, PeerOrigin.Unknown })
{
    foreach (var stage in Enum.GetValues<ReceiverStage>()) evidence.Record(ignored, stage, 3);
}
if (evidence.Snapshot() != new ReceiverEvidenceSnapshot(0, 0, 0, 0))
    throw new Exception("A local or unclassified event was counted as remote");

Parallel.For(0, 256, i =>
{
    evidence.Record(PeerOrigin.RemoteOnBoundLink, ReceiverStage.TlsEstablished);
    if (i % 2 == 0) evidence.Record(PeerOrigin.RemoteOnBoundLink, ReceiverStage.DiscoverReplied);
    if (i % 4 == 0) evidence.Record(PeerOrigin.RemoteOnBoundLink, ReceiverStage.AskParsed);
    if (i % 8 == 0) evidence.Record(PeerOrigin.RemoteOnBoundLink, ReceiverStage.FilesCommitted, 3);
});
if (evidence.Snapshot() != new ReceiverEvidenceSnapshot(256, 128, 64, 96))
    throw new Exception("Concurrent remote events produced incorrect totals");
Console.WriteLine("Receiver evidence checks passed (synthetic endpoints and concurrent counters).");
await UploadTimeoutChecks.RunAsync();
{
    string tempDir = Directory.CreateTempSubdirectory("marcodrop-secport-").FullName;
    try
    {
        using var pick = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        pick.Start();
        int secondary = ((IPEndPoint)pick.LocalEndpoint).Port;
        pick.Stop();
        await using var server = new ReceiverServer(new ReceiverOptions("Test", tempDir)
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            SecondaryPort = secondary
        }, (_, _) => Task.FromResult(false));
        await server.StartAsync();
        using var c1 = new System.Net.Sockets.TcpClient();
        await c1.ConnectAsync(IPAddress.Loopback, server.Port);
        using var c2 = new System.Net.Sockets.TcpClient();
        await c2.ConnectAsync(IPAddress.Loopback, secondary);
        Console.WriteLine($"Receiver secondary port check passed ({server.Port}, {secondary}).");
    }
    finally { Directory.Delete(tempDir, recursive: true); }
}
{
    string tempDir = Directory.CreateTempSubdirectory("marcodrop-ios26-ask-").FullName;
    try
    {
        TransferOffer? capturedOffer = null;
        int capturedDiscoverSockets = 0;
        await using var server = new ReceiverServer(new ReceiverOptions("MarcoDrop", tempDir)
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            CaptureRemoteDiscover = _ => { Interlocked.Increment(ref capturedDiscoverSockets); return () => { }; }
        }, (offer, _) => { capturedOffer = offer; return Task.FromResult(true); });
        await server.StartAsync();
        using var handler = new SocketsHttpHandler
        {
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            }
        };
        using var http = new HttpClient(handler) { BaseAddress = new Uri($"https://127.0.0.1:{server.Port}/") };
        using (var discovery = await http.PostAsync("Discover", new ByteArrayContent(PlistCodec.Write([]))))
        {
            if (discovery.StatusCode != HttpStatusCode.OK || Volatile.Read(ref capturedDiscoverSockets) != 0)
                throw new Exception("Loopback discovery must stay visible locally without nominating a remote peer.");
        }
        string askXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>
                <key>SenderComputerName</key><string>&#x2068;王明的&#x2069; iPhone</string>
                <key>ConvertMediaFormats</key><true/>
                <key>Items</key><array><string>public.jpeg</string></array>
                <key>Files</key><array><dict>
                    <key>FileName</key><string>IMG_0001.JPG</string>
                    <key>FileBomPath</key><string>./PhotoData/Mutations/IMG_0001.JPG</string>
                    <key>FileIsDirectory</key><integer>0</integer>
                    <key>FileSize</key><integer>999999</integer>
                </dict></array>
            </dict></plist>
            """;
        using (var askResp = await http.PostAsync("Ask", new ByteArrayContent(System.Text.Encoding.UTF8.GetBytes(askXml))))
        {
            if (askResp.StatusCode != HttpStatusCode.OK || capturedOffer?.SenderName != "王明的 iPhone")
                throw new Exception($"iOS 26 /Ask compatibility check failed ({askResp.StatusCode}, sender={capturedOffer?.SenderName})");
        }
        byte[] payload = "converted-jpeg-bytes"u8.ToArray();
        using var cpio = new MemoryStream();
        void AddNewc(string entryPath, byte[] body, int idx, int mode)
        {
            int[] fields = [idx, mode, 0, 0, mode == 0x41ed ? 2 : 1, 0, body.Length, 0, 0, 0, 0, System.Text.Encoding.UTF8.GetByteCount(entryPath) + 1, 0];
            byte[] hdr = System.Text.Encoding.ASCII.GetBytes("070701" + string.Concat(fields.Select(n => n.ToString("x8"))));
            byte[] nm = System.Text.Encoding.UTF8.GetBytes(entryPath + "\0");
            cpio.Write(hdr); cpio.Write(nm);
            while ((cpio.Position & 3) != 0) cpio.WriteByte(0);
            cpio.Write(body);
            while ((cpio.Position & 3) != 0) cpio.WriteByte(0);
        }
        AddNewc(".", [], 1, 0x41ed);
        AddNewc("./._.", [0, 5, 22, 7], 2, 0x81a4);
        AddNewc("./PhotoData", [], 3, 0x41ed);
        AddNewc("./PhotoData/Mutations", [], 4, 0x41ed);
        AddNewc("./PhotoData/Mutations/IMG_0001.JPG", payload, 5, 0x81a4);
        AddNewc("TRAILER!!!", [], 6, 0);
        using var gz = new MemoryStream();
        using (var gs = new System.IO.Compression.GZipStream(gz, System.IO.Compression.CompressionLevel.Fastest, true))
            gs.Write(cpio.ToArray());
        using var uploadReq = new HttpRequestMessage(HttpMethod.Post, "Upload")
        {
            Content = new ByteArrayContent(gz.ToArray())
        };
        uploadReq.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-cpio");
        uploadReq.Headers.TryAddWithoutValidation("TransferID", Guid.NewGuid().ToString("D"));
        using (var upResp = await http.SendAsync(uploadReq))
        {
            if (upResp.StatusCode != HttpStatusCode.OK)
                throw new Exception($"iOS 26 /Upload compatibility check failed ({upResp.StatusCode})");
        }
        if (!File.ReadAllBytes(Path.Combine(tempDir, "IMG_0001.JPG")).SequenceEqual(payload))
            throw new Exception("Converted JPEG payload mismatch");

        // Regression check for reordered upload framing:
        // 1) Raw TLS chunked DVZip upload (UP-11) where iOS pauses after <hex>\r\n<dvzip>\r\n
        //    and waits for HTTP/1.1 200 OK BEFORE sending 0\r\n\r\n!
        // 2) Subsequent /Ask offer for a 280 MB video (> old 256 MB default) succeeds with 200 OK!
        using (var rawTcp = new System.Net.Sockets.TcpClient())
        {
            await rawTcp.ConnectAsync(IPAddress.Loopback, server.Port);
            using var rawTls = new System.Net.Security.SslStream(rawTcp.GetStream(), false, (_, _, _, _) => true);
            await rawTls.AuthenticateAsClientAsync("localhost");

            string askDvzXml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                <plist version="1.0"><dict>
                    <key>SenderComputerName</key><string>8899</string>
                    <key>ConvertMediaFormats</key><true/>
                    <key>Files</key><array><dict>
                        <key>FileName</key><string>IMG_0002.JPG</string>
                        <key>FileBomPath</key><string>./IMG_0002.JPG</string>
                        <key>FileIsDirectory</key><false/>
                        <key>FileSize</key><integer>123456</integer>
                    </dict></array>
                </dict></plist>
                """;
            byte[] askDvzBytes = System.Text.Encoding.UTF8.GetBytes(askDvzXml);
            byte[] askHdr = System.Text.Encoding.ASCII.GetBytes(
                $"POST /Ask HTTP/1.1\r\nContent-Length: {askDvzBytes.Length}\r\nContent-Type: application/octet-stream\r\n\r\n");
            await rawTls.WriteAsync(askHdr);
            await rawTls.WriteAsync(askDvzBytes);
            await rawTls.FlushAsync();

            var respBuf = new byte[4096];
            int nRead = await rawTls.ReadAsync(respBuf);
            string askStatus = System.Text.Encoding.ASCII.GetString(respBuf, 0, Math.Min(nRead, 32));
            if (!askStatus.StartsWith("HTTP/1.1 200 OK", StringComparison.Ordinal))
                throw new Exception($"UP-11 /Ask failed: {askStatus}");

            byte[] photo2 = System.Text.Encoding.UTF8.GetBytes("real-ios-dvzip-photo-bytes-up11");
            cpio.SetLength(0);
            AddNewc(".", [], 1, 0x41ed);
            AddNewc("./IMG_0002.JPG", photo2, 2, 0x81a4);
            AddNewc("TRAILER!!!", [], 3, 0);
            using var zMem = new MemoryStream();
            using (var zs = new System.IO.Compression.ZLibStream(zMem, System.IO.Compression.CompressionLevel.Fastest, true))
                zs.Write(cpio.ToArray());
            byte[] zBytes = zMem.ToArray();
            var dvzFrame = new byte[4 + zBytes.Length];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(dvzFrame, (uint)zBytes.Length);
            zBytes.CopyTo(dvzFrame.AsSpan(4));

            // Send POST /Upload with Transfer-Encoding: chunked + single chunk + trailing \r\n, WITHOUT 0\r\n\r\n!
            byte[] upHdr = System.Text.Encoding.ASCII.GetBytes(
                $"POST /Upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-dvzip\r\n\r\n{dvzFrame.Length:x}\r\n");
            await rawTls.WriteAsync(upHdr);
            await rawTls.WriteAsync(dvzFrame);
            await rawTls.WriteAsync("\r\n"u8.ToArray());
            await rawTls.FlushAsync();

            using var upWaitCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            int upRead = await rawTls.ReadAsync(respBuf, upWaitCts.Token);
            string upStatus = System.Text.Encoding.ASCII.GetString(respBuf, 0, Math.Min(upRead, 32));
            if (!upStatus.StartsWith("HTTP/1.1 200 OK", StringComparison.Ordinal))
                throw new Exception($"UP-11 chunked DVZip /Upload failed: {upStatus}");
        }
        if (!File.ReadAllBytes(Path.Combine(tempDir, "IMG_0002.JPG")).SequenceEqual("real-ios-dvzip-photo-bytes-up11"u8.ToArray()))
            throw new Exception("UP-11 DVZip saved payload mismatch");

        // Verify a subsequent 280 MB video /Ask offer succeeds immediately (no stuck semaphore and >256 MB allowed)
        string askVideo280Mb = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>
                <key>SenderComputerName</key><string>8899</string>
                <key>Files</key><array><dict>
                    <key>FileName</key><string>IMG_0003.MOV</string>
                    <key>FileBomPath</key><string>./IMG_0003.MOV</string>
                    <key>FileIsDirectory</key><false/>
                    <key>FileSize</key><integer>293601280</integer>
                </dict></array>
            </dict></plist>
            """;
        using (var vidAskResp = await http.PostAsync("Ask", new ByteArrayContent(System.Text.Encoding.UTF8.GetBytes(askVideo280Mb))))
        {
            if (vidAskResp.StatusCode != HttpStatusCode.OK)
                throw new Exception($"280 MB video /Ask rejected ({vidAskResp.StatusCode})");
        }

        Console.WriteLine("Receiver iOS 26 /Ask + UP-11 chunked DVZip + 280 MB video checks passed.");
    }
    finally { Directory.Delete(tempDir, recursive: true); }
}
