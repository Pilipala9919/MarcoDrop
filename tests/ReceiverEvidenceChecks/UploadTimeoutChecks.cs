using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using MarcoDrop.Protocol;

internal static class UploadTimeoutChecks
{
    internal static async Task RunAsync()
    {
        var root = Directory.CreateTempSubdirectory("marcodrop-upload-");
        try
        {
            string inbox = root.CreateSubdirectory("inbox").FullName;
            byte[] expected = new byte[256 * 1024];
            new Random(42).NextBytes(expected);
            string sourcePath = Path.Combine(root.FullName, "photo.bin");
            await File.WriteAllBytesAsync(sourcePath, expected);
            using var source = SendFile.Open(sourcePath);
            var ask = PlistCodec.Write(new() { ["Files"] = new List<object?> { source.Manifest() } });
            using var body = new MemoryStream();
            await OutgoingArchive.WriteAsync(body, [source], true, _ => { }, CancellationToken.None);
            byte[] wire = body.ToArray();

            var committedEvents = new List<TransferCommitEvent>();
            var options = new ReceiverOptions("MarcoDrop", inbox)
            {
                UploadIdleTimeout = TimeSpan.FromSeconds(1.5),
                OnTransferCommitted = evt => { lock (committedEvents) committedEvents.Add(evt); }
            };
            await using var receiver = new ReceiverServer(options, (_, _) => Task.FromResult(true));
            await receiver.StartAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = timeout.Token;

            async Task SendAsync(bool stall)
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, receiver.Port, token);
                using var tls = new SslStream(client.GetStream(), false, (_, cert, _, _) =>
                    cert?.GetCertHashString(HashAlgorithmName.SHA256) == receiver.Fingerprint);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "airdrop.local" }, token);
                var reply = new WireReader(tls);
                await tls.WriteAsync(Encoding.ASCII.GetBytes($"POST /Ask HTTP/1.1\r\nContent-Length: {ask.Length}\r\n\r\n"), token);
                await tls.WriteAsync(ask, token);
                await ExpectReplyAsync(reply, 200, token);
                await tls.WriteAsync("POST /Upload HTTP/1.1\r\nContent-Type: application/x-dvzip\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n"u8.ToArray(), token);
                await ExpectReplyAsync(reply, 100, token);
                if (stall)
                {
                    await tls.WriteAsync(wire.AsMemory(0, 96 * 1024), token);
                    while (!Directory.EnumerateFiles(inbox, "*", SearchOption.AllDirectories).Any())
                        await Task.Delay(15, token);
                    await ExpectReplyAsync(reply, 408, token);
                    return;
                }

                // More than three seconds in total, each gap well under the idle limit.
                for (int offset = 0; offset < wire.Length; offset += 16 * 1024)
                {
                    if (offset != 0) await Task.Delay(200, token);
                    var block = wire.AsMemory(offset, Math.Min(16 * 1024, wire.Length - offset));
                    await tls.WriteAsync(block, token);
                }
                await ExpectReplyAsync(reply, 200, token);
            }

            await SendAsync(stall: true);
            if (Directory.EnumerateFileSystemEntries(inbox).Any() || committedEvents.Count != 0)
                throw new Exception("The timed-out upload left staging files or emitted a commit event.");
            string externalFile = Path.Combine(inbox, "external-sync.bin");
            await File.WriteAllBytesAsync(externalFile, [1, 2, 3, 4], token);
            if (committedEvents.Count != 0)
                throw new Exception("An external directory write unexpectedly emitted a commit event.");
            File.Delete(externalFile);
            await SendAsync(stall: false);
            var saved = Directory.GetFileSystemEntries(inbox).Single();
            if (Path.GetFileName(saved) != source.Name || !expected.SequenceEqual(await File.ReadAllBytesAsync(saved, token)))
                throw new Exception("The progressing upload did not deliver the offered file.");
            string expectedSha = Convert.ToHexString(SHA256.HashData(expected));
            if (committedEvents.Count != 1 || committedEvents[0].Files.Count != 1 ||
                committedEvents[0].Files[0].FileName != source.Name ||
                committedEvents[0].Files[0].FullPath != Path.GetFullPath(saved) ||
                committedEvents[0].Files[0].Bytes != expected.Length ||
                committedEvents[0].Files[0].Sha256 != expectedSha)
                throw new Exception("ReceiverServer commit callback did not report exact file path, byte length and SHA-256.");
            Console.WriteLine("TLS upload idle & commit receipt checks passed: stalled partial upload cleared, external write ignored, committed upload recorded exact SHA-256.");
        }
        finally { root.Delete(true); }
    }

    private static async Task ExpectReplyAsync(WireReader reply, int code, CancellationToken token)
    {
        var status = await reply.LineAsync(128, token);
        if (!status.StartsWith($"HTTP/1.1 {code} ", StringComparison.Ordinal))
            throw new Exception($"Expected HTTP {code}, got {status}.");
        int length = 0;
        string header;
        while ((header = await reply.LineAsync(1024, token)).Length != 0)
        {
            const string name = "Content-Length:";
            if (header.StartsWith(name, StringComparison.OrdinalIgnoreCase))
                length = int.Parse(header.AsSpan(name.Length));
        }
        if (length > 0) await new WireBody(reply, false, length, length).CopyToAsync(Stream.Null, token);
    }
}
