using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using MarcoDrop.Protocol;

internal static class DiscoveryChecks
{
    private const string Id = "ab0123456789", Sender = "Marco";

    internal static async Task RunAsync(string root, string file)
    {
        const string visible = "<key>ReceiverComputerName</key><string>用户的 iPhone</string>";
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        // These replies model the responses before native discovery has disclosed
        // a visible name, a peer declining discovery and a peer still waking up.
        await ExpectAsync([(403, "")], null, limit.Token);
        await ExpectAsync([(200, visible + "<key>IsAirDropable</key><false/>")], null, limit.Token);
        await ExpectAsync([(200, ""), (200, "<key>ReceiverComputerName</key><string>&#x200b;</string>")], null, limit.Token);
        await ExpectAsync([(200, ""), (200, visible)], "用户的 iPhone", limit.Token);
        await ExpectAsync([(403, "")], null, limit.Token, DiscoverOutcome.Refused);
        await ExpectAsync([(200, "")], null, limit.Token, DiscoverOutcome.NoVisibleName);
        await ExpectAsync([(200, visible)], "用户的 iPhone", limit.Token, DiscoverOutcome.Confirmed);

        var ip = IPAddress.IPv6Loopback;
        var directory = Path.Combine(root, "changed-certificate");
        var options = new ReceiverOptions("same phone", directory) { BindAddress = ip };
        int asks = 0;
        Task<bool> Confirm(TransferOffer offer, CancellationToken cancellation)
        {
            Interlocked.Increment(ref asks);
            return Task.FromResult(true);
        }
        IPEndPoint peer;
        AirDropDiscoveredReceiver proof;
        await using (var original = new ReceiverServer(options, Confirm))
        {
            await original.StartAsync(limit.Token);
            peer = new(ip, original.Port);
            proof = await AirDropSender.DiscoverAsync(ip, peer, Sender, Id, limit.Token)
                ?? throw new Exception("visible receiver missing");
        }
        // Same service, IP, port and advertised name but a new TLS identity.
        await using var changed = new ReceiverServer(options with { Port = peer.Port }, Confirm);
        await changed.StartAsync(limit.Token);
        try
        {
            await AirDropSender.SendAsync(ip, peer, Sender, [file], cancellationToken: limit.Token, discovered: proof);
            throw new Exception("accepted replacement TLS certificate");
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException) { }
        if (proof.IsCurrent || asks != 0 || Directory.Exists(directory))
            throw new Exception("certificate replacement must consume the discovery proof and stop before Ask");
    }

    private static async Task ExpectAsync((int Status, string Dict)[] replies, string? name, CancellationToken token,
        DiscoverOutcome? expectedProbe = null)
    {
        var ip = IPAddress.IPv6Loopback;
        using var listener = new TcpListener(ip, 0);
        listener.Start();
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Discover fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var cert = new X509Certificate2(generated.Export(X509ContentType.Pfx));
        int attempts = 0, releases = 0;
        var serving = ServeAsync();
        IDisposable Lease(IPEndPoint endpoint, int port) { ++attempts; return new Release(() => ++releases); }
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        AirDropDiscoveredReceiver? observed;
        if (expectedProbe is not null)
        {
            var probe = await AirDropSender.ProbeReceiverAsync(ip, endpoint, Sender, Id, token, Lease);
            if (probe.Outcome != expectedProbe) throw new Exception($"Expected {expectedProbe}, got {probe.Outcome}");
            observed = probe.Receiver;
        }
        else observed = await AirDropSender.DiscoverAsync(ip, endpoint, Sender, Id, token, Lease);
        await serving;
        if (observed?.Name != name || attempts != replies.Length || releases != attempts)
            throw new Exception("Discover policy, retry budget or leased socket lifecycle mismatch");

        async Task ServeAsync()
        {
            foreach (var (status, content) in replies)
            {
                using var client = await listener.AcceptTcpClientAsync(token);
                using var stream = new SslStream(client.GetStream(), false);
                await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, token);
                var head = new List<byte>();
                var one = new byte[1];
                while (head.Count < 8192)
                {
                    await stream.ReadExactlyAsync(one, token);
                    head.Add(one[0]);
                    if (head.Count >= 4 && head[^4] == 13 && head[^3] == 10 && head[^2] == 13 && head[^1] == 10) break;
                }
                string[] lines = Encoding.ASCII.GetString(head.ToArray()).Split("\r\n");
                if (lines[0] != "POST /Discover HTTP/1.1") throw new Exception("unexpected Ask or upload during search");
                int length = int.Parse(lines.Single(l => l.StartsWith("Content-Length: "))[16..], CultureInfo.InvariantCulture);
                if (length is < 1 or > 8192) throw new Exception("bad fixture request");
                await stream.ReadExactlyAsync(new byte[length], token);
                byte[] body = Encoding.UTF8.GetBytes($"<plist><dict>{content}</dict></plist>");
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} Reply\r\nContent-Length: {body.Length}\r\n\r\n"), token);
                await stream.WriteAsync(body, token);
            }
        }
    }
}
