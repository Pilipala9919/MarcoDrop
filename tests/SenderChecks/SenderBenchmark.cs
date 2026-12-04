using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using MarcoDrop.Protocol;

internal static class SenderBenchmark
{
    public static async Task RunAsync(string root)
    {
        foreach (int bytes in new[] { 350000, 100 * 1024 * 1024 })
        {
            string source = Path.Combine(root, $"sample-{bytes}.bin");
            var block = new byte[65536];
            using (var stream = File.Create(source))
            {
                while (stream.Length < bytes)
                {
                    RandomNumberGenerator.Fill(block);
                    stream.Write(block, 0, (int)Math.Min(block.Length, bytes - stream.Length));
                }
            }
            string inbox = Path.Combine(root, $"inbox-{bytes}");
            var times = new Dictionary<string, double>();
            var watch = new Stopwatch();
            void Mark(string name) => times.TryAdd(name, Math.Round(watch.Elapsed.TotalMilliseconds, 2));
            await using var receiver = new ReceiverServer(new ReceiverOptions("Benchmark", inbox)
                { BindAddress = IPAddress.IPv6Loopback }, (_, _) => { Mark("receiverAutoAccept"); return Task.FromResult(true); });
            await receiver.StartAsync();
            watch.Start();
            var endpoint = new IPEndPoint(IPAddress.IPv6Loopback, receiver.Port);
            const string serviceId = "b122c344d566";
            var visible = await AirDropSender.DiscoverAsync(IPAddress.IPv6Loopback, endpoint, "MarcoDrop", serviceId,
                CancellationToken.None) ?? throw new InvalidOperationException("Loopback receiver was not listed.");
            Mark("listedAfterDiscover");
            var result = await AirDropSender.SendAsync(IPAddress.IPv6Loopback, endpoint,
                "MarcoDrop", [source], new InlineProgress(p =>
                {
                    Mark(p.Stage.ToString());
                    if (p.Stage == SendStage.Uploading && p.BytesSent > 0) Mark("firstPayloadBlock");
                }), peerSupportsDvZip: true, senderServiceId: serviceId, discovered: visible);
            watch.Stop();
            using var before = File.OpenRead(source);
            using var after = File.OpenRead(Path.Combine(inbox, Path.GetFileName(source)));
            var hash = await SHA256.HashDataAsync(before);
            if (result.BytesSent != bytes || !hash.SequenceEqual(await SHA256.HashDataAsync(after)))
                throw new InvalidDataException("Loopback transfer content mismatch.");
            Console.WriteLine(JsonSerializer.Serialize(new { transport = "IPv6 loopback TLS", bytes, elapsedMs = times,
                sha256 = Convert.ToHexString(hash), fileVerified = true }));
        }
    }
}
