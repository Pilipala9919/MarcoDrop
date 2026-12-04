using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using MarcoDrop.Protocol;

internal static class SenderBenchmark
{
    public static async Task RunAsync(string root)
    {
        foreach (var (pattern, bytes, expectedHash) in new[]
        {
            ("high-entropy", 350000, "072C63EE3F7006A1FC05C51C4FA5D317836BDF4A389ADE1CFA87BD0086A80684"),
            ("high-entropy", 100 * 1024 * 1024, "879548326C077F2546DCF33EB43D1767D5365AB910D7B1BCE0B7BAB35A61182A"),
            ("repeating", 100 * 1024 * 1024, "CEE41E98D0A6AD65CC0EC77A2BA50BF26D64DC9007F7F1C7D7DF68B8B71291A6")
        })
        {
            string name = $"sample-{pattern}-{bytes}.bin";
            string source = Path.Combine(root, name);
            WriteSample(source, bytes, pattern == "repeating");
            string inbox = Path.Combine(root, $"inbox-{pattern}-{bytes}");
            var times = new Dictionary<string, double>();
            var watch = new Stopwatch();
            void Mark(string stage)
            {
                lock (times)
                    times.TryAdd(stage, Math.Round(watch.Elapsed.TotalMilliseconds, 3));
            }
            var committed = new TaskCompletionSource<TransferCommitEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
            var options = new ReceiverOptions("Benchmark", inbox)
            {
                BindAddress = IPAddress.IPv6Loopback,
                OnTransferCommitted = e =>
                {
                    Mark("receiverCommitEvidence");
                    committed.SetResult(e);
                }
            };
            await using var receiver = new ReceiverServer(options, (_, _) => { Mark("receiverAutoAccept"); return Task.FromResult(true); });
            await receiver.StartAsync();
            var endpoint = new IPEndPoint(IPAddress.IPv6Loopback, receiver.Port);
            const string serviceId = "b122c344d566";
            watch.Start();
            var visible = await AirDropSender.DiscoverAsync(IPAddress.IPv6Loopback, endpoint, "MarcoDrop", serviceId,
                CancellationToken.None) ?? throw new InvalidOperationException("Loopback receiver was not listed.");
            Mark("listedAfterDiscover");
            SendStage? previous = null;
            bool firstPayload = false;
            var result = await AirDropSender.SendAsync(IPAddress.IPv6Loopback, endpoint,
                "MarcoDrop", [source], new InlineProgress(p =>
                {
                    if (previous != p.Stage) { Mark(p.Stage.ToString()); previous = p.Stage; }
                    if (!firstPayload && p.Stage == SendStage.Uploading && p.BytesSent > 0)
                    {
                        firstPayload = true;
                        Mark("firstPayloadBlock");
                    }
                }), peerSupportsDvZip: true, senderServiceId: serviceId, discovered: visible);
            watch.Stop();

            if (!committed.Task.IsCompletedSuccessfully) throw new InvalidDataException("Missing receiver commit receipt.");
            var evidence = await committed.Task;
            var file = evidence.Files.Single();
            var sent = result.Files.Single();
            var timings = evidence.Timings ?? throw new InvalidDataException("Missing receiver timing.");
            string destination = Path.Combine(inbox, name);
            string sourceHash = await HashAsync(source);
            string diskHash = await HashAsync(destination);
            if (result.Origin != "Loopback" || result.UploadStatus != 200 || result.BytesSent != bytes ||
                sent.FullPath != source || sent.Bytes != bytes || sent.Sha256 != expectedHash ||
                evidence.Origin != TransferOrigin.Local || file.FullPath != destination || file.Bytes != bytes ||
                file.Sha256 != expectedHash || sourceHash != expectedHash || diskHash != expectedHash ||
                timings.WireBodyBytes <= 0 || timings.ArchiveEncoding != "DvZip")
                throw new InvalidDataException("Source, sender, receiver receipt, or saved file differs from the benchmark reference.");
            double uploadMs = times["AwaitingReceipt"] - times["Uploading"];
            double finalAckMs = times["Completed"] - times["AwaitingReceipt"];
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                transport = "IPv6 loopback TLS", pattern, bytes, elapsedMs = times, uploadMs, finalAckMs,
                // Encoded HTTP request body, excluding HTTP chunk framing, HTTP/TLS headers and IP overhead.
                wireBodyBytes = timings.WireBodyBytes, receiverUploadToCommitMs = timings.UploadHeadersToCommitMs,
                sha256 = sourceHash, senderSha256 = sent.Sha256, receiverSha256 = file.Sha256, diskSha256 = diskHash, fileVerified = true
            }));
        }
    }

    private static async Task<string> HashAsync(string path)
    {
        using var file = File.OpenRead(path);
        return Convert.ToHexString(await SHA256.HashDataAsync(file));
    }

    private static void WriteSample(string path, int bytes, bool repeating)
    {
        var block = new byte[65536];
        ulong state = 0xF1238BA098765432;
        if (repeating) Array.Fill(block, (byte)'a');
        using var stream = File.Create(path);
        for (int left = bytes; left > 0; left -= block.Length)
        {
            if (!repeating)
            {
                // Fixed SplitMix64 stream in little-endian word order across all blocks.
                for (int i = 0; i < block.Length; i += sizeof(ulong))
                {
                    ulong word = unchecked(state += 0x9E3779B97F4A7C15);
                    word = unchecked((word ^ (word >> 30)) * 0xBF58476D1CE4E5B9);
                    word = unchecked((word ^ (word >> 27)) * 0x94D049BB133111EB);
                    BinaryPrimitives.WriteUInt64LittleEndian(block.AsSpan(i), word ^ (word >> 31));
                }
            }
            stream.Write(block, 0, Math.Min(left, block.Length));
        }
    }
}
