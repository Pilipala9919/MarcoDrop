using System.Net;
using System.Diagnostics;
using System.Security.Cryptography;
using MarcoDrop.Protocol;

var root = Directory.CreateTempSubdirectory("MarcoDrop-send-");
var ip = IPAddress.IPv6Loopback;
try
{
    if (args.SequenceEqual(["--benchmark"]))
    {
        await SenderBenchmark.RunAsync(root.FullName);
        return;
    }
    var input = Directory.CreateDirectory(Path.Combine(root.FullName, "inputs"));
    await AdaptiveCompressionChecks.RunAsync(input.FullName);
    string photo = Path.Combine(input.FullName, "相机 01.jpeg");
    string zeros = Path.Combine(input.FullName, "compressible.dat");
    string empty = Path.Combine(input.FullName, "empty.txt");
    await File.WriteAllBytesAsync(photo, RandomNumberGenerator.GetBytes(5 * 1024 * 1024 + 23));
    await File.WriteAllBytesAsync(zeros, new byte[175000]);
    await File.WriteAllBytesAsync(empty, []);
    await TransferFileAccessChecks.RunAsync(zeros, root.FullName);
    var formats = new (bool? SupportsDvZip, string ExpectedEncoding, string Directory)[]
    {
        (true, "DvZip", "advertised-dvzip"),
        (false, "Gzip", "advertised-gzip"),
        (null, "DvZip", "unknown-capabilities")
    };
    foreach (var format in formats)
    {
        string dir = Path.Combine(root.FullName, format.Directory);
        var seen = new List<SendProgress>();
        var leases = new List<int>();
        TransferCommitEvent? commitEvent = null;
        bool leaseOpen = false;
        int returned = 0;
        using var token = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var receiver = new ReceiverServer(new ReceiverOptions("本机收件端", dir)
        {
            BindAddress = ip,
            OnTransferCommitted = evt => commitEvent = evt
        },
            (offer, _) => Task.FromResult(offer.SenderName == "Marco 测试" &&
                offer.FileNames.SequenceEqual(new[] { Path.GetFileName(photo), Path.GetFileName(zeros), Path.GetFileName(empty) })));
        await receiver.StartAsync();
        var ep = new IPEndPoint(ip, receiver.Port);
        IDisposable OpenLease(IPEndPoint target, int port)
        {
            Check(!leaseOpen && ep.Equals(target) && port > 0, "scoped connection lease");
            leaseOpen = true;
            leases.Add(port);
            return new Release(() => { leaseOpen = false; ++returned; });
        }
        const string serviceId = "ab0123456789";
        AirDropDiscoveredReceiver? confirmed = null;
        if (format.SupportsDvZip != true)
        {
            confirmed = await AirDropSender.DiscoverAsync(ip, ep, "Marco 测试", serviceId, token.Token, OpenLease);
            Check(confirmed is { Name: "本机收件端", IsCurrent: true } && leases.Count == 1 && returned == 1,
                "real Discover name accepted, probe connection and route closed before selection");
            try
            {
                var other = new IPEndPoint(ip, ep.Port == 65535 ? 65534 : ep.Port + 1);
                await AirDropSender.SendAsync(ip, other, "Marco 测试", [photo], discovered: confirmed);
                throw new Exception("cached proof accepted at a different endpoint");
            }
            catch (ArgumentException) { }
        }
        var elapsed = Stopwatch.StartNew();
        var receipt = await AirDropSender.SendAsync(ip, ep, "Marco 测试", [photo, zeros, empty],
            new InlineProgress(seen.Add), token.Token, OpenLease, format.SupportsDvZip, serviceId, confirmed);
        Check(receipt.ReceiverName == "本机收件端" && receipt.BytesSent == new FileInfo(photo).Length + new FileInfo(zeros).Length,
            "final receiver receipt");
        Check(receipt.Origin == "Loopback" && receipt.PeerAddress == ip.ToString() && receipt.LocalAddress == ip.ToString() &&
            receipt.PeerPort == receiver.Port && Guid.TryParse(receipt.TransferId, out _) && receipt.PeerFingerprint.Length == 64 &&
            receipt.UploadStatus == 200 && receipt.UploadStartedUtc <= receipt.AcknowledgedUtc && receipt.Files.Count == 3,
            "loopback protocol acknowledgement stays distinguishable from remote evidence");
        Check(leases.Count == 2 && !leaseOpen && returned == 2, "discovery and transfer leases closed");
        var expectedStages = Enum.GetValues<SendStage>().Where(stage => confirmed == null || stage != SendStage.Discovering);
        Check(seen.Select(x => x.Stage).Distinct().SequenceEqual(expectedStages), "progress stages");
        var uploads = seen.Where(p => p.Stage == SendStage.Uploading).Select(p => p.BytesSent).ToArray();
        Check(uploads[0] == 0 && uploads[1] is > 0 and <= 65536 && uploads[^1] == receipt.BytesSent &&
            uploads.SequenceEqual(uploads.Distinct().Order()) && uploads.Length <= 3 + elapsed.ElapsedMilliseconds / 100,
            "upload reports start, first read and final byte; intermediate updates limited to 10 Hz");
        if (confirmed != null)
        {
            Check(!confirmed.IsCurrent, "proof consumed");
            try
            {
                await AirDropSender.SendAsync(ip, ep, "Marco 测试", [photo], openOutbound: OpenLease, discovered: confirmed);
                throw new Exception("replayed cached receiver proof");
            }
            catch (InvalidOperationException) { }
            Check(leases.Count == 2, "no repeat Discover or Ask on replay");
        }
        Check(seen.Last().BytesSent == receipt.BytesSent && seen.Last().TotalBytes == receipt.BytesSent, "progress bytes");
        var saved = Directory.GetFiles(dir, "*", SearchOption.AllDirectories);
        Check(saved.Length == 3, "received batch");
        Check(commitEvent?.Timings is { WireBodyBytes: > 0, AskToPromptMs: >= 0, UserConfirmMs: >= 0,
            DecisionToAskReplyFlushMs: >= 0, AskReplyToUploadHeadersMs: >= 0, UploadHeadersToCommitMs: >= 0,
            TotalAcceptToCommitMs: >= 0 },
            "transfer timings recorded");
        // The receiver selects its decoder from the actual /Upload Content-Type header.
        Check(commitEvent?.Timings?.ArchiveEncoding == format.ExpectedEncoding,
            $"receiver /Upload Content-Type for {format.Directory}: expected {format.ExpectedEncoding}");
        foreach (var file in saved)
        {
            await using var actual = File.OpenRead(file);
            await using var expected = File.OpenRead(Path.Combine(input.FullName, Path.GetFileName(file)));
            var hash = await SHA256.HashDataAsync(actual);
            Check(hash.SequenceEqual(await SHA256.HashDataAsync(expected)), "file content");
            var evidence = receipt.Files.Single(f => f.FileName == Path.GetFileName(file));
            Check(evidence.FullPath == expected.Name && evidence.Bytes == actual.Length &&
                evidence.Sha256 == Convert.ToHexString(hash), "receipt identifies the exact archived bytes");
        }
    }
    await DiscoveryChecks.RunAsync(root.FullName, empty);
    // An offer at the maximum file count needs two-byte object references in
    // its binary plist, even though each individual member is tiny.
    string batchDirectory = Path.Combine(root.FullName, "batch64");
    var batchFiles = new List<string>();
    for (int n = 0; n < 64; n++)
    {
        string file = Path.Combine(input.FullName, $"batch-{n}.txt");
        await File.WriteAllTextAsync(file, $"member {n}");
        batchFiles.Add(file);
    }
    await using (var receiver = new ReceiverServer(new ReceiverOptions("Batch", batchDirectory) { BindAddress = ip },
        (offer, _) => Task.FromResult(offer.FileNames.Count == 64)))
    {
        await receiver.StartAsync();
        await AirDropSender.SendAsync(ip, new(ip, receiver.Port), "Marco", batchFiles);
        var delivered = Directory.GetFiles(batchDirectory, "*.txt", SearchOption.AllDirectories);
        Check(delivered.Length == batchFiles.Count, "64-member batch");
        foreach (var file in delivered)
            Check(await File.ReadAllTextAsync(file) == await File.ReadAllTextAsync(Path.Combine(input.FullName, Path.GetFileName(file))),
                "64-member payload text");
    }
    string declined = Path.Combine(root.FullName, "declined");
    await using (var receiver = new ReceiverServer(new ReceiverOptions("Reject", declined) { BindAddress = ip },
        (_, _) => Task.FromResult(false)))
    {
        await receiver.StartAsync();
        var stages = new List<SendStage>();
        try
        {
            await AirDropSender.SendAsync(ip, new(ip, receiver.Port), "Marco", [photo],
                new InlineProgress(p => stages.Add(p.Stage)));
            throw new Exception("decline reported as success");
        }
        catch (AirDropSendException e) when (e.Route == "/Ask" && e.StatusCode == 403) { }
        Check(!stages.Contains(SendStage.Uploading) && !Directory.Exists(declined), "rejection before payload");
    }
    string cancelled = Path.Combine(root.FullName, "cancelled");
    using (var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
    await using (var receiver = new ReceiverServer(new ReceiverOptions("Cancel", cancelled) { BindAddress = ip },
        (_, _) => Task.FromResult(true)))
    {
        await receiver.StartAsync();
        var stages = new List<SendStage>();
        try
        {
            await AirDropSender.SendAsync(ip, new(ip, receiver.Port), "Marco", [photo], new InlineProgress(p =>
            {
                stages.Add(p.Stage);
                if (p.Stage == SendStage.Uploading && p.BytesSent > 0) cancel.Cancel();
            }), cancel.Token);
            throw new Exception("cancelled upload reported as success");
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        Check(stages.Contains(SendStage.Uploading) && !stages.Contains(SendStage.Completed), "cancelled midstream");
    }
    Check(!Directory.Exists(cancelled) || !Directory.EnumerateFileSystemEntries(cancelled).Any(), "all partial files removed");

    string noReceipt = Path.Combine(root.FullName, "receipt-lost");
    await using (var relay = new ReceiptLossRelay())
    await using (var receiver = new ReceiverServer(new ReceiverOptions("Receipt test", noReceipt) { BindAddress = ip },
        (_, _) => Task.FromResult(true), received: _ => relay.DropBeforeReceipt()))
    {
        await receiver.StartAsync();
        relay.Start(receiver.Port);
        var stages = new List<SendStage>();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            await AirDropSender.SendAsync(ip, new(ip, relay.Port), "Marco", [photo],
                new InlineProgress(p => stages.Add(p.Stage)), timeout.Token);
            throw new Exception("sender reported success with no receipt");
        }
        catch (IOException) { }
        Check(File.Exists(Path.Combine(noReceipt, Path.GetFileName(photo))) && !stages.Contains(SendStage.Completed),
            "receiver committed but sender correctly lacks receipt");
    }

    try
    {
        await AirDropSender.SendAsync(ip, new(IPAddress.Parse("2001:db8::1"), 8770), "Marco", [photo]);
        throw new Exception("accepted globally routed address");
    }
    catch (ArgumentException) { }
    Console.WriteLine("Passed. TLS loopback acceptance, DVZip and gzip CPIO, exact file hashes, decline, cancellation, lost receipt, scoped leases.");
}
finally { root.Delete(recursive: true); }

static void Check(bool value, string description)
{
    if (!value) throw new InvalidOperationException(description);
}
sealed class InlineProgress(Action<SendProgress> update) : IProgress<SendProgress>
{
    public void Report(SendProgress value) => update(value);
}
sealed class Release(Action close) : IDisposable { public void Dispose() => close(); }
